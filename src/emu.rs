//! User-mode x86-64 PE emulator ("mini VM") built from scratch for don.
//!
//! ISOLATION (tested property, see tests at the bottom):
//! - instructions are DECODED (iced-x86, the project's disassembler library) and
//!   INTERPRETED one by one in software; sample code never executes natively;
//! - every Windows API call lands on an in-memory fake: fake files, fake
//!   registry, fake network, fake processes. No host fs, registry, socket,
//!   or process call exists anywhere in this module;
//! - the fake filesystem is seeded with obviously-fake stealer bait (fake
//!   browser "Login Data", fake wallet.dat, fake passwords.txt) so stealer
//!   behavior can be OBSERVED without any real data existing.
//!
//! LIMITS (be honest about these):
//! - a SUBSET of x86-64 is implemented. An unsupported instruction STOPS the
//!   run and is reported as a coverage limit, never silently skipped;
//! - a SUBSET of the Windows API is faked (see `dispatch_api`). Unstubbed APIs
//!   return a failure code and are logged as unstubbed;
//! - this is observation of what a sample asks for, not proof of safety for
//!   arbitrary malware. Real dynamic analysis of real malware still belongs
//!   in a real VM.
use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};
use serde::Serialize;
use std::collections::{HashMap, HashSet};

use crate::antianalysis;

/// The thread environment block's fixed fields, in the layout of the process
/// width. 32-bit keeps StackBase at fs:[4], StackLimit at fs:[8] and the PEB at
/// fs:[0x30]; 64-bit keeps them at gs:[8], gs:[0x10] and gs:[0x60]; both carry
/// the self pointer at +0x18. Writing the 64-bit offsets into a 32-bit TEB left
/// fs:[4] and fs:[0x18] at zero and put the stack base where the limit belongs,
/// which reads to a stub as a thread with no stack and no TEB.
/// Where a slot of the initial thread frame came from. A slot is modelled only
/// when its value follows from the image or from documented loader behaviour;
/// anything else is left zero and reported as not modelled, because a fabricated
/// pointer would trade one wrong answer for another.
#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum FrameSource {
    /// the value follows from what the loader does before the first instruction
    Loader,
    /// the value is a field of the image itself
    Image,
    /// left as the stack page was mapped: zero, and reported as not modelled
    #[default]
    Zero,
}

/// One slot of the initial thread frame, and where its value came from.
#[derive(Serialize, Clone, Debug, Default)]
pub struct FrameSlot {
    pub va: u64,
    /// bytes the slot covers: one word for a modelled slot, a whole region for
    /// the span that is left zero
    pub len: u64,
    pub value: u64,
    pub name: &'static str,
    pub why: &'static str,
    pub source: FrameSource,
}

/// A value the loader leaves in a register before the first instruction.
#[derive(Serialize, Clone, Debug, Default)]
pub struct FrameReg {
    pub reg: &'static str,
    pub value: u64,
    pub name: &'static str,
    pub why: &'static str,
}

/// The frame the loader leaves on the thread stack before the entry point runs.
///
/// A real thread starts with a return address already on its stack, so code that
/// saves and restores the whole register file - packers do exactly this around
/// their VM - reads a real value back instead of a zero. Every slot is derived
/// from the image or from documented loader behaviour; a slot that cannot be
/// derived is left zero and named as not modelled, so a partial frame is never
/// read as a complete one.
#[derive(Serialize, Clone, Debug, Default)]
pub struct ThreadFrame {
    pub sp: u64,
    pub slots: Vec<FrameSlot>,
    pub registers: Vec<FrameReg>,
    /// one line per slot or region, ready for the report
    pub lines: Vec<String>,
}

const FRAME_SLACK: u64 = 0x100;
/// The top of the frame: the frame runs from the initial stack pointer up to here.
const FRAME_TOP: u64 = (STACK_TOP - FRAME_SLACK) & !0xF;

const FRAME_RETURN_WHY: &str = "the entry point is called, not jumped to, so a return address is on the stack at the first instruction and reaching it ends the thread: ReactOS kernel32 BaseProcessStartup calls the start routine and then ExitThread, and Windows Internals describes RtlUserThreadStart calling the start address and then RtlExitUserThread. The value is the emulator's stand-in for that return, not an address read out of the image";
const FRAME_ABOVE_WHY: &str = "BaseThreadInitThunk, BaseProcessStartup and their caller each leave a frame there, and their contents depend on the Windows version and on how that build's compiler laid those frames out; neither the PE nor documented loader behaviour fixes them, so they stay zero rather than being invented. What a stub looks for in them (the PEB, the process parameters with the command line and environment, the image base) is reachable from the PEB, which is modelled at fs:[0x30] on a 32-bit image and gs:[0x60] on a 64-bit one, with its ProcessParameters built";
const FRAME_HINST_WHY: &str = "DllMain's first argument is the module handle, and the handle of a module the loader mapped is the address it mapped it at, which the image's own optional header declares";
const FRAME_ATTACH_WHY: &str = "DllMain's fdwReason is DLL_PROCESS_ATTACH, which is 1, when the loader runs the entry point for a static load";
const FRAME_RESERVED_WHY: &str = "DllMain's lpvReserved is NULL for a static load";
const FRAME_HOME_WHY: &str = "the 64-bit calling convention reserves it for the first four arguments, the caller owns it, and its contents are not defined for this call";
const FRAME_REG_WHY: &str = "the 64-bit entry point takes its arguments in registers, and which register holds what at the thread start is not declared by the PE";

/// SizeOfStackReserve and SizeOfStackCommit, as the optional header declares them.
fn declared_stack(bytes: &[u8], wide: bool) -> (u64, u64) {
    let rd32 = |at: usize| bytes.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64).unwrap_or(0);
    let rd64 = |at: usize| bytes.get(at..at + 8).and_then(|b| b.try_into().ok()).map(u64::from_le_bytes).unwrap_or(0);
    let nt = rd32(0x3C) as usize;
    let opt = nt + 24;
    if wide {
        (rd64(opt + 0x48), rd64(opt + 0x50))
    } else {
        (rd32(opt + 0x48), rd32(opt + 0x4C))
    }
}

fn build_thread_frame(mem: &mut Memory, bits: u8, is_dll: bool, image_base: u64, reserve: u64, commit: u64) -> Result<ThreadFrame, String> {
    let wide = bits != 32;
    let w: u64 = if wide { 8 } else { 4 };
    let sp = if wide { FRAME_TOP - 8 } else { FRAME_TOP - 4 };
    let mask: u64 = if wide { u64::MAX } else { 0xFFFF_FFFF };
    let mut frame = ThreadFrame { sp, ..Default::default() };
    let write = |mem: &mut Memory, va: u64, value: u64| -> Result<(), String> {
        if wide {
            mem.write_at_load(va, &value.to_le_bytes())
        } else {
            mem.write_at_load(va, &(value as u32).to_le_bytes())
        }
    };
    write(mem, sp, LOADER_RETURN)?;
    frame.slots.push(FrameSlot {
        va: sp,
        len: w,
        value: LOADER_RETURN & mask,
        name: "return address into the thread-start code",
        why: FRAME_RETURN_WHY,
        source: FrameSource::Loader,
    });
    if is_dll {
        if wide {
            frame.registers.push(FrameReg { reg: "rcx", value: image_base, name: "hinstDLL", why: FRAME_HINST_WHY });
            frame.registers.push(FrameReg { reg: "rdx", value: 1, name: "fdwReason", why: FRAME_ATTACH_WHY });
            frame.registers.push(FrameReg { reg: "r8", value: 0, name: "lpvReserved", why: FRAME_RESERVED_WHY });
        } else {
            let args: [(u64, u64, &'static str, &'static str, FrameSource); 3] = [
                (4, image_base, "hinstDLL", FRAME_HINST_WHY, FrameSource::Image),
                (8, 1, "fdwReason", FRAME_ATTACH_WHY, FrameSource::Loader),
                (12, 0, "lpvReserved", FRAME_RESERVED_WHY, FrameSource::Loader),
            ];
            for (off, value, name, why, source) in args {
                write(mem, sp + off, value)?;
                frame.slots.push(FrameSlot { va: sp + off, len: w, value: value & mask, name, why, source });
            }
        }
    }
    let mut modelled_to = sp + w;
    if is_dll && !wide {
        modelled_to = sp + 4 * w;
    }
    if wide {
        frame.slots.push(FrameSlot {
            va: sp + 8,
            len: 0x20,
            value: 0,
            name: "the home space the first four arguments are passed in",
            why: FRAME_HOME_WHY,
            source: FrameSource::Zero,
        });
        modelled_to = modelled_to.max(sp + 0x28);
    }
    frame.slots.push(FrameSlot {
        va: modelled_to,
        len: STACK_TOP.saturating_sub(modelled_to),
        value: 0,
        name: "the thread-start frames above the modelled slots",
        why: FRAME_ABOVE_WHY,
        source: FrameSource::Zero,
    });
    let sp_name = if wide { "rsp" } else { "esp" };
    frame.lines.push(format!(
        "thread frame, one line per slot: {sp_name} starts at {sp:#x} and the frame runs from there to the top of the thread stack {STACK_TOP:#x}; the modelled slots are derived from the image and from documented loader behaviour, never recovered from the sample"
    ));
    for slot in &frame.slots {
        match slot.source {
            FrameSource::Zero => frame.lines.push(format!(
                "not modelled, left zero [{:#x}..{:#x}] ({:#x} byte(s)): {} - {}",
                slot.va,
                slot.va + slot.len,
                slot.len,
                slot.name,
                slot.why
            )),
            FrameSource::Image => frame.lines.push(format!(
                "modelled [{:#x}] = {:#x} ({}, from the image): {}",
                slot.va, slot.value, slot.name, slot.why
            )),
            FrameSource::Loader => frame.lines.push(format!(
                "modelled [{:#x}] = {:#x} ({}, from loader behaviour): {}",
                slot.va, slot.value, slot.name, slot.why
            )),
        }
    }
    for reg in &frame.registers {
        frame.lines.push(format!(
            "modelled {} = {:#x} ({}, from the image and loader behaviour): {}",
            reg.reg, reg.value, reg.name, reg.why
        ));
    }
    if wide && !is_dll {
        frame.lines.push(format!("not modelled, left zero: the argument registers rcx, rdx, r8 and r9 - {FRAME_REG_WHY}"));
    }
    frame.lines.push(format!(
        "below {sp_name} [{STACK_BASE:#x}..{sp:#x}]: the rest of the thread stack, zero, which is what a fresh stack page holds on Windows for a slot the loader never filled"
    ));
    frame.lines.push(format!(
        "stack sizes: the image declares SizeOfStackReserve {reserve:#x} and SizeOfStackCommit {commit:#x}; the emulator's thread stack is a fixed {STACK_SIZE:#x}-byte region at {STACK_BASE:#x}..{STACK_TOP:#x}, so the frame sits at the top of that region and not at the top of the reserve the image asks for"
    ));
    Ok(frame)
}


/// A readable heap header at a heap handle we own.
///
/// A real process heap is a committed region whose handle is its own address,
/// so `*(handle - 0x10)` is the _HEAP_ENTRY of the segment block and the flags
/// inside the heap sit at fixed offsets. What a caller checks is only that the
/// header reads and that the flags say "not being debugged", so the values here
/// are the ones a non-debugged process shows: the segment block's size in
/// 16-byte units, no unused bytes, Flags 2 and ForceFlags 0.
fn build_fake_heap(mem: &mut Memory) -> Result<(), String> {
    if !mem.is_mapped(HEAP_VA) {
        mem.map(HEAP_VA - PAGE, PAGE * 2);
    }
    mem.write_at_load(HEAP_VA - 0x10, &0x100u64.to_le_bytes())?;
    mem.write_at_load(HEAP_VA - 0x08, &0u64.to_le_bytes())?;
    mem.write_at_load(HEAP_VA + 0x0C, &2u32.to_le_bytes())?;
    mem.write_at_load(HEAP_VA + 0x10, &0u32.to_le_bytes())?;
    Ok(())
}

fn build_teb(mem: &mut Memory, bits: u8) -> Result<(), String> {
    let wide = bits != 32;
    let (base_at, limit_at, peb_at) = if wide { (0x08, 0x10, 0x60) } else { (0x04, 0x08, 0x30) };
    let put = |mem: &mut Memory, at: u64, v: u64| -> Result<(), String> {
        if wide {
            mem.write_at_load(TEB_VA + at, &v.to_le_bytes())
        } else {
            mem.write_at_load(TEB_VA + at, &(v as u32).to_le_bytes())
        }
    };
    put(mem, base_at, STACK_TOP)?;
    put(mem, limit_at, STACK_BASE)?;
    put(mem, 0x18, TEB_VA)?;
    put(mem, if wide { 0x58 } else { 0x2C }, TEB_VA + 0x2000)?;
    put(mem, peb_at, PEB_VA)
}

const PAGE: u64 = 0x1000;
/// How many distinct image addresses a run records as data references. The first
/// 256 addresses were not enough: the PECompact cmd sample filled all 256 before
/// its first 20 million steps, so the cap was hiding the rest of the run.
const DATA_REFS_CAP: usize = 4096;
/// How many distinct addresses a run records as write-then-execute events. Per
/// address, because the first execution at an address is the hand-off moment; a
/// decryption loop would otherwise fill the list with repeats of one address.
const WX_CAP: usize = 4096;
/// How many distinct addresses the run keeps execution counts for, and how many
/// distinct section addresses it keeps in its coverage set. Past this the window
/// drops the oldest address, so what remains is the end of the run - the part a
/// post-mortem reads. The distinct counts themselves are taken before any
/// eviction, so a full window never passes for the run's coverage.
const EXEC_CAP: usize = 4_000_000;
/// How many writes the report keeps. The newest are kept, because a post-mortem
/// asks what the run was doing when it stopped; how many fell out is counted in
/// write_log_dropped, so a full ring never passes for the run's writes.
const WRITE_LOG_CAP: usize = 200_000;
/// How many executed steps the report keeps as (step, rip). The newest are kept,
/// because the question a ring answers is what the run was doing when it stopped;
/// how many fell out is counted, so a full ring never passes for the whole run.
const EXEC_RING_CAP: usize = 200_000;

/// The fake pointer cookie, one per process width.
///
/// Windows keeps the transform opaque; what it guarantees is that encode and
/// decode are exact inverses in the width the process has. One 64-bit transform
/// truncated to 32 bits is not a pair: the XOR constant sits above bit 32 and is
/// dropped, and the 64-bit rotation carries the low bits somewhere a 32-bit
/// register cannot hold, so decode(encode(p)) != p. The CRT's "no pointer yet"
/// null slot then decodes to 0xd2d00000, a fabricated value the program believes
/// and jumps to (MPRESS read it as its handler data and died on it).
const POINTER_COOKIE_64: u64 = 0x5A5A_0000_0000;
const POINTER_COOKIE_32: u32 = 0x5A5A_0000;

/// EncodePointer's fake, in the process width. Null is the one value Windows
/// keeps fixed: a program uses null for "no pointer", and a transform that turns
/// it into a non-zero value hands it a pointer it never had.
fn encode_pointer(p: u64, bits: u32) -> u64 {
    if p == 0 {
        return 0;
    }
    if bits == 32 {
        ((p as u32).rotate_left(13) ^ POINTER_COOKIE_32) as u64
    } else {
        p.rotate_left(13) ^ POINTER_COOKIE_64
    }
}

/// DecodePointer's fake: the exact inverse of encode_pointer at the same width.
/// A pair that shares one transform is not a pair - it encodes twice, hands the
/// program a fabricated pointer, and the program then trusts it (t64.exe used it
/// as a buffer end and faulted).
fn decode_pointer(e: u64, bits: u32) -> u64 {
    if e == 0 {
        return 0;
    }
    if bits == 32 {
        ((e as u32 ^ POINTER_COOKIE_32).rotate_right(13)) as u64
    } else {
        (e ^ POINTER_COOKIE_64).rotate_right(13)
    }
}

/// Per-page access flags. A page with no entry is read/write, which is what a
/// mapping nobody described gets.
pub const P_READ: u8 = 1;
pub const P_WRITE: u8 = 2;
pub const P_EXEC: u8 = 4;

/// Windows page protection constants, mapped onto the three flags above.
pub fn prot_from_win(p: u64) -> u8 {
    match p & 0xFF {
        0x01 => 0,
        0x02 => P_READ,
        0x04 | 0x08 => P_READ | P_WRITE,
        0x10 => P_EXEC,
        0x20 => P_READ | P_EXEC,
        0x40 | 0x80 => P_READ | P_WRITE | P_EXEC,
        _ => P_READ | P_WRITE,
    }
}
/// Windows page protection for the emulator's three flags.
pub fn prot_to_win(p: u8) -> u64 {
    match (p & P_READ != 0, p & P_WRITE != 0, p & P_EXEC != 0) {
        (true, true, true) => 0x40,
        (true, false, true) => 0x20,
        (false, false, true) => 0x10,
        (true, true, false) => 0x04,
        (true, false, false) => 0x02,
        (false, true, false) => 0x04,
        _ => 0x01,
    }
}

/// Sign-extend the low `size` bytes of `v` to a wide integer, so a product can
/// be compared against the width the destination actually holds.
fn sign_extend_to_i128(v: u64, size: usize) -> i128 {
    let bits = 8 * size as u32;
    if bits >= 64 {
        return v as i64 as i128;
    }
    let m = (1u64 << bits) - 1;
    let v = v & m;
    if (v >> (bits - 1)) & 1 == 1 {
        v as i128 - (1i128 << bits)
    } else {
        v as i128
    }
}

const STACK_BASE: u64 = 0x10_0000;
const STACK_SIZE: u64 = 0x10_0000; // 1 MiB
const STACK_TOP: u64 = STACK_BASE + STACK_SIZE;
pub const INITIAL_SP: u64 = FRAME_TOP - 4;
const STUB_BASE: u64 = 0x7FF0_0000_0000;
const STUB_BASE_32: u64 = 0x7FF0_0000;
const HEAP_BASE: u64 = 0x500_0000;
const TEB_VA: u64 = 0x7F00_0000;
/// The process heap handle. It is a mapped page we own, because a caller that
/// gets a handle from GetProcessHeap reads the heap header at handle-0x10 and
/// the heap flags inside it: an unmapped handle turns that read into a fault
/// the program never hits on a real machine.
const HEAP_VA: u64 = 0x5_0000;
const PEB_VA: u64 = 0x7F01_0000;
const EXIT_SENTINEL: u64 = 0xDEAD_0000;

/// The return address the modeled loader frame holds. It sits in the same page
/// as EXIT_SENTINEL, but reaching it means something different: the entry point
/// returned to the loader instead of exiting.
const LOADER_RETURN: u64 = 0xDEAD_0010;
const SEH_RETURN: u64 = 0xDEAD_1000;
const INITTERM_RETURN: u64 = 0xDEAD_2000;
const VEH_RETURN: u64 = 0xDEAD_3000;
const CALL_GUEST_RETURN: u64 = 0xDEAD_6000;
const GUEST_SCRATCH: u64 = 0xDEAD_6100;
const SEH_SCRATCH: u64 = 0xDEAD_7000;
/// The exception frame a real thread already has installed when it starts: the
/// one the loader puts there to end the thread. It belongs to the emulator, not
/// to the program. Programs walk the chain from fs:[0] to find their caller's
/// frame - packer stubs do it constantly - and a zero there is the one value
/// that cannot be right, because it makes the walk land on null.
const SEH_BASE_FRAME: u64 = 0x7F00_4000;
const SEH_BASE_HANDLER: u64 = 0x7F00_5000;
const VEH_SCRATCH: u64 = 0xDEAD_4000;

pub fn shannon(b: &[u8]) -> f64 {
    if b.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for x in b {
        counts[*x as usize] += 1;
    }
    let n = b.len() as f64;
    let mut h = 0.0;
    for c in counts {
        if c > 0 {
            let p = c as f64 / n;
            h -= p * p.log2();
        }
    }
    h
}

pub fn is_stack_region(va: u64) -> bool {
    va >= STACK_BASE && va < STACK_TOP
}

// ---------------------------------------------------------------- memory

pub struct Memory {
    pages: HashMap<u64, Box<[u8; PAGE as usize]>>,
    /// access flags per page: read, write, execute
    prot: HashMap<u64, u8>,
    /// when true a write to a page without write access faults inside the
    /// emulated program; when false the write is allowed and counted, which is
    /// how a fixture is measured before enforcement is turned on for it
    pub enforce: bool,
    /// accesses that would have faulted under the flags, and the first sites
    pub perm_hits: u64,
    pub perm_sites: Vec<(u64, u64, String)>,
    /// pages written after load (for write-then-execute detection)
    dirty: HashSet<u64>,
    /// one bit per byte of every page the run has written, so "was this
    /// address written" is exact rather than page-granular
    written_bits: HashMap<u64, Box<[u64; 64]>>,
    /// byte ranges the program wrote after load, merged; used to tell "this is
    /// code the program produced" from "this is a page that happens to be dirty"
    written: Vec<(u64, u64)>,
    /// how many write calls happened since load: the unpacking window uses this
    /// to tell "still decrypting" from "finished writing"
    writes: u64,
    /// the same count, without writes that only touch the emulated stack: a loop
    /// that pushes its own return address is not decrypting anything
    writes_heap: u64,
    /// rip of the instruction being executed, so a map can say who asked for it
    cur_rip: u64,
    /// pages mapped after load, with the instruction that mapped them
    map_log: Vec<(u64, u64)>,
    /// writes after load: (rip, address, first eight bytes as a value)
    write_log: std::collections::VecDeque<(u64, u64, u64, u64)>,
    /// writes that fell out of the ring
    write_log_dropped: u64,
    watch: Option<u64>,
    watch_hits: Vec<(u64, u64, u64, u64, u64)>,
    watch_count: u64,
    cur_step: u64,
    /// address the last data read came from, so a write can name the slot its
    /// value was loaded from: the one level of provenance a copy chain needs
    last_read: std::cell::Cell<Option<u64>>,
    /// the image range, so a read outside it is not a data reference
    img_lo: u64,
    img_hi: u64,
    /// the bytes the run executed as instructions, one bitmap per page: a read
    /// of a byte that never ran is data even when code shares its page, which a
    /// per-page rule cannot say
    exec_bits: HashMap<u64, Box<[u64; 64]>>,
    /// image data the run read before it executed it
    data_refs: std::cell::RefCell<Vec<(u64, u64, Vec<u8>)>>,
    /// every image address read before the run executed it, so an address past
    /// the cap is counted once rather than once per read
    data_refs_seen: std::cell::RefCell<HashSet<u64>>,
    /// distinct addresses that fell past DATA_REFS_CAP
    data_refs_dropped: std::cell::Cell<u64>,
    last_read_rip: std::cell::Cell<Option<u64>>,
    /// recent writes with their provenance: (step, rip, address, value, source)
    prov: std::collections::VecDeque<(u64, u64, u64, u64, u64, Option<u64>)>,
    /// how many writes the provenance ring keeps. A Themida-length copy chain
    /// spans far more writes than the default holds, so the depth is a knob.
    prov_cap: usize,
    /// writes the ring dropped because it was full. A chain that stops early is
    /// only honest when this says whether the history was lost.
    prov_wraps: u64,
    mz_hits: Vec<(u64, u64, u64, Vec<u8>)>,
    /// highest address stored to inside the thread stack, with the step and the
    /// rip that wrote it
    pub stack_write_high: Option<(u64, u64, u64)>,
    /// recent writes inside the thread stack: address, step, rip
    pub stack_writes: Vec<(u64, u64, u64)>,
    /// the stack write ring dropped entries
    pub stack_writes_capped: bool,
}

impl Default for Memory {
    /// A fresh memory enforces page protection: a write to a page without write
    /// access is a fault in the emulated program, which is what a real loader
    /// gives it. `soft()` gives the same memory with the check recorded only.
    fn default() -> Self {
        Memory { pages: HashMap::new(), prot: HashMap::new(), enforce: true, perm_hits: 0, perm_sites: Vec::new(), dirty: HashSet::new(), written_bits: HashMap::new(), written: Vec::new(), writes: 0, writes_heap: 0, cur_rip: 0, map_log: Vec::new(), write_log: std::collections::VecDeque::new(), write_log_dropped: 0, watch: None, watch_hits: Vec::new(), watch_count: 0, cur_step: 0, last_read: std::cell::Cell::new(None), img_lo: 0, img_hi: 0, exec_bits: HashMap::new(), data_refs: std::cell::RefCell::new(Vec::new()), data_refs_seen: std::cell::RefCell::new(HashSet::new()), data_refs_dropped: std::cell::Cell::new(0), last_read_rip: std::cell::Cell::new(None), prov: std::collections::VecDeque::new(), prov_cap: 8192, prov_wraps: 0, mz_hits: Vec::new(), stack_write_high: None, stack_writes: Vec::new(), stack_writes_capped: false }
    }
}

impl Memory {
    /// The same memory with protection recorded but not enforced, for measuring
    /// what a fixture would do on a machine that does enforce it.
    pub fn soft() -> Self {
        Memory { enforce: false, ..Memory::default() }
    }
    pub fn map(&mut self, va: u64, size: u64) {
        self.map_with(va, size, P_READ | P_WRITE);
    }

    /// Map pages with an explicit protection. A page already mapped keeps its
    /// protection: the loader maps the whole image first and then narrows each
    /// section, and narrowing must not be undone by a later map of the same page.
    pub fn map_with(&mut self, va: u64, size: u64, prot: u8) {
        let first = va / PAGE;
        let last = (va + size.saturating_sub(1)) / PAGE;
        for pg in first..=last {
            if !self.pages.contains_key(&pg) && self.cur_rip != 0 && self.map_log.len() < 64 {
                self.map_log.push((pg * PAGE, self.cur_rip));
            }
            self.pages.entry(pg).or_insert_with(|| Box::new([0; PAGE as usize]));
            self.prot.entry(pg).or_insert(prot);
        }
    }

    /// Change the protection of pages that are already mapped.
    pub fn set_prot(&mut self, va: u64, size: u64, prot: u8) {
        let first = va / PAGE;
        let last = (va + size.saturating_sub(1)) / PAGE;
        for pg in first..=last {
            if self.pages.contains_key(&pg) {
                self.prot.insert(pg, prot);
            }
        }
    }

    pub fn prot_of(&self, va: u64) -> u8 {
        self.prot.get(&(va / PAGE)).copied().unwrap_or(P_READ | P_WRITE)
    }

    /// Record an access the flags forbid, without stopping the run.
    fn note_perm(&mut self, addr: u64, what: &str) {
        self.perm_hits += 1;
        if self.perm_sites.len() < 64 && !self.perm_sites.iter().any(|(_, a, _)| *a == addr) {
            self.perm_sites.push((self.cur_rip, addr, what.to_string()));
        }
    }

    /// Walk back from the last write to the watched address through the slots
    /// its value came from: each link names the step, the instruction, the
    /// address written, the value and the slot that value was loaded from.
    pub fn chase(&self) -> (Vec<(u64, u64, u64, u64, u64, Option<u64>)>, Option<u64>, &'static str) {
        let Some(w) = self.watch else { return (Vec::new(), None, "no address watched") };
        let mut out: Vec<(u64, u64, u64, u64, u64, Option<u64>)> = Vec::new();
        let mut origin = None;
        let mut want = w;
        let mut before = u64::MAX;
        let mut end = "the link cap";
        for _ in 0..12 {
            let hit = self
                .prov
                .iter()
                .rev()
                .find(|(step, _, addr, _, _, _)| *addr == want && *step < before);
            let Some(&(step, rip, addr, value, src, src_rip)) = hit else {
                end = "a write the ring no longer holds";
                break;
            };
            out.push((step, rip, addr, value, src, src_rip));
            before = step;
            if src == 0 {
                origin = src_rip;
                end = "an instruction that computed the value";
                break;
            }
            if src == addr {
                origin = src_rip;
                end = "a self-reference, the value handed back to the slot it came from";
                break;
            }
            want = src;
        }
        (out, origin, end)
    }

    pub fn scan_pe_pages(&self) -> Vec<(u64, f64)> {
        let mut out = Vec::new();
        for p in self.dirty.iter() {
            let base = p * PAGE;
            if let Ok(b) = self.read(base, PAGE as usize) {
                if b.len() == PAGE as usize && b[0] == b'M' && b[1] == b'Z' {
                    out.push((base, shannon(&b)));
                }
            }
        }
        out.sort_by_key(|(a, _)| *a);
        out
    }

    pub fn is_mapped(&self, va: u64) -> bool {
        self.pages.contains_key(&(va / PAGE))
    }
    fn page(&mut self, va: u64) -> Option<&mut Box<[u8; PAGE as usize]>> {
        self.pages.get_mut(&(va / PAGE))
    }
    /// Mark one byte as written, allocating the page's bitmap on first use.
    fn mark_written(&mut self, va: u64) {
        let page = va / PAGE;
        let off = (va % PAGE) as usize;
        let bits = self
            .written_bits
            .entry(page)
            .or_insert_with(|| Box::new([0u64; 64]));
        bits[off / 64] |= 1u64 << (off % 64);
    }

    /// Whether the run has written this exact byte.
    pub fn was_written(&self, va: u64) -> bool {
        let page = va / PAGE;
        let off = (va % PAGE) as usize;
        self.written_bits
            .get(&page)
            .map(|bits| bits[off / 64] & (1u64 << (off % 64)) != 0)
            .unwrap_or(false)
    }

    /// Mark the bytes of one decoded instruction as executed.
    fn mark_exec(&mut self, va: u64, len: u64) {
        let page = va / PAGE;
        let off = (va % PAGE) as usize;
        let bits = self.exec_bits.entry(page).or_insert_with(|| Box::new([0u64; 64]));
        for i in 0..(len as usize).min(PAGE as usize - off) {
            let o = off + i;
            bits[o / 64] |= 1u64 << (o % 64);
        }
    }

    /// Whether the run has executed this byte as part of an instruction.
    pub fn was_executed(&self, va: u64) -> bool {
        let page = va / PAGE;
        let off = (va % PAGE) as usize;
        self.exec_bits
            .get(&page)
            .map(|bits| bits[off / 64] & (1u64 << (off % 64)) != 0)
            .unwrap_or(false)
    }

    /// How many addresses the run read as data and then executed. Counted over
    /// every address it read, including the ones past the list cap, and once per
    /// address: a decoder that reads its own encoded bytes and jumps into them
    /// is one address, not one per read.
    fn became_code(&self) -> u64 {
        self.data_refs_seen.borrow().iter().filter(|va| self.was_executed(**va)).count() as u64
    }

    pub fn write(&mut self, va: u64, data: &[u8]) -> Result<(), String> {
        if !data.is_empty() && is_stack_region(va) {
            let top = va + data.len() as u64 - 1;
            if self.stack_write_high.is_none_or(|(a, _, _)| top > a) {
                self.stack_write_high = Some((top, self.cur_step, self.cur_rip));
            }
            if self.stack_writes.len() < 8192 {
                self.stack_writes.push((va, self.cur_step, self.cur_rip));
            } else {
                self.stack_writes_capped = true;
            }
        }
        for i in 0..data.len() as u64 {
            self.mark_written(va + i);
        }
        if self.cur_rip != 0 {
            let mut v = 0u64;
            for (i, b) in data.iter().take(8).enumerate() {
                v |= (*b as u64) << (8 * i);
            }
            if self.write_log.len() >= WRITE_LOG_CAP {
                self.write_log.pop_front();
                self.write_log_dropped += 1;
            }
            self.write_log.push_back((self.cur_rip, va, v, data.len() as u64));
        }
        if self.watch.is_some() {
            let mut pv = 0u64;
            for (i, b) in data.iter().take(8).enumerate() {
                pv |= (*b as u64) << (8 * i);
            }
            let src = self.last_read.get().unwrap_or(0);
            let src_rip = self.last_read_rip.get();
            self.prov.push_back((self.cur_step, self.cur_rip, va, pv, src, src_rip));
            while self.prov.len() > self.prov_cap {
                self.prov.pop_front();
                self.prov_wraps += 1;
            }
        }
        if let Some(w) = self.watch {
            let end = va + data.len() as u64;
            if va <= w && w < end {
                self.watch_count += 1;
                let mut v = 0u64;
                for (i, b) in data.iter().take(8).enumerate() {
                    v |= (*b as u64) << (8 * i);
                }
                if self.watch_hits.len() >= 128 {
                    self.watch_hits.remove(0);
                }
                self.watch_hits.push((self.cur_step, self.cur_rip, va, v, data.len() as u64));
            }
        }
        let mut i = 0usize;
        while i < data.len() {
            let a = va + i as u64;
            let pgno = a / PAGE;
            let off = (a % PAGE) as usize;
            let take = (PAGE as usize - off).min(data.len() - i);
            let prot = self.prot.get(&pgno).copied().unwrap_or(P_READ | P_WRITE);
            if prot & P_WRITE == 0 {
                if self.enforce {
                    self.note_perm(a, "write to a read-only page (faulted)");
                    return Err(format!("write to read-only 0x{a:x}"));
                }
                self.note_perm(a, "write to a read-only page (allowed: not enforced)");
            }
            let pg = self.pages.get_mut(&pgno).ok_or_else(|| format!("write to unmapped {a:#x}"))?;
            pg[off..off + take].copy_from_slice(&data[i..i + take]);
            self.dirty.insert(pgno);
            i += take;
        }
        if data.len() >= 2 && (va & (PAGE - 1)) == 0 && data[0] == b'M' && data[1] == b'Z' && self.mz_hits.len() < 8 {
            let page = self.read(va, PAGE as usize).unwrap_or_default();
            self.mz_hits.push((self.cur_step, self.cur_rip, va, page));
        }
        self.writes += 1;
        if !is_stack_region(va) {
            self.writes_heap += 1;
        }
        self.record_written(va, data.len() as u64);
        Ok(())
    }

    /// Remember that [va, va+len) was written by the program itself. Ranges are
    /// merged when they touch, and the list is capped: a decryption loop writing
    /// a megabyte byte by byte must not grow this without bound.
    fn record_written(&mut self, va: u64, len: u64) {
        if len == 0 {
            return;
        }
        let (mut lo, mut hi) = (va, va + len);
        let mut i = 0;
        while i < self.written.len() {
            let (a, b) = self.written[i];
            if lo <= b + 16 && hi + 16 >= a {
                lo = lo.min(a);
                hi = hi.max(b);
                self.written.remove(i);
                continue;
            }
            i += 1;
        }
        if self.written.len() < 256 {
            self.written.push((lo, hi));
        }
    }

    pub fn write_at_load(&mut self, va: u64, data: &[u8]) -> Result<(), String> {
        for (i, b) in data.iter().enumerate() {
            let a = va + i as u64;
            let pg = self.page(a).ok_or_else(|| format!("load write to unmapped {a:#x}"))?;
            pg[(a % PAGE) as usize] = *b;
        }
        Ok(())
    }
    /// Contiguous runs of pages written after load, as (va, size), merged and
    /// capped so a big decryption buffer stays one region instead of many pages.
    pub fn dirty_regions(&self) -> Vec<(u64, u64)> {
        self.dirty_regions_filtered(&[])
    }

    /// Dirty runs, ignoring pages that fall inside any of the given spans (those
    /// pages are already in the image dump, so reporting them again would list
    /// the same recovered payload twice).
    pub fn dirty_regions_filtered(&self, spans: &[(u64, u64)]) -> Vec<(u64, u64)> {
        let mut pgs: Vec<u64> = self
            .dirty
            .iter()
            .copied()
            .filter(|pg| {
                let va = pg * PAGE;
                !spans.iter().any(|(sva, ssz)| va >= *sva && va < sva + ssz)
            })
            .collect();
        pgs.sort_unstable();
        let mut out: Vec<(u64, u64)> = Vec::new();
        for pg in pgs {
            let va = pg * PAGE;
            match out.last_mut() {
                Some((start, size)) if *start + *size == va => *size += PAGE,
                _ => out.push((va, PAGE)),
            }
        }
        out
    }
    /// Read memory without recording it. Instruction fetch and the analysis
    /// reads the emulator makes for the report come through here: the bytes at a
    /// code address are code before the run has executed them, so a fetch is not
    /// a data reference, and a report read must not invent one either.
    pub fn fetch(&self, va: u64, n: usize) -> Result<Vec<u8>, String> {
        self.raw(va, n)
    }

    fn raw(&self, va: u64, n: usize) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(n);
        for i in 0..n as u64 {
            let a = va + i;
            let pgno = a / PAGE;
            let pg = self.pages.get(&pgno).ok_or_else(|| format!("read from unmapped {a:#x}"))?;
            let prot = self.prot.get(&pgno).copied().unwrap_or(P_READ | P_WRITE);
            if prot & P_READ == 0 {
                return Err(format!("read from no-access 0x{a:x}"));
            }
            out.push(pg[(a % PAGE) as usize]);
        }
        Ok(out)
    }

    /// Read memory and record it as a data reference: an image address whose
    /// byte the run had not executed when it read it. The byte, not the page: a
    /// decoder's tables sit on the same page as its code, and a page rule calls
    /// those tables code and loses them.
    pub fn read(&self, va: u64, n: usize) -> Result<Vec<u8>, String> {
        let out = self.raw(va, n)?;
        if va >= self.img_lo && va < self.img_hi && !self.was_executed(va) {
            if self.data_refs_seen.borrow_mut().insert(va) {
                let mut log = self.data_refs.borrow_mut();
                if log.len() < DATA_REFS_CAP {
                    log.push((self.cur_step, va, out.clone()));
                } else {
                    self.data_refs_dropped.set(self.data_refs_dropped.get() + 1);
                }
            }
        }
        Ok(out)
    }
    pub fn read_int(&self, va: u64, n: usize) -> Result<u64, String> {
        self.last_read.set(Some(va));
        let b = self.read(va, n)?;
        let mut v = 0u64;
        for (i, x) in b.iter().enumerate() {
            v |= (*x as u64) << (8 * i);
        }
        Ok(v)
    }
    pub fn write_int(&mut self, va: u64, v: u64, n: usize) -> Result<(), String> {
        let b: Vec<u8> = (0..n).map(|i| (v >> (8 * i)) as u8).collect();
        self.write(va, &b)
    }
    pub fn read_cstr(&self, va: u64, wide: bool, max: usize) -> String {
        let mut out = String::new();
        if wide {
            for i in 0..max {
                let Ok(w) = self.read_int(va + 2 * i as u64, 2) else { break };
                if w == 0 {
                    break;
                }
                out.push(char::from_u32(w as u32).unwrap_or('\u{fffd}'));
            }
        } else {
            for i in 0..max {
                let Ok(b) = self.read_int(va + i as u64, 1) else { break };
                if b == 0 {
                    break;
                }
                out.push(b as u8 as char);
            }
        }
        out
    }
}

// ---------------------------------------------------------------- cpu

const RAX: usize = 0;
const RCX: usize = 1;
const RDX: usize = 2;
const RBX: usize = 3;
const RSP: usize = 4;
const RBP: usize = 5;
const RSI: usize = 6;
const RDI: usize = 7;

pub fn reg_index(name: &str) -> Option<usize> {
    let n = name.trim().to_ascii_lowercase();
    let n = match n.as_str() {
        "eax" | "ax" => "rax",
        "ecx" | "cx" => "rcx",
        "edx" | "dx" => "rdx",
        "ebx" | "bx" => "rbx",
        "esp" | "sp" => "rsp",
        "ebp" | "bp" => "rbp",
        "esi" | "si" => "rsi",
        "edi" | "di" => "rdi",
        other => other,
    };
    REG_NAMES.iter().position(|x| *x == n)
}

pub fn snapshot(r: &[u64; 16]) -> [u64; 16] {
    *r
}

pub fn regs_line(r: &[u64; 16]) -> String {
    let mut s = String::new();
    for (i, name) in REG_NAMES.iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        s.push_str(&format!("{name}={:#x}", r[i]));
    }
    s
}
const R8: usize = 8;
const R9: usize = 9;

pub const REG_NAMES: [&str; 16] = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
];

const POINTER_APIS: &[&str] = &[
    "VirtualAlloc",
    "VirtualAllocEx",
    "VirtualAllocExNuma",
    "GetProcAddress",
    "LoadLibraryA",
    "LoadLibraryW",
    "LoadLibraryExA",
    "LoadLibraryExW",
    "GetModuleHandleA",
    "GetModuleHandleW",
    "HeapAlloc",
    "LocalAlloc",
    "GlobalAlloc",
    "MapViewOfFile",
    "CreateFileMappingA",
    "CreateFileMappingW",
    "CreateFileA",
    "CreateFileW",
    "CreateToolhelp32Snapshot",
    "FindFirstFileA",
    "FindFirstFileW",
    "OpenProcess",
    "CreateThread",
    "GlobalLock",
    "LocalLock",
];

#[derive(Default)]
pub struct Cpu {
    pub regs: [u64; 16],
    pub rip: u64,
    pub cf: bool,
    pub df: bool,
    pub zf: bool,
    pub sf: bool,
    pub of: bool,
    pub pf: bool,
    pub fs_base: u64,
    pub last_error: u32,
    pub xmm: [u128; 16],
}

/// Map an iced Register to (gp index, byte offset in the 64-bit reg, byte size).
const FAKE_MODULE_SIZE: u64 = 0x40000;
const EXPORT_RVA: u64 = 0x400;
const INVERTED_TABLE_RVA: u64 = 0x108F0;

fn fake_module_bases(wide: bool) -> (u64, u64) {
    if wide { (0x7FEF_F000_0000, 0x7FEF_F100_0000) } else { (0x7E00_0000, 0x7E10_0000) }
}

fn entry_return(wide: bool) -> u64 {
    fake_module_bases(wide).1 + 0x1200
}

fn write_fake_pe_header(mem: &mut Memory, base: u64, wide: bool) -> Result<(), String> {
    mem.write_at_load(base, b"MZ")?;
    mem.write_at_load(base + 0x3C, &0x80u32.to_le_bytes())?;
    let nt = base + 0x80;
    mem.write_at_load(nt, b"PE\0\0")?;
    let machine: u16 = if wide { 0x8664 } else { 0x014C };
    let opt_size: u16 = if wide { 0xF0 } else { 0xE0 };
    mem.write_at_load(nt + 4, &machine.to_le_bytes())?;
    mem.write_at_load(nt + 20, &opt_size.to_le_bytes())?;
    mem.write_at_load(nt + 22, &0x2022u16.to_le_bytes())?;
    let opt = nt + 24;
    let magic: u16 = if wide { 0x20B } else { 0x10B };
    mem.write_at_load(opt, &magic.to_le_bytes())?;
    mem.write_at_load(opt + 0x38, &(FAKE_MODULE_SIZE as u32).to_le_bytes())?;
    let (count_off, dir_off) = if wide { (0x6C, 0x70) } else { (0x5C, 0x60) };
    mem.write_at_load(opt + count_off, &16u32.to_le_bytes())?;
    mem.write_at_load(opt + dir_off, &(EXPORT_RVA as u32).to_le_bytes())?;
    Ok(())
}

fn build_peb_ldr(mem: &mut Memory, bits: u8, exe_base: u64, exe_size: u64) -> Result<(), String> {
    let wide = bits != 32;
    let w: u64 = if wide { 8 } else { 4 };
    let (ntdll_base, k32_base): (u64, u64) = fake_module_bases(wide);
    let mods: [(u64, u64, &str); 3] = [
        (exe_base, exe_size, "image.exe"),
        (ntdll_base, FAKE_MODULE_SIZE, "ntdll.dll"),
        (k32_base, FAKE_MODULE_SIZE, "kernel32.dll"),
    ];
    for (b, _, _) in &mods[1..] {
        mem.map(*b, FAKE_MODULE_SIZE);
        write_fake_pe_header(mem, *b, wide)?;
    }
    let put = |mem: &mut Memory, va: u64, v: u64| -> Result<(), String> {
        mem.write_at_load(va, &v.to_le_bytes()[..w as usize])
    };
    let (ldr_off, ldr_lists, e_mem, e_init, e_base, e_size, e_full, e_name): (u64, u64, u64, u64, u64, u64, u64, u64) =
        if wide { (0x18, 0x10, 0x10, 0x20, 0x30, 0x40, 0x48, 0x58) } else { (0x0C, 0x0C, 0x08, 0x10, 0x18, 0x20, 0x24, 0x2C) };
    let ldr = PEB_VA + 0x200;
    let entry_at = |i: u64| PEB_VA + 0x300 + i * 0x100;
    let str_at = |i: u64| PEB_VA + 0x700 + i * 0x40;
    put(mem, PEB_VA + ldr_off, ldr)?;
    put(mem, TEB_VA + if wide { 0x60 } else { 0x30 }, PEB_VA)?;
    put(mem, PEB_VA + if wide { 0x10 } else { 0x08 }, exe_base)?;
    mem.write_at_load(ldr, &0x30u32.to_le_bytes())?;
    mem.write_at_load(ldr + 4, &1u32.to_le_bytes())?;
    for list in 0..3u64 {
        let head = ldr + ldr_lists + list * 2 * w;
        let off = [0, e_mem, e_init][list as usize];
        let links = |i: u64| entry_at(i) + off;
        let n = mods.len() as u64;
        put(mem, head, links(0))?;
        put(mem, head + w, links(n - 1))?;
        for i in 0..n {
            let next = if i + 1 < n { links(i + 1) } else { head };
            let prev = if i > 0 { links(i - 1) } else { head };
            put(mem, links(i), next)?;
            put(mem, links(i) + w, prev)?;
        }
    }
    for (i, (b, size, name)) in mods.iter().enumerate() {
        let i = i as u64;
        let e = entry_at(i);
        put(mem, e + e_base, *b)?;
        put(mem, e + e_size, *size)?;
        let utf16: Vec<u8> = name.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        mem.write_at_load(str_at(i), &utf16)?;
        for field in [e_full, e_name] {
            let us = e + field;
            mem.write_at_load(us, &(utf16.len() as u16).to_le_bytes())?;
            mem.write_at_load(us + 2, &(utf16.len() as u16 + 2).to_le_bytes())?;
            put(mem, us + if wide { 8 } else { 4 }, str_at(i))?;
        }
    }
    Ok(())
}

const CDECL_APIS: &[&str] = &[
    "malloc", "calloc", "realloc", "free", "memcpy", "memmove", "memset", "memcmp", "strlen", "strcmp",
    "_initterm", "_initterm_e", "__iob_func", "__acrt_iob_func",
    "strlen", "wcslen", "strcmp", "wcscmp", "strncmp", "wcsncmp", "_stricmp", "_strnicmp", "_wcsicmp", "_wcsnicmp", "strcpy", "wcscpy", "strcat", "wcscat", "strncpy", "strchr", "strrchr", "wcschr", "wcsrchr", "_errno", "_lock", "_unlock", "_onexit", "atexit",
];

fn ret_value(s: &str) -> Option<u64> {
    let t = s.trim().trim_start_matches("0x");
    let hex: String = t.chars().take_while(|c| c.is_ascii_hexdigit()).collect();
    if hex.is_empty() {
        return None;
    }
    u64::from_str_radix(&hex, 16).ok()
}

fn is_crt_dll(dll: &str) -> bool {
    let d = dll.to_ascii_lowercase();
    d.contains("msvcrt") || d.contains("msvcr") || d.contains("ucrt") || d.contains("vcruntime") || d.contains("crtdll")
}

#[derive(Clone, Copy)]
enum OutWidth {
    Word,
    Dword,
    Qword,
}

impl OutWidth {
    fn bytes(self, bits: u8) -> usize {
        match self {
            OutWidth::Word => (bits / 8) as usize,
            OutWidth::Dword => 4,
            OutWidth::Qword => 8,
        }
    }
}

/// The count a call may be cut to. Absent for a variadic callee, which takes as many as the body
/// passes, and for anything the table does not declare.
pub(crate) fn call_arg_count(dll: &str, name: &str) -> Option<usize> {
    if CDECL_APIS.contains(&name) || is_crt_dll(dll) {
        return None;
    }
    STDCALL_TABLE.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, c)| *c)
}

fn declared_args(dll: &str, name: &str) -> Option<usize> {
    if CDECL_APIS.contains(&name) || is_crt_dll(dll) {
        return Some(0);
    }
    STDCALL_TABLE.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, c)| *c)
}

const STDCALL_TABLE: &[(&str, usize)] = &[
    ("VirtualAlloc", 4),
    ("VirtualProtect", 4),
    ("VirtualFree", 3),
    ("ZwAllocateVirtualMemory", 6),
    ("ZwFreeVirtualMemory", 4),
    ("ZwProtectVirtualMemory", 5),
    ("NtAllocateVirtualMemory", 6),
    ("NtFreeVirtualMemory", 4),
    ("NtProtectVirtualMemory", 5),
    ("NtClose", 1),
    ("NtQueryInformationToken", 5),
    ("NtOpenThreadToken", 4),
    ("RtlInitUnicodeString", 2),
    ("RtlAddFunctionTable", 3),
    ("LdrLoadDll", 4),
    ("VirtualAllocEx", 5),
    ("VirtualProtectEx", 5),
    ("VirtualFreeEx", 4),
    ("WriteProcessMemory", 5),
    ("ReadProcessMemory", 5),
    ("CreateRemoteThread", 7),
    ("OpenProcess", 3),
    ("LoadLibraryA", 1),
    ("LoadLibraryW", 1),
    ("LoadLibraryExA", 3),
    ("LoadLibraryExW", 3),
    ("GetProcAddress", 2),
    ("RegisterClassA", 1),
    ("RegisterClassW", 1),
    ("RegisterClassExA", 1),
    ("RegisterClassExW", 1),
    ("SetDefaultDllDirectories", 1),
    ("GetModuleHandleA", 1),
    ("GetModuleHandleW", 1),
    ("GetModuleHandleExA", 3),
    ("GetModuleHandleExW", 3),
    ("CreateFileA", 7),
    ("CreateFileW", 7),
    ("ReadFile", 5),
    ("WriteFile", 5),
    ("CloseHandle", 1),
    ("Sleep", 1),
    ("ExitProcess", 1),
    ("GetModuleFileNameA", 3),
    ("GetSystemDirectoryA", 2),
    ("GetSystemDirectoryW", 2),
    ("GetWindowsDirectoryA", 2),
    ("GetWindowsDirectoryW", 2),
    ("GetTempPathA", 2),
    ("GetTempPathW", 2),
    ("GetModuleFileNameW", 3),
    ("GetEnvironmentVariableA", 3),
    ("GetEnvironmentVariableW", 3),
    ("SetEnvironmentVariableA", 2),
    ("SetEnvironmentVariableW", 2),
    ("GetFullPathNameA", 4),
    ("GetFullPathNameW", 4),
    ("GetUserDefaultLCID", 0),
    ("GetConsoleTitleA", 2),
    ("GetConsoleTitleW", 2),
    ("GetCurrentDirectoryA", 2),
    ("GetCurrentDirectoryW", 2),
    ("CreateToolhelp32Snapshot", 2),
    ("Process32First", 2),
    ("Process32Next", 2),
    ("GetSystemInfo", 1),
    ("GetAdaptersInfo", 2),
    ("GetSystemFirmwareTable", 4),
    ("IsDebuggerPresent", 0),
    ("GetTickCount", 0),
    ("GetLastError", 0),
    ("SetLastError", 1),
    ("GlobalAlloc", 2),
    ("GlobalFree", 1),
    ("HeapAlloc", 3),
    ("HeapCreate", 3),
    ("RtlMoveMemory", 3),
    ("RtlZeroMemory", 2),
    ("SetUnhandledExceptionFilter", 1),
    ("UnhandledExceptionFilter", 1),
    ("SetErrorMode", 1),
    ("SetThreadExecutionState", 1),
    ("EnterCriticalSection", 1),
    ("LeaveCriticalSection", 1),
    ("TryEnterCriticalSection", 1),
    ("InitializeCriticalSection", 1),
    ("InitializeCriticalSectionEx", 3),
    ("InitializeCriticalSectionAndSpinCount", 2),
    ("DeleteCriticalSection", 1),
    ("FreeLibrary", 1),
    ("FindClose", 1),
    ("FlushFileBuffers", 1),
    ("FreeEnvironmentStringsA", 1),
    ("FreeEnvironmentStringsW", 1),
    ("FlsAlloc", 1),
    ("FlsFree", 1),
    ("FlsGetValue", 1),
    ("FlsSetValue", 2),
    ("TlsAlloc", 0),
    ("TlsFree", 1),
    ("TlsGetValue", 1),
    ("TlsSetValue", 2),
    ("HeapFree", 3),
    ("HeapDestroy", 1),
    ("HeapSize", 3),
    ("HeapValidate", 3),
    ("HeapQueryInformation", 4),
    ("HeapSetInformation", 4),
    ("HeapReAlloc", 4),
    ("InitializeSListHead", 1),
    ("InterlockedFlushSList", 1),
    ("InterlockedIncrement", 1),
    ("InterlockedDecrement", 1),
    ("InterlockedExchange", 2),
    ("InterlockedExchangeAdd", 2),
    ("InterlockedCompareExchange", 3),
    ("InterlockedIncrement64", 1),
    ("InterlockedDecrement64", 1),
    ("InterlockedExchange64", 2),
    ("InterlockedExchangeAdd64", 2),
    ("InterlockedCompareExchange64", 3),
    ("GetSystemMetrics", 1),
    ("GetVersionExA", 1),
    ("GetVersionExW", 1),
    ("GetWindowTextA", 3),
    ("GetWindowTextW", 3),
    ("GetLocaleInfoA", 4),
    ("GetLocaleInfoW", 4),
    ("GetLocaleInfoEx", 4),
    ("GetStringTypeA", 5),
    ("GetStringTypeW", 4),
    ("GetStringTypeExA", 5),
    ("GetStringTypeExW", 5),
    ("GetDriveTypeA", 1),
    ("GetDriveTypeW", 1),
    ("GetKeyboardLayout", 1),
    ("GetAsyncKeyState", 1),
    ("GetClipboardData", 1),
    ("GetConsoleMode", 2),
    ("SetConsoleTextAttribute", 2),
    ("SetConsoleMode", 2),
    ("GetCPInfo", 2),
    ("IsValidCodePage", 1),
    ("IsValidLocale", 2),
    ("IsProcessorFeaturePresent", 1),
    ("LCMapStringA", 6),
    ("LCMapStringW", 6),
    ("LCMapStringEx", 9),
    ("LockFile", 5),
    ("UnlockFile", 5),
    ("SetEndOfFile", 1),
    ("SetFilePointer", 4),
    ("SetFilePointerEx", 4),
    ("RegCloseKey", 1),
    ("ReleaseDC", 2),
    ("ReleaseMutex", 1),
    ("WaitForSingleObject", 2),
    ("InternetCloseHandle", 1),
    ("_guard_check_icall", 1),
    ("__security_check_cookie", 1),
    ("DecodePointer", 1),
    ("EncodePointer", 1),
    ("GetACP", 0),
    ("GetCommandLineW", 0),
    ("GetCurrentProcessId", 0),
    ("GetCurrentThreadId", 0),
    ("GetEnvironmentStringsW", 0),
    ("GetFileType", 1),
    ("GetProcessHeap", 0),
    ("GetStartupInfoW", 1),
    ("GetStdHandle", 1),
    ("GetSystemTimeAsFileTime", 1),
    ("MultiByteToWideChar", 6),
    ("OpenThread", 3),
    ("QueryPerformanceCounter", 1),
    ("RegOpenKeyExW", 5),
    ("RegCreateKeyExW", 9),
    ("RegQueryValueExW", 6),
    ("SetThreadUILanguage", 1),
    ("VirtualQuery", 3),
    ("GetConsoleOutputCP", 0),
    ("SetConsoleCtrlHandler", 2),
    ("FillConsoleOutputAttribute", 5),
    ("GetConsoleScreenBufferInfo", 2),
    ("BrandingFormatString", 1),
    ("FormatMessageW", 7),
    ("GetVersion", 0),
    ("ReadConsoleW", 5),
    ("SetConsoleInputExeNameW", 1),
];

fn stdcall_table(name: &str) -> usize {
    STDCALL_TABLE.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, c)| *c).unwrap_or(0)
}

fn reg_part(r: Register) -> Option<(usize, u8, u8)> {
    use Register::*;
    let full = [RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8, R9, R10, R11, R12, R13, R14, R15];
    let d32 = [EAX, ECX, EDX, EBX, ESP, EBP, ESI, EDI, R8D, R9D, R10D, R11D, R12D, R13D, R14D, R15D];
    let w16 = [AX, CX, DX, BX, SP, BP, SI, DI, R8W, R9W, R10W, R11W, R12W, R13W, R14W, R15W];
    let b8 = [AL, CL, DL, BL, SPL, BPL, SIL, DIL, R8L, R9L, R10L, R11L, R12L, R13L, R14L, R15L];
    if let Some(i) = full.iter().position(|&x| x == r) {
        return Some((i, 0, 8));
    }
    if let Some(i) = d32.iter().position(|&x| x == r) {
        return Some((i, 0, 4));
    }
    if let Some(i) = w16.iter().position(|&x| x == r) {
        return Some((i, 0, 2));
    }
    if let Some(i) = b8.iter().position(|&x| x == r) {
        return Some((i, 0, 1));
    }
    match r {
        AH => Some((0usize, 1u8, 1u8)),
        CH => Some((1, 1, 1)),
        DH => Some((2, 1, 1)),
        BH => Some((3, 1, 1)),
        _ => Option::None,
    }
}

impl Cpu {
    fn read_reg(&self, r: Register) -> Result<u64, String> {
        let (i, off, size) = reg_part(r).ok_or_else(|| format!("unsupported register {r:?}"))?;
        let mask = if size == 8 { u64::MAX } else { (1u64 << (8 * size as u64)) - 1 };
        Ok((self.regs[i] >> (8 * off as u64)) & mask)
    }
    fn write_reg(&mut self, r: Register, v: u64) -> Result<(), String> {
        let (i, off, size) = reg_part(r).ok_or_else(|| format!("unsupported register {r:?}"))?;
        match (off, size) {
            (0, 8) => self.regs[i] = v,
            (0, 4) => self.regs[i] = v & 0xFFFF_FFFF, // 32-bit writes zero-extend
            _ => {
                let bits = 8 * size as u64;
                let mask = ((1u64 << bits) - 1) << (8 * off as u64);
                self.regs[i] = (self.regs[i] & !mask) | ((v << (8 * off as u64)) & mask);
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- report

#[derive(Serialize, Clone, Debug)]
pub struct ApiCall {
    pub step: u64,
    pub dll: String,
    pub name: String,
    pub args: String,
    pub ret: String,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct FakeFsEvent {
    pub op: String, // open/read/write/delete/attrs
    pub path: String,
    pub detail: String,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct FakeRegEvent {
    pub op: String, // open/create/set/query/close
    pub key: String,
    pub detail: String,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct MemEvent {
    pub op: String, // alloc/protect/heap
    pub addr: u64,
    pub size: u64,
    pub detail: String,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct FakeNetEvent {
    pub op: String, // connect/request/socket...
    pub target: String,
    pub detail: String,
}

#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StopClass {
    CleanExit,
    ExitedNonZero,
    ReturnedToLoader,
    StepLimit,
    CoverageLimit,
    UnsupportedInstruction,
    HandlerChainExhausted,
    StuckInstruction,
    FastFail,
    WaitingForInput,
    StackError,
    UserStop,
    WatchStop,
}

impl StopClass {
    pub fn label(self) -> &'static str {
        match self {
            StopClass::CleanExit => "the run finished",
            StopClass::ExitedNonZero => "the process left on its own terms with a non-zero exit code",
            StopClass::ReturnedToLoader => "the entry point returned to the loader, so the run did not finish",
            StopClass::StepLimit => "the step budget ran out",
            StopClass::CoverageLimit => "the interpreter could not follow the code",
            StopClass::UnsupportedInstruction => "the interpreter does not model an instruction the program used",
            StopClass::HandlerChainExhausted => "the program's own exception chain was exhausted",
            StopClass::StuckInstruction => "an instruction repeated with identical registers",
            StopClass::FastFail => "the program took a fast fail",
            StopClass::WaitingForInput => "the program is waiting for console input",
            StopClass::StackError => "the stack did not hold what the code expected",
            StopClass::UserStop => "an operator stopped the run",
            StopClass::WatchStop => "a watched address was written",
        }
    }
}

/// One control transfer a reader needs to see: where it came from, where it
/// went, and how it went.
#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct Transfer {
    pub step: u64,
    pub from: u64,
    pub to: u64,
    pub kind: &'static str,
    pub via: &'static str,
    pub to_written: bool,
    pub from_sec: Option<usize>,
    pub to_sec: Option<usize>,
    pub to_bytes: Vec<u8>,
}

/// One sampled window of execution activity, so a reader can see when the
/// interpreter stopped dominating and real code started.
#[derive(Serialize, Debug, Clone, Default)]
pub struct ExecWindow {
    pub step: u64,
    pub distinct: u64,
    pub busiest_va: u64,
    pub busiest_hits: u64,
}

/// How often one address ran, and when it first and last did.
#[derive(Serialize, Debug, Clone, Default)]
pub struct Watch {
    pub va: u64,
    pub hits: u64,
    pub first_step: Option<u64>,
    pub last_step: Option<u64>,
}

/// Image data the run read before it executed it: one entry per address, the
/// first time the run read it, with the step of that read.
///
/// `bytes` is exactly what that instruction read, not a padded machine word. A
/// four-byte read records four bytes; padding it to sixteen would report bytes
/// the run never touched, and a field must not carry a number it did not
/// measure.
///
/// The list keeps the first 4,096 distinct addresses, not the last 4,096. The
/// entries are a set of addresses, deduplicated by address, so a later read of
/// an address already listed adds nothing. The first touch of an address is the
/// one that puts the run on the path it took, and that path is what a reader is
/// trying to explain; the end of a run is already covered by `transfers` and
/// `watched`, which keep both ends. The cap counts addresses, not reads.
///
/// The cap is 4,096 because 256 bound in practice: the PECompact cmd sample
/// filled all 256 addresses before step 20 million and the run could not say how
/// many it had missed. `data_refs_dropped` now carries that count, so a capped
/// list never reads as a complete one.
#[derive(Serialize, Debug, Clone, Default)]
pub struct DataRef {
    pub step: u64,
    pub va: u64,
    pub bytes: Vec<u8>,
}

/// One import the image declares and what the run put in its slot.
///
/// `iat_va` is the address of the slot in the loaded image. `bound_va` is the
/// stub address the run hands out for that `dll!name`, written into the slot when
/// the image loads; None when no stub was written there. `step` is None when the
/// slot was filled at load, before the first instruction ran, and Some(n) when
/// the run itself filled it at step n.
#[derive(Serialize, Debug, Clone, Default)]
pub struct ImportSlot {
    pub dll: String,
    pub name: String,
    pub iat_va: u64,
    pub bound_va: Option<u64>,
    pub step: Option<u64>,
}

#[derive(Serialize, Debug, Default)]
pub struct EmuReport {
    pub packer_shapes: Vec<String>,
    /// anti-debug and anti-VM checks that fired, in step order, one entry per
    /// patch however many times the sample asked the question
    pub anti_analysis: Vec<antianalysis::Hit>,
    /// whether the run answered the checks the way a clean machine does
    /// (patched) or the way an analysed process does (unpatched)
    pub anti_analysis_patched: bool,
    pub watch_hits: Vec<(u64, u64, u64, u64, u64)>,
    pub watch_reads: Vec<(u64, u64, u64)>,
    pub mz_hits: Vec<(u64, u64, u64, Vec<u8>)>,
    pub mz_scan: Vec<(u64, f64, u8)>,
    pub reg_watch: Vec<(u64, u64, u64, u64)>,
    pub prov_chain: Vec<(u64, u64, u64, u64, u64, Option<u64>)>,
    pub prov_origin: Option<u64>,
    /// the ring dropped writes, so a chain that stops may have lost its history
    pub prov_truncated: bool,
    /// how many writes the provenance ring dropped over the run
    pub prov_dropped: u64,
    /// why the chain stopped: an instruction, a self-reference, the link cap,
    /// or a write the ring no longer holds
    pub prov_end: String,
    pub probe_hits: Vec<(u64, u64, u64)>,
    pub watch_count: u64,
    pub stop_reason: String,
    pub steps: u64,
    pub api_calls: Vec<ApiCall>,
    pub watchdog: Vec<crate::watchdog::Event>,
    pub stack_leaks: Vec<String>,
    pub stack_audit: String,
    pub watchdog_dropped: u64,
    pub files: Vec<FakeFsEvent>,
    pub registry: Vec<FakeRegEvent>,
    pub network: Vec<FakeNetEvent>,
    pub mutexes: Vec<String>,
    pub processes: Vec<String>,
    pub unpack_events: Vec<String>,
    pub mem_events: Vec<MemEvent>,
    pub unsupported: Vec<String>,
    /// values the run had to invent because an API it called returned failure
    pub synthetic: Vec<String>,
    /// 32-bit exception dispatches the emulator performed itself
    pub seh: Vec<String>,
    /// the instruction the last emulated exception was raised at
    pub fault_rip: Option<u64>,
    /// the eight bytes at the faulting instruction, as they stood at the fault
    pub fault_bytes: Option<Vec<u8>>,
    /// (instruction, effective address) that sent execution out of the image
    pub stop_slot: Option<(u64, u64)>,
    /// rsp at the stop and the word it points at
    pub stop_stack: Option<(u64, u64)>,
    /// the highest address the run stored to inside the thread stack, with the
    /// step and the rip that wrote it
    pub stack_write_high: Option<(u64, u64, u64)>,
    /// the instruction that produced an unmapped transfer target, its text, and
    /// where the target came from: a register, a memory slot, or the stack
    pub stop_transfer: Option<(u64, String, String)>,
    /// the last write that covered the slot at rsp: address, step, rip
    pub stop_stack_write: Option<(u64, u64, u64)>,
    /// the stack write ring dropped entries, so an absent write is not proof
    /// that the slot was never written
    pub stop_stack_write_capped: bool,
    /// the write ring dropped entries, so an absent write in write_log is not
    /// proof that the address was never written
    pub write_log_capped: bool,
    /// how many writes fell out of the ring; 0 when write_log is the whole run
    pub write_log_dropped: u64,
    /// how many 32-bit exception dispatches the emulator actually performed,
    /// which is not the same as whether the seh report has lines in it
    pub seh_dispatches: u64,
    /// the run returned to the loader's return address instead of exiting
    pub returned_to_loader: bool,
    /// the stack pointer the run started with, which the frame lines describe
    pub initial_sp: u64,
    /// the initial thread frame, one line per slot or region: which slots are
    /// modelled and which are left zero, so a partial frame is never read as a
    /// complete one
    pub thread_frame: Vec<String>,
    /// the same frame as data, for a reader that asks about an address
    pub frame_slots: Vec<FrameSlot>,
    /// why the run stopped, as a class set where the stop is set, so nothing
    /// has to infer it from the sentence
    pub stop_class: Option<StopClass>,
    /// the code the program passed to ExitProcess or ExitThread, when it exited
    pub exit_code: Option<u32>,
    /// calls that returned failure only because the emulator does not implement
    /// them: name and count
    pub not_implemented: Vec<(String, u64)>,
    /// control transfers that crossed a section boundary or entered a page of
    /// written memory for the first time, ordered by step
    pub transfers: Vec<Transfer>,
    /// how many transfers the cap dropped from the middle
    pub transfers_dropped: u64,
    /// write-then-execute events as (step, address, length); None when the run
    /// kept no counts, Some(empty) when it kept them and none happened.
    ///
    /// One event per distinct address: the step is the first execution of an
    /// instruction whose first byte the run had written, the address is where it
    /// ran, and the length is that instruction's length, so a reader knows how
    /// much of the written bytes ran. Repeats of an address add nothing - the
    /// hand-off happens once - and a decryption loop would otherwise fill the
    /// list with the same address. The list keeps the first 4,096 distinct
    /// addresses and `wx_dropped` counts the rest, because the earliest hand-off
    /// is the one a reader is looking for and a capped list must not read as a
    /// complete one.
    pub wx_events: Option<Vec<(u64, u64, u64)>>,
    /// distinct addresses that fell past the wx_events cap; 0 when the list is
    /// the whole set
    pub wx_dropped: u64,
    /// the first bytes at each address a reader needs after the run, snapshotted
    /// while memory still exists
    pub code_at: Vec<(u64, Vec<u8>)>,
    /// one record per sampled step window
    pub exec_growth: Vec<ExecWindow>,
    /// execution counts for the addresses a reader asked about; None when the
    /// run kept no counts, Some(empty) when it kept them and no address was
    /// watched.
    ///
    /// What it covers: every address within 16 bytes of a target of a transfer
    /// the recording rule accepted - a transfer that crossed a section, entered
    /// memory the run had written, or left the image. That includes transfers
    /// whose record was dropped from the middle of `transfers`, so this list and
    /// that one do not cover the same set: `transfers` keeps 512 records,
    /// `watched` keeps every accepted target. What it does not cover is any
    /// address the run never transferred to, and address zero is never watched.
    /// There is no cap of its own; its size grows with the number of accepted
    /// transfers.
    pub watched: Option<Vec<Watch>>,
    /// image data the run read before it executed it
    pub data_refs: Option<Vec<DataRef>>,
    /// distinct addresses that fell past the data_refs cap; 0 when the list is
    /// the whole set
    pub data_refs_dropped: u64,
    /// how many of those addresses the run executed after reading them, counted
    /// over the dropped ones too and once per address. The entry keeps the step
    /// of the read, because at that step the run did read it as data; this is
    /// what stops a reader from taking the whole list for tables and strings
    pub data_refs_became_code: u64,
    /// every import the image declares, in table order, each with the slot it
    /// occupies and the stub address the run put there
    pub imports: Vec<ImportSlot>,
    /// code the stub wrote and ran inside its own section: not an entry point.
    /// Set by its own check, at the first precise write-then-execute target in
    /// the entry's section or one entered as an exception handler. Not derived
    /// from `handoff_return`, and the two can differ: see that field.
    pub oep_own_section: Option<u64>,
    /// the first byte the program wrote and the run executed inside the image
    /// after the oep step: where the stub's handoff came back to. An independent
    /// check from `oep_own_section` - this one does not care which section the
    /// address is in - so a written handoff elsewhere in the image sets this and
    /// not that, and the two agreeing on a sample is that sample's shape
    pub handoff_return: Option<u64>,
    pub img_trace: Vec<u64>,
    /// multi-API behavior chains detected after the run (injection, hollowing, persistence)
    pub chains: Vec<String>,
    pub summary: Vec<String>,
    /// SSE/AVX instructions skipped (no vector register file; values are not modeled)
    pub vector_skipped: u64,
    pub syscalls: Vec<String>,
    pub trace_capped: bool,
    /// every fake API stub the run created, one entry per name it asked for:
    /// (stub VA, dll, function). This is not the import table. `imports` is what
    /// the image declares, and a protected sample resolves hundreds of names
    /// through its own loader behind a handful of table entries, so the two
    /// counts answer different questions and can differ by two orders of
    /// magnitude (the PECompact cmd sample: 4 imports, 984 distinct names). The
    /// unpack rebuild uses this to turn the stubs the payload actually calls into
    /// real imports.
    pub api_stubs: Vec<(u64, String, String)>,
    /// true when the run entered the entry point's own section again after the
    /// OEP was hit in a different section: the stub called the recovered code
    /// and got control back, rather than jumping to it for good
    pub returned_after_oep: bool,
    /// steps executed inside each section, and the step at which the section was
    /// first entered: where the run actually spent its budget
    pub sec_exec: Vec<(String, u64, Option<u64>)>,
    /// distinct instruction addresses the run executed anywhere - image
    /// sections and the buffers the stub allocated for itself - counted before
    /// any eviction, so this is the run's coverage and not the size of the
    /// retained window. It is the same count the human summary prints, so the
    /// two never disagree; the per-section split is in sec_exec.
    pub distinct_exec: usize,
    /// the stack pointer range the run used, as (lowest, highest)
    pub esp_range: Option<(u64, u64)>,
    /// the first step at which the stack pointer left the thread stack, as (step, esp)
    pub esp_off_stack: Option<(u64, u64)>,
    /// the last instructions before the stop: (rip, rax, rdx, r11)
    pub recent: Vec<(u64, u64, u64, u64)>,
    /// pages mapped after load, with the instruction that mapped them
    pub map_events: Vec<(u64, u64)>,
    /// the last effective addresses of memory operands: (rip, address)
    pub ea_log: Vec<(u64, u64)>,
    /// the newest executed steps as (step, rip), oldest first, at most 200,000 of
    /// them; exec_ring_dropped counts the ones that fell out, so a full ring never
    /// passes for the whole run.
    ///
    /// None when the run kept no step history: the ring is recorded and exported
    /// only when the step trace is on, because 200,000 pairs is several megabytes
    /// of JSON that an ordinary report does not need.
    pub exec_ring: Option<Vec<(u64, u64)>>,
    /// how many steps fell out of the execution ring; 0 when the ring holds the
    /// whole run, and 0 when no ring was kept
    pub exec_ring_dropped: u64,
    /// the newest writes after load: (rip, address, value, byte count), oldest
    /// first, at most 200,000 of them; write_log_dropped counts the ones that
    /// fell out
    pub write_log: Vec<(u64, u64, u64, u64)>,
    /// every executed step with its pre and post machine state, for the independent audit
    pub step_states: Vec<crate::audit::Step>,
    /// every store the run attempted, including the ones the log dropped
    pub writes: u64,
    /// accesses the page flags forbid: with enforcement on this is a fault the
    /// program saw, with it off it is a write a real loader would have refused
    pub perm_faults: u64,
    /// the first sites that would fault: (rip, address, what)
    pub perm_sites: Vec<(u64, u64, String)>,
    /// the last few instructions that changed each register: (index, rip, value)
    pub reg_last: Vec<(usize, u64, u64)>,
    /// live memory at the end of the run, when DON_EMU_DUMP asked for it
    pub dump: Option<(u64, Vec<u8>)>,
    pub alloc_dump: Option<(u64, Vec<u8>)>,
    /// live instructions decoded at the end of the run, when DON_EMU_ASM asked
    pub disasm: Vec<String>,
}

// ---------------------------------------------------------------- emulator

const QUIET_STEPS: u64 = 2_000_000;
const COVERAGE_SAMPLE_STEPS: u64 = 1_000_000;

#[derive(Clone, Copy)]
struct GuestCall {
    saved_ebp: u64,
    frame_ebp: u64,
    ret_addr: u64,
    ret_rsp: u64,
    expect_rsp: u64,
    phase: u8,
    table: u64,
    idx: i32,
    level: i32,
    record: u64,
    context: u64,
    dispatcher: u64,
}


pub struct Emu {
    /// the newest executed steps as (step, rip), oldest first
    exec_ring: std::collections::VecDeque<(u64, u64)>,
    /// steps that fell out of the ring
    exec_ring_dropped: u64,
    /// how many steps the ring keeps; EXEC_RING_CAP in a run, small in a test
    exec_ring_cap: usize,
    pub mem: Memory,
    pub cpu: Cpu,
    pub bits: u8,
    img_base: u64,
    img_size: u64,
    arg_seen: std::cell::Cell<usize>,
    extra_exports: std::collections::BTreeSet<String>,
    /// stub VA -> (dll, name)
    apis: HashMap<u64, (String, String)>,
    /// fake module handle -> module name, so GetProcAddress can name its dll
    handles: HashMap<u64, String>,
    crt_vars: HashMap<String, u64>,
    next_stub: u64,
    heap_next: u64,
    next_handle: u64,
    tls_slots: HashMap<u32, u64>,
    fls_slots: HashMap<u32, u64>,
    next_tls_index: u32,
    next_fls_index: u32,
    crit_counts: HashMap<u64, u32>,
    /// handle -> fake file (path, content, cursor)
    files: HashMap<u64, (String, Vec<u8>, usize)>,
    steps: u64,
    max_steps: u64,
    oep_window: u64,
    last_heap_write: u64,
    step_ceiling: u64,
    report: EmuReport,
    watchdog: crate::watchdog::Watchdog,
    executed_dirty: HashSet<u64>,
    /// pages whose first entry after being written has already been recorded
    written_pages_seen: HashSet<u64>,
    /// the first 256 recorded transfers, kept in step order
    transfers_head: Vec<Transfer>,
    /// the last 256 recorded transfers
    transfers_tail: std::collections::VecDeque<Transfer>,
    /// how many recorded transfers the cap dropped from the middle
    transfers_dropped: u64,
    /// addresses at which the run has already executed a byte it wrote, so a
    /// loop over written code records the hand-off once
    wx_seen: HashSet<u64>,
    /// write-then-execute events as (step, address, instruction length)
    wx_events: Vec<(u64, u64, u64)>,
    /// distinct addresses that fell past WX_CAP
    wx_dropped: u64,
    /// addresses a reader asked to be counted: every recorded transfer target
    /// and the bytes after it
    watch_set: HashSet<u64>,
    /// hits, first step and last step for each watched address
    watch_counts: HashMap<u64, (u64, Option<u64>, Option<u64>)>,
    /// the page the last executed instruction was in, so the executed-page set
    /// is only touched when execution moves
    fake_fs: Vec<(String, Vec<u8>)>,
    fake_env: Vec<(String, String)>,
    stop: Option<String>,
    cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    /// unpacking mode: stop shortly after the first write-then-execute page
    pub unpack_armed: bool,
    oep_step: Option<u64>,
    oep_va: Option<u64>,
    handoff_return: Option<u64>,
    img_trace: Vec<u64>,
    img_pages: std::collections::HashSet<u64>,
    last_write_step: u64,
    /// true once the OEP came from an executed byte the program wrote itself,
    /// which is more trustworthy than the dirty-page guess
    oep_precise: bool,
    /// last executed addresses, kept only when DON_EMU_TRACE is set: diagnosing
    /// a stub that stops on an unexpected read needs to see where it came from
    trace: bool,
    /// when set, capture starts at this address instead of keeping a trailing ring
    trace_from: Option<u64>,
    trace_identity: Option<String>,
    trace_at: Option<u64>,
    trace_step: u64,
    /// print one line per string-copy (rep movs/stos): off by default, because a
    /// protector copies by hand hundreds of thousands of times and drowns out the
    /// trace it is printed into
    trace_copy: bool,
    trace_max: usize,
    step_log: bool,
    step_states: Vec<crate::audit::Step>,
    dump_spec: Option<(u64, usize)>,
    asm_spec: Option<(u64, usize)>,
    ring: Vec<(u64, [u64; 16], u8, String)>,
    shape: crate::packer_tail::Window,
    watch_reg: Option<usize>,
    call_stack: Vec<(u64, u64, u64)>,
    call_leaks: Vec<String>,
    calls_tracked: u64,
    rets_compared: u64,
    returns_matched: u64,
    cleanups_above: u64,
    returns_elsewhere: u64,
    watch_stop: Option<u64>,
    reg_src: [Option<u64>; 16],
    reg_rip: [u64; 16],
    prov_regs: [u64; 16],
    watch_log: Vec<(u64, u64, u64, u64)>,
    /// the entry point's own section, as (lo, hi) virtual addresses
    entry_span: Option<(u64, u64)>,
    /// the OEP landed outside the entry section, so a later return into that
    /// section means the stub called the payload instead of jumping to it
    oep_outside_entry: bool,
    returned_after_oep: bool,
    sec_ranges: Vec<(String, u64, u64)>,
    sec_code: Vec<bool>,
    no_entry: Vec<(u64, u64)>,
    entry_in_image_only: bool,
    sec_steps: Vec<u64>,
    sec_first: Vec<Option<u64>>,
    exec_rips: HashSet<u64>,
    /// insertion order behind exec_rips, so a full set drops the oldest address
    exec_order: std::collections::VecDeque<u64>,
    /// every distinct section address the run executed, counted before eviction
    exec_rips_seen: u64,
    /// insertion order behind exec_counts, same reason
    exec_count_order: std::collections::VecDeque<u64>,
    /// every distinct address the run executed, counted before eviction
    exec_counts_seen: u64,
    /// how many distinct addresses the window keeps; EXEC_CAP in a real run, and
    /// small in a test so eviction can be exercised without millions of steps
    exec_cap: usize,
    /// how many times each address ran, for the report: distinct addresses alone
    /// cannot tell a stub walking its decrypt loop from one hopping between a
    /// few addresses. Capped like exec_rips so a long run cannot eat memory.
    exec_counts: HashMap<u64, u64>,
    /// (steps, distinct addresses) every COVERAGE_SAMPLE_STEPS, newest last, so a
    /// run that ends at the step budget can say whether it was still finding new
    /// code or going round a set it had already covered
    cov_samples: Vec<(u64, usize)>,
    esp_lo: u64,
    esp_hi: u64,
    esp_out: Option<(u64, u64)>,
    /// steps between two coverage samples
    cov_every: u64,
    last_rip: u64,
    last_regs: [u64; 8],
    spin_streak: u64,
    /// the longest run of one address with identical registers, kept for the
    /// report so a run that ends at the step budget can say what it was doing
    spin_max: u64,
    /// the longest run of one address whatever the registers were: a tight loop
    /// whose state advances every pass shows up here and not in spin_max
    same_rip_max: u64,
    same_rip_run: u64,
    zero_api: Option<(u64, String)>,
    synthetic_used: usize,
    seh_used: usize,
    veh_handlers: Vec<u64>,
    veh_used: usize,
    veh_pending: bool,
    defer_return: bool,
    in_api: bool,
    call_guest_depth: u8,
    guest_calls: Vec<GuestCall>,
    seh_last: Option<(u64, u64)>,
    seh_context: u64,
    /// the frame the last fault was dispatched from, so a handler that declines
    /// can unlink it from the chain the way __except_handler3 does
    seh_frame: u64,
    seh_fault_rip: u64,
    seh_tried: Vec<u64>,
    oep_own_section: Option<u64>,
    seh_handlers: Vec<u64>,
    in_handler: bool,
    initterm_queue: Vec<u64>,
    initterm_ret: u64,
    seh_step: u64,
    handler_faults: u32,
    recent: std::collections::VecDeque<(u64, u64, u64, u64)>,
    ea_log: std::cell::RefCell<std::collections::VecDeque<(u64, u64)>>,
    watch_reads: std::cell::RefCell<Vec<(u64, u64, u64)>>,
    probe: Option<u64>,
    probe_hits: std::cell::RefCell<Vec<(u64, u64, u64)>>,
    reg_last: [std::collections::VecDeque<(u64, u64)>; 16],
    prev_regs: [u64; 16],
    /// the anti-analysis patch set: true answers every check the way a clean
    /// machine would, false the way an analysed process would
    anti_analysis: bool,
    /// patch ids already recorded, so a loop that asks the same question a
    /// thousand times is one line in the report
    aa_seen: HashSet<String>,
    /// (step, value) each clock source returned last, for the delta a timing
    /// check measures
    aa_last_tsc: Option<(u64, u64)>,
    aa_last_qpc: Option<(u64, u64)>,
    aa_last_tick: Option<(u64, u64)>,
    /// registry handles opened for a virtual-machine artifact -> (patch id, the
    /// value a query on that handle answers with)
    reg_artifact: HashMap<u64, (String, String)>,
}

fn fake_bait() -> Vec<(String, Vec<u8>)> {
    let mk = |label: &str| -> Vec<u8> {
        format!("DON-FAKE-{label}: decoy content generated by the emulator. Nothing here is real.").into_bytes()
    };
    vec![
        ("C:\\Users\\Sandbox\\AppData\\Roaming\\Google\\Chrome\\User Data\\Default\\Login Data".into(), mk("CHROME-LOGINS")),
        ("C:\\Users\\Sandbox\\AppData\\Roaming\\Google\\Chrome\\User Data\\Default\\Cookies".into(), mk("CHROME-COOKIES")),
        ("C:\\Users\\Sandbox\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\default\\logins.json".into(), mk("FIREFOX-LOGINS")),
        ("C:\\Users\\Sandbox\\AppData\\Roaming\\Electrum\\wallets\\default_wallet".into(), mk("BTC-WALLET")),
        ("C:\\Users\\Sandbox\\AppData\\Roaming\\wallet.dat".into(), mk("BTC-CORE-WALLET")),
        ("C:\\Users\\Sandbox\\AppData\\Roaming\\Telegram Desktop\\tdata\\session".into(), mk("TELEGRAM-SESSION")),
        ("C:\\Users\\Sandbox\\AppData\\Roaming\\Discord\\Local Storage\\leveldb\\tokens.ldb".into(), mk("DISCORD-TOKENS")),
        ("C:\\Users\\Sandbox\\Desktop\\passwords.txt".into(), mk("SAVED-PASSWORDS")),
    ]
}

fn fake_env() -> Vec<(String, String)> {
    vec![
        ("USERPROFILE".into(), "C:\\Users\\Sandbox".into()),
        ("APPDATA".into(), "C:\\Users\\Sandbox\\AppData\\Roaming".into()),
        ("LOCALAPPDATA".into(), "C:\\Users\\Sandbox\\AppData\\Local".into()),
        ("TEMP".into(), "C:\\Users\\Sandbox\\AppData\\Local\\Temp".into()),
        ("USERNAME".into(), "Sandbox".into()),
        ("COMPUTERNAME".into(), "SANDBOX-PC".into()),
        ("SystemRoot".into(), "C:\\Windows".into()),
        ("PATH".into(), "C:\\Windows;C:\\Windows\\System32".into()),
    ]
}

impl Emu {
    pub fn set_cancel(&mut self, c: std::sync::Arc<std::sync::atomic::AtomicBool>) {
        self.cancel = Some(c);
    }

    /// Load a parsed PE and prepare the emulated process.
    /// switch on the step trace (the caller reads the env, never the emulator)
    pub fn with_trace(mut self, trace: bool, trace_from: Option<u64>) -> Self {
        self.trace = trace;
        self.trace_from = trace_from;
        if trace {
            if let Some(id) = &self.trace_identity {
                eprintln!("[emu trace] running binary {id}");
            }
        }
        self
    }

    /// record every execution of one address, keeping the most recent ones
    pub fn with_step_log(mut self, on: bool) -> Self {
        self.step_log = on;
        self
    }

    pub fn with_trace_identity(mut self, id: String) -> Self {
        self.trace_identity = Some(id);
        self
    }

    pub fn with_trace_max(mut self, n: usize) -> Self {
        self.trace_max = n.max(1);
        self
    }

    pub fn with_probe(mut self, rip: Option<u64>) -> Self {
        self.probe = rip;
        self
    }

    pub fn with_no_entry_ranges(mut self, ranges: Vec<(u64, u64)>) -> Self {
        self.no_entry = ranges;
        self
    }

    /// Restrict entry candidates to the image's own sections. Off by default: a
    /// payload written into memory the stub allocated is a real entry on the
    /// samples that do that, so only a caller that has a reason to exclude them
    /// turns this on.
    pub fn with_entry_in_image_only(mut self, on: bool) -> Self {
        self.entry_in_image_only = on;
        self
    }

    fn rip_in_image(&self, rip: u64) -> bool {
        self.sec_ranges.iter().any(|(_, lo, hi)| rip >= *lo && rip < *hi)
    }

    /// Turn the anti-debug and anti-VM patch set on (a clean machine's answers)
    /// or off (an analysed process's answers). The PEB, the heap header and the
    /// clocks are rewritten here, so the run starts with the values the sample
    /// will read.
    pub fn with_anti_analysis(mut self, on: bool) -> Self {
        self.anti_analysis = on;
        self.report.anti_analysis_patched = on;
        self.write_aa_flags();
        self
    }

    /// Whether this run answers with the patches on.
    pub fn anti_analysis(&self) -> bool {
        self.anti_analysis
    }

    /// The values the patch set owns inside memory the loader built: the PEB's
    /// BeingDebugged byte and NtGlobalFlag, and the heap header's Flags and
    /// ForceFlags. Written before the first instruction, never after, so a run
    /// reads one consistent answer.
    fn write_aa_flags(&mut self) {
        let wide = self.bits != 32;
        let being: u8 = if self.anti_analysis { 0 } else { 1 };
        let _ = self.mem.write_at_load(PEB_VA + 2, &[being]);
        let nt_global: u32 = if self.anti_analysis { 0 } else { 0x70 };
        let at = PEB_VA + if wide { 0xBC } else { 0x68 };
        let _ = self.mem.write_at_load(at, &nt_global.to_le_bytes());
        let (heap_flags, force_flags): (u32, u32) =
            if self.anti_analysis { (2, 0) } else { (0x5000_0062, 0x4000_0060) };
        let _ = self.mem.write_at_load(HEAP_VA + 0x0C, &heap_flags.to_le_bytes());
        let _ = self.mem.write_at_load(HEAP_VA + 0x10, &force_flags.to_le_bytes());
    }

    /// Record a check that fired, once per patch id.
    fn aa_hit(&mut self, id: &str, check: String, returned: String) {
        if !self.aa_seen.insert(id.to_string()) {
            return;
        }
        let h = antianalysis::hit(id, self.steps, check, returned);
        self.report.anti_analysis.push(h);
    }

    /// Note a read of a slot the patch set owns, so a sample that reads the PEB
    /// or the heap header directly - with no API call in between - still shows
    /// up in the report as a check that fired.
    fn note_aa_read(&mut self, a: u64) {
        let nt_global = PEB_VA + if self.bits != 32 { 0xBC } else { 0x68 };
        if a == PEB_VA + 2 {
            let v = if self.anti_analysis { 0 } else { 1 };
            self.aa_hit("debug.peb_being_debugged", format!("read at {a:#x}"), v.to_string());
        } else if a == nt_global {
            let v = if self.anti_analysis { 0 } else { 0x70 };
            self.aa_hit("debug.peb_nt_global_flag", format!("read at {a:#x}"), format!("{v:#x}"));
        } else if a == HEAP_VA + 0x0C || a == HEAP_VA + 0x10 {
            let (f, ff) = if self.anti_analysis { (2u32, 0u32) } else { (0x5000_0062, 0x4000_0060) };
            self.aa_hit("debug.heap_flags", format!("read at {a:#x}"), format!("Flags {f:#x}, ForceFlags {ff:#x}"));
        }
    }

    /// Advance one clock source and record the delta since its previous read.
    fn note_clock(&mut self, source: &str, value: u64) {
        let (last, id, name) = match source {
            "rdtsc" => (self.aa_last_tsc, "timing.rdtsc", "rdtsc"),
            "qpc" => (self.aa_last_qpc, "timing.qpc", "QueryPerformanceCounter"),
            _ => (self.aa_last_tick, "timing.tick_count", "GetTickCount"),
        };
        let returned = match last {
            Some((step, prev)) => {
                let delta = value.wrapping_sub(prev);
                let n = self.steps.saturating_sub(step).max(1);
                format!("{name} returned {value:#x}: delta {delta:#x} over {n} instruction(s)")
            }
            None => format!("{name} returned {value:#x}: first read, no delta yet"),
        };
        match source {
            "rdtsc" => self.aa_last_tsc = Some((self.steps, value)),
            "qpc" => self.aa_last_qpc = Some((self.steps, value)),
            _ => self.aa_last_tick = Some((self.steps, value)),
        }
        self.aa_hit(id, format!("{name} read"), returned);
    }

    pub fn with_watch_addr(mut self, addr: Option<u64>) -> Self {
        self.mem.watch = addr;
        self
    }

    pub fn with_watch_reg(mut self, reg: Option<usize>) -> Self {
        self.watch_reg = reg;
        self
    }

    pub fn with_watch_stop(mut self, n: Option<u64>) -> Self {
        self.watch_stop = n;
        self
    }

    /// How many writes the provenance ring keeps. The default holds a short
    /// copy chain; a packer that shuffles a value through thousands of stack
    /// slots needs more, and the report says when the ring dropped history.
    pub fn with_prov_cap(mut self, n: usize) -> Self {
        self.mem.prov_cap = n.max(16);
        self
    }

    fn write_out(&mut self, va: u64, value: u64, w: OutWidth) {
        let size = w.bytes(self.bits);
        let _ = self.mem.write_int(va, value, size);
    }

    pub fn with_trace_at(mut self, trace_at: Option<u64>) -> Self {
        self.trace_at = trace_at;
        self
    }

    /// start the trace at a step number, and dump live memory when asked
    pub fn with_debug(mut self, trace_step: u64, dump: Option<(u64, usize)>) -> Self {
        self.trace_step = trace_step;
        self.dump_spec = dump;
        self
    }

    /// also print one line per string-copy instruction
    pub fn with_trace_copy(mut self, on: bool) -> Self {
        self.trace_copy = on;
        self
    }

    pub fn with_asm(mut self, spec: Option<(u64, usize)>) -> Self {
        self.asm_spec = spec;
        self
    }

    pub fn load(p: &crate::pe_info::Parsed, max_steps: u64) -> Result<Self, String> {
        if p.headers.bits != 64 && p.headers.bits != 32 {
            return Err(format!("emulator supports 32-bit and 64-bit PEs (this is {}-bit)", p.headers.bits));
        }
        let mut mem = Memory::default();
        let base = p.headers.image_base;
        mem.map(base, p.headers.size_of_image as u64);
        // headers: the loader maps the whole first page from the file, not just
        // SizeOfHeaders, so whatever the file has between the end of the headers
        // and the page boundary is visible to the program. Petite stores the
        // original headers in that gap and reads them back from 0xffc in the page.
        let hdr_end = p.bytes.len().min(PAGE as usize);
        mem.write_at_load(base, &p.bytes[..hdr_end])?;
        for s in &p.sections {
            let dst = base + s.virtual_address as u64;
            let size = (s.virtual_size.max(s.raw_size) as u64).max(1);
            mem.map(dst, size);
            let src = (s.raw_offset as u64 / 0x200) * 0x200;
            let raw_end = (src as usize + s.raw_size as usize).min(p.bytes.len());
            if (src as usize) <= raw_end {
                mem.write_at_load(dst, &p.bytes[src as usize..raw_end])?;
            }
            // the section's own flags, the way the loader applies them: code is
            // readable and executable, data is writable, resources are read-only
            let mut prot = P_READ;
            if s.writable {
                prot |= P_WRITE;
            }
            if s.executable {
                prot |= P_EXEC;
            }
            mem.set_prot(dst, size, prot);
        }
        // the header pages are read-only once the loader has copied them
        let first_sec = p.sections.iter().map(|s| s.virtual_address as u64).min().unwrap_or(PAGE).max(PAGE);
        mem.set_prot(base, first_sec.min(p.headers.size_of_image as u64), P_READ);
        // stack + TEB/PEB
        mem.map(STACK_BASE, STACK_SIZE);
        mem.map(TEB_VA, PAGE * 4);
        mem.map(PEB_VA, PAGE);
        build_teb(&mut mem, p.headers.bits as u8)?;
        // the thread's own top-level exception frame, the one a real loader
        // installs before the program runs: next = end of chain, handler = ours.
        // fs:[0] points at it, so a program that walks the chain finds a frame
        // instead of a null.
        mem.map(SEH_BASE_FRAME, PAGE);
        mem.write_at_load(SEH_BASE_FRAME, &[0xFF, 0xFF, 0xFF, 0xFF])?; // next: end of chain
        mem.write_at_load(SEH_BASE_FRAME + 4, &(SEH_BASE_HANDLER as u32).to_le_bytes())?; // handler
        // the rest of the record: a walker reads the enclosing frame's EBP at +8
        // (and MSVC keeps its scope table at +8 and EBP at +0xc), so a record
        // that stops at 8 bytes lies about its own shape. Both slots get a stack
        // address, because a walker that reads either one expects a frame.
        mem.write_at_load(SEH_BASE_FRAME + 8, &((STACK_TOP - 0x100) as u32).to_le_bytes())?;
        mem.write_at_load(SEH_BASE_FRAME + 0xC, &((STACK_TOP - 0x100) as u32).to_le_bytes())?;
        mem.map(SEH_BASE_HANDLER, PAGE);
        mem.write_at_load(SEH_BASE_HANDLER, &[0xC3])?;
        if p.headers.bits == 32 {
            mem.write_at_load(TEB_VA, &(SEH_BASE_FRAME as u32).to_le_bytes())?;
        } else {
            mem.write_at_load(TEB_VA, &SEH_BASE_FRAME.to_le_bytes())?;
        }
        mem.map(EXIT_SENTINEL, PAGE * 4);
        mem.map(CALL_GUEST_RETURN, PAGE);
        mem.map(SEH_SCRATCH, PAGE * 2);
        build_peb_ldr(&mut mem, p.headers.bits as u8, base, p.headers.size_of_image as u64)?;
        mem.img_lo = base;
        mem.img_hi = base + p.headers.size_of_image as u64;

        // the entry point's own section, used to tell "called and returned" from
        // "jumped and never came back"
        let entry_rva = p.headers.entry_rva as u64;
        let entry_span = p
            .sections
            .iter()
            .find(|s| entry_rva >= s.virtual_address as u64 && entry_rva < s.virtual_address as u64 + s.virtual_size.max(s.raw_size) as u64)
            .map(|s| (base + s.virtual_address as u64, base + s.virtual_address as u64 + s.virtual_size.max(s.raw_size) as u64));

        let mut emu = Emu {
            mem,
            cpu: Cpu { rip: base + p.headers.entry_rva as u64, fs_base: TEB_VA, ..Default::default() },
            bits: p.headers.bits as u8,
            img_base: base,
            img_size: p.headers.size_of_image as u64,
            arg_seen: std::cell::Cell::new(0),
            extra_exports: Default::default(),
            apis: HashMap::new(),
            next_stub: if p.headers.bits == 32 { STUB_BASE_32 } else { STUB_BASE },
            heap_next: HEAP_BASE,
            next_handle: 0x1000,
            tls_slots: HashMap::new(),
            fls_slots: HashMap::new(),
            next_tls_index: 0,
            next_fls_index: 0,
            crit_counts: HashMap::new(),
            files: HashMap::new(),
            watchdog: crate::watchdog::Watchdog::new(),
            steps: 0,
            max_steps,
            oep_window: 0,
            last_heap_write: 0,
            step_ceiling: max_steps.saturating_mul(5).min(100_000_000),
            report: EmuReport {
                anti_analysis: Vec::new(),
                anti_analysis_patched: true,
                writes: 0,
                perm_faults: 0,
                perm_sites: Vec::new(),
                watch_hits: Vec::new(),
                watch_reads: Vec::new(),
                mz_hits: Vec::new(),
                mz_scan: Vec::new(),
                reg_watch: Vec::new(),
                prov_chain: Vec::new(),
                prov_origin: None,
                prov_truncated: false,
                prov_dropped: 0,
                prov_end: String::new(),
                probe_hits: Vec::new(),
                watch_count: 0,
                stop_reason: String::new(),
                steps: 0,
                step_states: Vec::new(),
                api_calls: Vec::new(),
                watchdog: Vec::new(),
                watchdog_dropped: 0,
                stack_leaks: Vec::new(),
                stack_audit: String::new(),
                files: Vec::new(),
                registry: Vec::new(),
                network: Vec::new(),
                mutexes: Vec::new(),
                vector_skipped: 0,
                syscalls: Vec::new(),
                processes: Vec::new(),
                packer_shapes: Vec::new(),
                unpack_events: Vec::new(),
                mem_events: Vec::new(),
                unsupported: Vec::new(),
                synthetic: Vec::new(),
                seh: Vec::new(),
                fault_rip: None,
                fault_bytes: None,
                stop_slot: None, stop_stack: None, stack_write_high: None, stop_transfer: None, stop_stack_write: None, stop_stack_write_capped: false, write_log_capped: false, write_log_dropped: 0, exec_ring: None, exec_ring_dropped: 0, seh_dispatches: 0, returned_to_loader: false, initial_sp: 0, thread_frame: Vec::new(), frame_slots: Vec::new(), stop_class: None, exit_code: None, not_implemented: Vec::new(), transfers: Vec::new(), transfers_dropped: 0, wx_events: None, wx_dropped: 0, code_at: Vec::new(), exec_growth: Vec::new(), watched: None, data_refs: None, data_refs_dropped: 0, data_refs_became_code: 0, imports: Vec::new(),
                oep_own_section: None,
                handoff_return: None,
                img_trace: Vec::new(),
                chains: Vec::new(),
                summary: Vec::new(),
                trace_capped: false,
                api_stubs: Vec::new(),
                returned_after_oep: false,
                sec_exec: Vec::new(),
                distinct_exec: 0,
                esp_range: None,
                esp_off_stack: None,
                recent: Vec::new(),
                map_events: Vec::new(),
                ea_log: Vec::new(),
                write_log: Vec::new(),
                reg_last: Vec::new(),
                dump: None,
                alloc_dump: None,
                disasm: Vec::new(),
            },
            executed_dirty: HashSet::new(),
            written_pages_seen: HashSet::new(),
            transfers_head: Vec::new(),
            transfers_tail: std::collections::VecDeque::new(),
            transfers_dropped: 0,
            wx_seen: HashSet::new(),
            wx_events: Vec::new(),
            wx_dropped: 0,
            watch_set: HashSet::new(),
            watch_counts: HashMap::new(),
            handles: HashMap::new(),
            crt_vars: HashMap::new(),
            fake_fs: fake_bait(),
            fake_env: fake_env(),
            stop: None,
            cancel: None,
            unpack_armed: false,
            oep_step: None,
            oep_va: None,
            handoff_return: None,
            img_pages: Default::default(),
            img_trace: Vec::new(),
            last_write_step: 0,
            oep_precise: false,
            // tracing is switched on by the caller (see with_trace): the emulation
            // layer itself must never read the host environment
            trace: false,
            trace_from: None,
            trace_identity: None,
            trace_at: None,
            trace_step: 0,
            trace_copy: false,
            trace_max: 256,
            step_log: false,
            step_states: Vec::new(),
            dump_spec: None,
            asm_spec: None,
            ring: Vec::new(),
            shape: Default::default(),
            watch_reg: None,
            call_stack: Vec::new(),
            call_leaks: Vec::new(),
            calls_tracked: 0,
            rets_compared: 0,
            returns_matched: 0,
            cleanups_above: 0,
            returns_elsewhere: 0,
            watch_stop: None,
            reg_src: [None; 16],
            reg_rip: [0; 16],
            prov_regs: [0; 16],
            watch_log: Vec::new(),
            entry_span,
            oep_outside_entry: false,
            returned_after_oep: false,
            sec_ranges: p
                .sections
                .iter()
                .map(|s| (s.name.clone(), base + s.virtual_address as u64, base + s.virtual_address as u64 + s.virtual_size as u64))
                .collect(),
            sec_code: p.sections.iter().map(|s| s.executable).collect(),
            no_entry: Vec::new(),
            entry_in_image_only: false,
            sec_steps: vec![0; p.sections.len()],
            sec_first: vec![None; p.sections.len()],
            exec_rips: HashSet::new(),
            exec_order: std::collections::VecDeque::new(),
            exec_rips_seen: 0,
            exec_count_order: std::collections::VecDeque::new(),
            exec_counts_seen: 0,
            exec_cap: EXEC_CAP,
            exec_counts: HashMap::new(),
            cov_samples: Vec::new(),
            cov_every: COVERAGE_SAMPLE_STEPS,
            esp_lo: u64::MAX,
            esp_hi: 0,
            esp_out: None,
            last_rip: 0,
            last_regs: [0; 8],
            spin_streak: 0,
            spin_max: 0,
            same_rip_max: 0,
            same_rip_run: 0,
            zero_api: None,
            synthetic_used: 0,
            seh_used: 0,
            veh_handlers: Vec::new(),
            veh_used: 0,
            veh_pending: false,
            defer_return: false,
            in_api: false,
            call_guest_depth: 0,
            guest_calls: Vec::new(),
            seh_last: None,
            seh_context: 0,
            seh_frame: 0,
            seh_fault_rip: 0,
            seh_tried: Vec::new(),
            oep_own_section: None,
            seh_handlers: Vec::new(),
            in_handler: false,
            seh_step: 0,
            handler_faults: 0,
            exec_ring: std::collections::VecDeque::new(),
            exec_ring_dropped: 0,
            exec_ring_cap: EXEC_RING_CAP,
            recent: std::collections::VecDeque::new(),
            ea_log: std::cell::RefCell::new(std::collections::VecDeque::new()),
            watch_reads: std::cell::RefCell::new(Vec::new()),
            probe: None,
            probe_hits: std::cell::RefCell::new(Vec::new()),
            reg_last: std::array::from_fn(|_| std::collections::VecDeque::new()),
            prev_regs: [0; 16],
            initterm_queue: Vec::new(),
            initterm_ret: 0,
            anti_analysis: true,
            aa_seen: HashSet::new(),
            aa_last_tsc: None,
            aa_last_qpc: None,
            aa_last_tick: None,
            reg_artifact: HashMap::new(),
        };
        emu.report.anti_analysis_patched = true;
        emu.write_aa_flags();
        // The frame the loader leaves before the first instruction. It is
        // installed here, once, and nothing later overwrites it: the frame the
        // report describes has to be the frame the run starts from.
        let (stack_reserve, stack_commit) = declared_stack(&p.bytes, p.headers.bits != 32);
        let frame = build_thread_frame(&mut emu.mem, p.headers.bits as u8, p.headers.is_dll, base, stack_reserve, stack_commit)?;
        emu.cpu.regs[RSP] = frame.sp;
        emu.cpu.regs[RBP] = 0;
        for reg in &frame.registers {
            match reg.reg {
                "rcx" => emu.cpu.regs[RCX] = reg.value,
                "rdx" => emu.cpu.regs[RDX] = reg.value,
                "r8" => emu.cpu.regs[R8] = reg.value,
                _ => {}
            }
        }
        emu.report.initial_sp = frame.sp;
        emu.report.thread_frame = frame.lines.clone();
        emu.report.frame_slots = frame.slots.clone();
        emu.mem.map(HEAP_BASE, 0x40_0000);
        // IAT: one stub VA per imported function
        for imp in p.imports.iter().chain(p.delay_imports.iter()) {
            let va = emu.stub_for(&imp.dll, &imp.name);
            let slot = if p.headers.bits == 32 { (va as u32).to_le_bytes().to_vec() } else { va.to_le_bytes().to_vec() };
            let iat_va = base + imp.iat_rva;
            emu.mem.write_at_load(iat_va, &slot)?;
            emu.report.imports.push(ImportSlot {
                dll: imp.dll.clone(),
                name: imp.name.clone(),
                iat_va,
                bound_va: Some(va),
                step: None,
            });
        }

        emu.publish_exports()?;
        if emu.bits != 32 {
            let (ntdll_base, _) = fake_module_bases(true);
            emu.apis.insert(ntdll_base + INVERTED_TABLE_RVA, ("ntdll.dll".into(), "RtlInsertInvertedFunctionTable".into()));
        }
        Ok(emu)
    }

    fn mapped_import_names(&self, base: u64) -> Vec<String> {
        let wide = self.bits != 32;
        let pw: usize = if wide { 8 } else { 4 };
        let rd = |va: u64, n: usize| self.mem.read_int(va, n).unwrap_or(0);
        if rd(base, 2) != 0x5A4D {
            return Vec::new();
        }
        let nt = base + rd(base + 0x3C, 4);
        if rd(nt, 4) != 0x4550 {
            return Vec::new();
        }
        let dir_off = if wide { 0x90 } else { 0x80 };
        let imp = rd(nt + dir_off, 4);
        if imp == 0 {
            return Vec::new();
        }
        let ord_flag = 1u64 << (pw * 8 - 1);
        let mut out = Vec::new();
        let mut desc = base + imp;
        for _ in 0..512 {
            let (oft, name, ft) = (rd(desc, 4), rd(desc + 12, 4), rd(desc + 16, 4));
            if name == 0 {
                break;
            }
            let thunks = base + if oft != 0 { oft } else { ft };
            for i in 0..8192u64 {
                let v = rd(thunks + i * pw as u64, pw);
                if v == 0 {
                    break;
                }
                if v & ord_flag == 0 {
                    let nm = self.mem.read_cstr(base + (v & 0x7FFF_FFFF) + 2, false, 200);
                    let ident = !nm.is_empty()
                        && nm.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                        && nm.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '@' | '?' | '$'));
                    if ident {
                        out.push(nm);
                    }
                }
            }
            desc += 20;
        }
        out
    }

    fn publish_payload_imports(&mut self) {
        let regions: Vec<u64> = self
            .report
            .mem_events
            .iter()
            .filter(|ev| ev.op == "ZwAllocateVirtualMemory" || ev.op == "NtAllocateVirtualMemory")
            .map(|ev| ev.addr)
            .collect();
        let before = self.extra_exports.len();
        for addr in regions {
            for name in self.mapped_import_names(addr) {
                self.extra_exports.insert(name);
            }
        }
        if self.extra_exports.len() != before {
            let _ = self.publish_exports();
        }
    }

    fn publish_exports(&mut self) -> Result<(), String> {
        let (ntdll_base, k32_base) = fake_module_bases(self.bits != 32);
        let extra: Vec<String> = self.extra_exports.iter().cloned().collect();
        let mut names: Vec<&str> = STDCALL_TABLE.iter().map(|(n, _)| *n).chain(CDECL_APIS.iter().copied()).chain(extra.iter().map(|s| s.as_str())).collect();
        names.sort_unstable();
        names.dedup();
        for (base, dll, is_nt) in [(ntdll_base, "ntdll.dll", true), (k32_base, "kernel32.dll", false)] {
            let list: Vec<&str> = names
                .iter()
                .copied()
                .filter(|n| (n.starts_with("Rtl") || n.starts_with("Nt") || n.starts_with("Zw") || n.starts_with("Ldr")) == is_nt)
                .collect();
            let n = list.len() as u64;
            let dir = base + EXPORT_RVA;
            let funcs = EXPORT_RVA + 0x28;
            let ords = funcs + n * 4;
            let name_ptrs = ords + n * 2;
            let mut text = name_ptrs + n * 4;
            let dll_name_rva = text;
            let mut z = dll.as_bytes().to_vec();
            z.push(0);
            self.mem.write_at_load(base + text, &z)?;
            text += dll.len() as u64 + 1;
            for (i, name) in list.iter().enumerate() {
                let i = i as u64;
                let stub = self.stub_for(dll, name);
                self.mem.write_at_load(base + funcs + i * 4, &((stub - base) as u32).to_le_bytes())?;
                self.mem.write_at_load(base + ords + i * 2, &(i as u16).to_le_bytes())?;
                self.mem.write_at_load(base + name_ptrs + i * 4, &(text as u32).to_le_bytes())?;
                let mut z = name.as_bytes().to_vec();
                z.push(0);
                self.mem.write_at_load(base + text, &z)?;
                text += name.len() as u64 + 1;
            }
            if text >= FAKE_MODULE_SIZE {
                return Err("fake export table does not fit its module".into());
            }
            self.mem.write_at_load(dir + 12, &(dll_name_rva as u32).to_le_bytes())?;
            self.mem.write_at_load(dir + 16, &1u32.to_le_bytes())?;
            self.mem.write_at_load(dir + 20, &(n as u32).to_le_bytes())?;
            self.mem.write_at_load(dir + 24, &(n as u32).to_le_bytes())?;
            self.mem.write_at_load(dir + 28, &(funcs as u32).to_le_bytes())?;
            self.mem.write_at_load(dir + 32, &(name_ptrs as u32).to_le_bytes())?;
            self.mem.write_at_load(dir + 36, &(ords as u32).to_le_bytes())?;
            let (_, dir_off) = if self.bits != 32 { (0, 0x70) } else { (0, 0x60) };
            self.mem.write_at_load(base + 0x80 + 24 + dir_off + 4, &((text - EXPORT_RVA) as u32).to_le_bytes())?;
        }
        Ok(())
    }

    fn c_units(&self, va: u64, wide: bool) -> Vec<u16> {
        let size = if wide { 2 } else { 1 };
        let mut out = Vec::new();
        while out.len() < 1 << 16 {
            match self.mem.read(va + (out.len() * size) as u64, size) {
                Ok(b) => {
                    let u = if wide { u16::from_le_bytes([b[0], b[1]]) } else { b[0] as u16 };
                    if u == 0 {
                        break;
                    }
                    out.push(u);
                }
                Err(_) => break,
            }
        }
        out
    }

    fn crt_string(&mut self, name: &str) -> u64 {
        let wide = name.starts_with("wcs") || name.starts_with("_wcs");
        let size = if wide { 2usize } else { 1 };
        let fold = |u: u16| if (b'A' as u16..=b'Z' as u16).contains(&u) { u + 32 } else { u };
        match name {
            "strlen" | "wcslen" => self.c_units(self.arg(0), wide).len() as u64,
            "strcmp" | "wcscmp" | "strncmp" | "wcsncmp" | "_stricmp" | "_strnicmp" | "_wcsicmp" | "_wcsnicmp" => {
                let limit = if name.contains('n') && name != "_stricmp" && name != "_wcsicmp" { self.arg(2) as usize } else { usize::MAX };
                let ci = name.starts_with('_');
                let mut a = self.c_units(self.arg(0), wide);
                let mut b = self.c_units(self.arg(1), wide);
                a.push(0);
                b.push(0);
                for i in 0..a.len().max(b.len()).min(limit) {
                    let (x, y) = (a.get(i).copied().unwrap_or(0), b.get(i).copied().unwrap_or(0));
                    let (x, y) = if ci { (fold(x), fold(y)) } else { (x, y) };
                    if x != y {
                        return if x < y { u64::MAX } else { 1 };
                    }
                    if x == 0 {
                        break;
                    }
                }
                0
            }
            "strcpy" | "wcscpy" | "strncpy" | "strcat" | "wcscat" => {
                let dst = self.arg(0);
                let mut src = self.c_units(self.arg(1), wide);
                let at = if name.ends_with("cat") { dst + (self.c_units(dst, wide).len() * size) as u64 } else { dst };
                if name == "strncpy" {
                    src.truncate(self.arg(2) as usize);
                }
                src.push(0);
                let bytes: Vec<u8> = src.iter().flat_map(|u| if wide { u.to_le_bytes().to_vec() } else { vec![*u as u8] }).collect();
                let _ = self.mem.write(at, &bytes);
                dst
            }
            "strchr" | "wcschr" | "strrchr" | "wcsrchr" => {
                let base = self.arg(0);
                let want = (self.arg(1) & if wide { 0xFFFF } else { 0xFF }) as u16;
                let mut units = self.c_units(base, wide);
                units.push(0);
                let hit = if name.contains("rchr") { units.iter().rposition(|u| *u == want) } else { units.iter().position(|u| *u == want) };
                hit.map(|i| base + (i * size) as u64).unwrap_or(0)
            }
            "_errno" => PEB_VA + 0xA90,
            "_onexit" => self.arg(0),
            _ => 0,
        }
    }

    fn push_mem_value(&self, ins: &iced_x86::Instruction) -> Option<u64> {
        let addr = crate::packer_tail::mem_addr(ins, &self.cpu.regs)?;
        let bytes = self.mem.read(addr, 4).ok()?;
        Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as u64)
    }

    fn stub_for(&mut self, dll: &str, name: &str) -> u64 {
        let key = (dll.to_ascii_lowercase(), name.to_string());
        if let Some((va, _)) = self.apis.iter().find(|(_, v)| **v == key) {
            return *va;
        }
        let va = self.next_stub;
        self.next_stub += 0x10;
        self.mem.map(va, 0x10);
        self.apis.insert(va, key);
        va
    }

    fn log_api(&mut self, dll: &str, name: &str, args: String, ret: String) {
        self.watchdog.observe_api(self.steps, name, &args, &ret);
        if self.report.api_calls.len() < 5000 {
            self.report.api_calls.push(ApiCall { step: self.steps, dll: dll.into(), name: name.into(), args, ret });
        } else {
            self.report.trace_capped = true;
        }
    }

    fn word(&self) -> usize {
        if self.bits == 32 { 4 } else { 8 }
    }

    /// How far the stack moves for a push or pop: the operand size the
    /// instruction actually uses, not the mode's default. `push word ptr [x]`
    /// moves two bytes in 32-bit mode, and moving four shifts every value above
    /// it by two - which is how a record walk ends up reading its own code.
    fn stack_step(&self, ins: &iced_x86::Instruction) -> usize {
        let d = ins.stack_pointer_increment().unsigned_abs() as usize;
        if d == 0 { self.word() } else { d }
    }

    fn arg(&self, n: usize) -> u64 {
        if n + 1 > self.arg_seen.get() {
            self.arg_seen.set(n + 1);
        }
        if self.bits == 32 {
            return self.mem.read_int(self.cpu.regs[RSP] + 4 + 4 * n as u64, 4).unwrap_or(0);
        }
        match n {
            0 => self.cpu.regs[RCX],
            1 => self.cpu.regs[RDX],
            2 => self.cpu.regs[8],
            3 => self.cpu.regs[9],
            _ => self.mem.read_int(self.cpu.regs[RSP] + 0x28 + 8 * (n as u64 - 4), 8).unwrap_or(0),
        }
    }

    /// Run until a stop condition. Returns the report.
    /// Run in unpacking mode, then dump the given image spans from live memory
    /// (mapped layout: virtual addresses, not file offsets). Returns
    /// (report, dump, oep_va). The dump is a memory snapshot for further
    /// static analysis, not a rebuilt PE: imports are not fixed.
    /// Fill the report every path exports. `run` and `run_and_dump` both call
    /// this and neither fills a report field itself: two fillers is how a field
    /// came to be set in one export and not the other, and how a null stopped
    /// meaning "not measured" while the run had measured it. Nothing that only
    /// one path can know belongs here; the dump bytes are added by the caller,
    /// because a dump is not a report field.
    fn fill_report(&mut self, r: &mut EmuReport) {
        r.stack_leaks = self.call_leaks.clone();
        r.api_stubs = self.apis.iter().map(|(va, (d, n))| (*va, d.clone(), n.clone())).collect();
        r.stack_audit = format!(
            "{} call(s) tracked and {} return(s) compared: {} returned to the address their call pushed, {} of those arrived with esp above entry (a callee that removes its own arguments), {} popped a value that is not mapped code, {} returned into mapped code by a different door (a call shape the audit does not track, such as a pushed return address followed by a jmp), and {} call(s) were still open at the stop - the audit restarts at every exception dispatch because a dispatch rewrites the stack",
            self.calls_tracked,
            self.rets_compared,
            self.returns_matched,
            self.cleanups_above,
            self.rets_compared.saturating_sub(self.returns_matched).saturating_sub(self.returns_elsewhere),
            self.returns_elsewhere,
            self.call_stack.len()
        );
        r.api_stubs.sort_by_key(|(va, _, _)| *va);
        r.watchdog = self.watchdog.events().to_vec();
        r.watchdog_dropped = self.watchdog.dropped();
        r.returned_after_oep = self.returned_after_oep;
        r.oep_own_section = self.oep_own_section;
        r.handoff_return = self.handoff_return;
        r.img_trace = self.img_trace.clone();
        r.sec_exec = self.sec_ranges.iter().enumerate().map(|(i, (n, _, _))| (n.clone(), self.sec_steps[i], self.sec_first[i])).collect();
        r.transfers = self.transfers_head.iter().cloned().chain(self.transfers_tail.iter().cloned()).collect();
        r.transfers_dropped = self.transfers_dropped;
        r.wx_events = Some(self.wx_events.clone());
        r.wx_dropped = self.wx_dropped;
        r.data_refs_dropped = self.mem.data_refs_dropped.get();
        r.data_refs_became_code = self.mem.became_code();
        r.data_refs = Some(
            self.mem
                .data_refs
                .borrow()
                .iter()
                .map(|(step, va, bytes)| DataRef { step: *step, va: *va, bytes: bytes.clone() })
                .collect(),
        );
        r.watched = Some(
            self.watch_counts
                .iter()
                .map(|(va, (hits, first, last))| Watch { va: *va, hits: *hits, first_step: *first, last_step: *last })
                .collect(),
        );
        r.distinct_exec = self.exec_counts_seen as usize;
        if self.esp_lo != u64::MAX {
            r.esp_range = Some((self.esp_lo, self.esp_hi));
        }
        let sp = self.cpu.regs[RSP];
        r.stop_stack = Some((sp, self.mem.read_int(sp, self.word() as usize).unwrap_or(0)));
        r.stack_write_high = self.mem.stack_write_high;
        let w = self.word() as u64;
        r.stop_stack_write = self
            .mem
            .stack_writes
            .iter()
            .rev()
            .find(|(va, _, _)| sp >= *va && sp < va + w)
            .copied();
        r.stop_stack_write_capped = self.mem.stack_writes_capped;
        r.seh_dispatches = self.seh_used as u64;
        r.write_log_capped = self.mem.write_log_dropped > 0;
        r.write_log_dropped = self.mem.write_log_dropped;
        r.esp_off_stack = self.esp_out;
        r.recent = self.recent.iter().copied().collect();
        if self.trace {
            r.exec_ring = Some(self.exec_ring.iter().copied().collect());
            r.exec_ring_dropped = self.exec_ring_dropped;
        }
        r.map_events = self.mem.map_log.clone();
        r.ea_log = self.ea_log.borrow().iter().copied().collect();
        r.write_log = self.mem.write_log.iter().copied().collect();
        r.watch_hits = self.mem.watch_hits.clone();
        r.watch_count = self.mem.watch_count;
        r.watch_reads = self.watch_reads.borrow().clone();
        r.mz_hits = self.mem.mz_hits.clone();
        r.mz_scan = self
            .mem
            .scan_pe_pages()
            .into_iter()
            .map(|(va, e)| {
                let kind = if va == self.img_base {
                    1u8
                } else if self.mem.map_log.iter().any(|(b, _)| *b == va) {
                    2u8
                } else {
                    0u8
                };
                (va, e, kind)
            })
            .collect();
        self.seh_chain_report(r);
        r.reg_watch = self.watch_log.clone();
        let (chain, origin, end) = self.mem.chase();
        r.prov_chain = chain;
        r.prov_origin = origin;
        r.prov_end = end.to_string();
        r.prov_dropped = self.mem.prov_wraps;
        r.prov_truncated = end.starts_with("a write the ring") && self.mem.prov_wraps > 0;
        r.probe_hits = self.probe_hits.borrow().clone();
        r.step_states = self.step_states.clone();
        r.writes = self.mem.writes;
        r.perm_faults = self.mem.perm_hits;
        r.perm_sites = self.mem.perm_sites.clone();
        r.dump = self.dump_spec.and_then(|(va, len)| self.mem.read(va, len).ok().map(|b| (va, b)));
        r.alloc_dump = self
            .oep_va
            .filter(|t| !self.sec_ranges.iter().any(|(_, lo, hi)| *t >= *lo && *t < *hi))
            .and_then(|t| {
                let lo = t & !0xFFF;
                self.mem.read(lo, 0x10000).ok().map(|b| (lo, b))
            });
        let ds = self.disasm_now();
        r.disasm = ds;
        r.reg_last = self
            .reg_last
            .iter()
            .enumerate()
            .flat_map(|(i, hist)| hist.iter().map(move |(rip, val)| (i, *rip, *val)))
            .collect();
        r.steps = self.steps;
        r.stop_reason = self.stop.clone().unwrap_or_else(|| "finished".into());
        if r.stop_class.is_none() && self.stop.is_none() {
            r.stop_class = Some(StopClass::CleanExit);
        }
        // A run that ends at the step budget says what it did with the steps.
        if let Some(note) = self.step_budget_note(&r.stop_reason) {
            r.stop_reason.push_str(&note);
        }
        detect_chains(r);
        r.summary = summarize(r);
    }

    pub fn run_and_dump(mut self, spans: &[(u64, u64)]) -> (EmuReport, Option<Vec<u8>>, Option<u64>, Vec<(u64, Vec<u8>)>) {
        self.unpack_armed = true;
        while self.stop.is_none() {
            if let Some(c) = &self.cancel {
                if c.load(std::sync::atomic::Ordering::Relaxed) {
                    self.report.stop_class = Some(StopClass::UserStop);
                    self.stop = Some(format!("stopped by user after {} instructions", self.steps));
                    break;
                }
            }
            if self.steps >= self.max_steps {
                let still_writing = self.mem.writes_heap > 0 && self.steps.saturating_sub(self.last_heap_write) < 2_000_000;
                if still_writing && self.max_steps < self.step_ceiling {
                    let before = self.max_steps;
                    self.max_steps = (self.max_steps * 2).min(self.step_ceiling);
                    self.report.unpack_events.push(format!(
                        "step budget raised from {before} to {} while the stub was still writing memory (last write at step {}, {} writes so far)",
                        self.max_steps, self.last_write_step, self.mem.writes
                    ));
                    continue;
                }
                self.report.stop_class = Some(StopClass::StepLimit);
                self.stop = Some(format!("step limit reached ({} instructions)", self.max_steps));
                break;
            }
            let watch = self.watch_reg.map(|i| (i, self.cpu.rip, self.cpu.regs[i]));
            let cur_rip = self.cpu.rip;
            self.step();
            if let Some(a) = self.mem.last_read.get() {
                self.note_aa_read(a);
            }
            self.note_stack();
            if self.mem.watch.is_some() {
                for i in 0..16 {
                    if self.cpu.regs[i] != self.prov_regs[i] {
                        self.prov_regs[i] = self.cpu.regs[i];
                        self.reg_src[i] = self.mem.last_read.get();
                        self.reg_rip[i] = cur_rip;
                    }
                }
            }
            if let Some((i, at, before)) = watch {
                let after = self.cpu.regs[i];
                if after != before {
                    self.watch_log.push((self.steps, at, before, after));
                    if self.watch_log.len() > 400 {
                        self.watch_log.remove(0);
                    }
                }
            }
            self.steps += 1;
            if let Some(n) = self.watch_stop {
                if self.mem.watch_count >= n {
                    self.report.stop_class = Some(StopClass::StepLimit);
                    self.report.stop_class = Some(StopClass::WatchStop);
                    self.stop = Some(format!("stopped after {n} write(s) to the watched address"));
                }
            }
        }
        self.print_trace();
        let oep_va = self.oep_va;
        let mut r = std::mem::take(&mut self.report);
        self.fill_report(&mut r);
        // Regions the program wrote that are not part of the loaded image: this is
        // where a crypter that allocates memory puts its decrypted payload.
        let mut extra: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut budget = 64usize * 1024 * 1024;
        for (va, size) in self.mem.dirty_regions_filtered(spans) {
            let take = size.min(16 * 1024 * 1024).min(budget as u64) as usize;
            if take == 0 {
                break;
            }
            if let Ok(d) = self.mem.read(va, take) {
                budget = budget.saturating_sub(take);
                extra.push((va, d));
            }
        }
        if r.unpack_events.is_empty() {
            return (r, None, None, extra);
        }
        let lo = spans.iter().map(|s| s.0).min().unwrap_or(0);
        let hi = spans.iter().map(|s| s.0 + s.1).max().unwrap_or(0);
        if hi <= lo || hi - lo > 512 * 1024 * 1024 {
            return (r, None, None, extra);
        }
        let mut buf = vec![0u8; (hi - lo) as usize];
        let mut any = false;
        for (va, sz) in spans {
            if let Ok(d) = self.mem.read(*va, *sz as usize) {
                let off = (*va - lo) as usize;
                if off + d.len() <= buf.len() {
                    buf[off..off + d.len()].copy_from_slice(&d);
                    any = true;
                }
            }
        }
        (r, if any { Some(buf) } else { None }, oep_va, extra)
    }

    /// What a run that ended at the step budget did with the steps. The numbers,
    /// not a verdict: how many distinct addresses the steps touched, where the
    /// steps went by section, and the longest run at one address with identical
    /// registers. A stub decrypting 40 KB and a stub going round in circles look
    /// different here and only here, and on some samples these numbers do not
    /// separate the two at all - then the run is ambiguous and the numbers say so.
    fn step_budget_note(&self, reason: &str) -> Option<String> {
        if !reason.starts_with("step limit reached") {
            return None;
        }
        let mut s = String::new();
        if self.steps > 0 && !self.exec_counts.is_empty() {
            let distinct = self.exec_counts_seen;
            let repeat = 100.0 * (1.0 - distinct as f64 / self.steps as f64);
            s.push_str(&format!(
                "; {} distinct instruction addresses over {} steps, so {:.1}% of the steps were repeat visits",
                distinct, self.steps, repeat
            ));
            if let Some((addr, n)) = self.exec_counts.iter().max_by_key(|(_, n)| **n) {
                // Say "still in the window" only when eviction happened, so an
                // ordinary run reads as before and a run past the cap is not
                // read as if the window were the whole run.
                let evicted = self.exec_counts_seen as usize > self.exec_counts.len();
                if evicted {
                    s.push_str(&format!("; the busiest address still in the window {addr:#x} ran {n} times"));
                } else {
                    s.push_str(&format!("; the busiest address {addr:#x} ran {n} times"));
                }
            }
        }
        let top = self
            .sec_ranges
            .iter()
            .enumerate()
            .map(|(i, (n, _, _))| (n, self.sec_steps[i], self.sec_first[i]))
            .max_by_key(|(_, steps, _)| *steps);
        if let Some((name, steps, first)) = top {
            if steps > 0 {
                let label = if name.is_empty() { "(unnamed section)".to_string() } else { name.clone() };
                // f is a step number, not an address: printing it in hex dressed
                // it up as one ("first entered at 0x6" was step 6).
                let entered = match first { Some(f) if f > 0 => format!(", first entered at step {f}"), _ => String::new() };
                s.push_str(&format!("; most of the steps in {label}: {steps} steps{entered}"));
            }
        }
        s.push_str(&format!(
            "; longest run of one address: {} step(s), {} of them with identical registers",
            self.same_rip_max, self.spin_max
        ));
        if let Some(note) = self.coverage_note() {
            s.push_str(&note);
        }
        Some(s)
    }

    /// Whether the run was still reaching new code when the budget ran out, from
    /// the (steps, distinct addresses) samples: a run that keeps finding new
    /// addresses is unfinished, one whose count stopped moving is stuck on the
    /// set it already covered. Both are step-limit stops; this is the difference
    /// the plain stop line could not state.
    fn coverage_note(&self) -> Option<String> {
        let n = self.cov_samples.len();
        if n < 2 {
            return None;
        }
        let (last_step, last_count) = self.cov_samples[n - 1];
        let (first_step, first_count) = self.cov_samples[0];
        let span = last_step.saturating_sub(first_step);
        if span == 0 {
            return None;
        }
        let grew = last_count.saturating_sub(first_count);
        if grew == 0 {
            Some(format!(
                "; coverage stopped growing {} steps before the budget: no new instruction address in that window, so the run was going round the {} it had already covered",
                span, last_count
            ))
        } else {
            Some(format!(
                "; coverage was still growing when the budget ran out: {} new instruction addresses in the last {} steps, {:.0} per million",
                grew,
                span,
                grew as f64 * 1_000_000.0 / span as f64
            ))
        }
    }

    fn note_stack(&mut self) {
        let sp = self.cpu.regs[RSP];
        if sp < self.esp_lo {
            self.esp_lo = sp;
        }
        if sp > self.esp_hi {
            self.esp_hi = sp;
        }
        if self.esp_out.is_none() && (sp < STACK_BASE || sp >= STACK_TOP) {
            self.esp_out = Some((self.steps, sp));
        }
    }

    fn print_trace(&self) {
        if !self.trace || self.ring.is_empty() {
            return;
        }
        match self.trace_at {
            Some(at) => eprintln!("[emu trace] the last {} execution(s) of {at:#x} (each register line is the state before its instruction):", self.ring.len()),
            None => eprintln!("[emu trace] last {} addresses before the stop ({:#x}) (each register line is the state before its instruction):", self.ring.len(), self.cpu.rip),
        }
        let show = self.ring.len();
        for (a, r, f, t) in self.ring.iter().rev().take(show).collect::<Vec<_>>().into_iter().rev() {
            eprintln!("  {a:#x}  {t}");
            eprintln!(
                "  {a:#x}  before: {} cf={} zf={} sf={} of={} pf={} df={}",
                regs_line(r),
                f & 1, (f >> 1) & 1, (f >> 2) & 1, (f >> 3) & 1, (f >> 4) & 1, (f >> 5) & 1
            );
        }
        if let Some(i) = self.watch_reg {
            let shown = self.watch_log.len().min(20);
            eprintln!(
                "[emu trace] register {i} changed {} time(s); the {shown} newest are listed, newest last:",
                self.watch_log.len()
            );
            for (st, at, from, to) in self.watch_log.iter().rev().take(shown).collect::<Vec<_>>().into_iter().rev() {
                eprintln!("  step {st} at {at:#x}: {from:#x} -> {to:#x}  {}", self.insn_text(*at));
            }
        }
        let r = &self.cpu.regs;
        eprintln!(
            "[emu trace] registers at the stop, after the last line above: rax={:#x} rbx={:#x} rcx={:#x} rdx={:#x} rsi={:#x} rdi={:#x} rbp={:#x} rsp={:#x}",
            r[RAX], r[RBX], r[RCX], r[RDX], r[RSI], r[RDI], r[RBP], r[RSP]
        );
    }

    pub fn run(mut self) -> EmuReport {
        while self.stop.is_none() {
            if let Some(c) = &self.cancel {
                if c.load(std::sync::atomic::Ordering::Relaxed) {
                    self.report.stop_class = Some(StopClass::UserStop);
                    self.stop = Some(format!("stopped by user after {} instructions", self.steps));
                    break;
                }
            }
            if self.steps >= self.max_steps {
                self.report.stop_class = Some(StopClass::StepLimit);
                self.stop = Some(format!("step limit reached ({} instructions) - possible loop or just incomplete coverage", self.max_steps));
                break;
            }
            let watch = self.watch_reg.map(|i| (i, self.cpu.rip, self.cpu.regs[i]));
            let cur_rip = self.cpu.rip;
            self.step();
            self.note_stack();
            if self.mem.watch.is_some() {
                for i in 0..16 {
                    if self.cpu.regs[i] != self.prov_regs[i] {
                        self.prov_regs[i] = self.cpu.regs[i];
                        self.reg_src[i] = self.mem.last_read.get();
                        self.reg_rip[i] = cur_rip;
                    }
                }
            }
            if let Some((i, at, before)) = watch {
                let after = self.cpu.regs[i];
                if after != before {
                    self.watch_log.push((self.steps, at, before, after));
                    if self.watch_log.len() > 400 {
                        self.watch_log.remove(0);
                    }
                }
            }
            self.steps += 1;
            if self.steps % self.cov_every.max(1) == 0 {
                self.cov_samples.push((self.steps, self.exec_counts_seen as usize));
                if self.cov_samples.len() > 16 {
                    self.cov_samples.remove(0);
                }
            }
            if let Some(n) = self.watch_stop {
                if self.mem.watch_count >= n {
                    self.report.stop_class = Some(StopClass::WatchStop);
                    self.stop = Some(format!("stopped after {n} write(s) to the watched address"));
                }
            }
        }
        self.print_trace();
        let mut r = std::mem::take(&mut self.report);
        self.fill_report(&mut r);
        r
    }

    /// How the instruction reached its target, as the operand class.
    fn via_of(&self, ins: &iced_x86::Instruction) -> &'static str {
        for i in 0..ins.op_count() {
            match ins.op_kind(i) {
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
                | OpKind::FarBranch16 | OpKind::FarBranch32 => return "rel32",
                OpKind::Register => return "reg",
                OpKind::Memory => return "mem",
                OpKind::Immediate8 | OpKind::Immediate16 | OpKind::Immediate32 | OpKind::Immediate64
                | OpKind::Immediate8to16 | OpKind::Immediate8to32 | OpKind::Immediate8to64
                | OpKind::Immediate32to64 => return "imm",
                _ => {}
            }
        }
        "unknown"
    }

    /// Index of the section holding `va`, in the same order as sec_exec.
    fn sec_of(&self, va: u64) -> Option<usize> {
        self.sec_ranges.iter().position(|(_, lo, hi)| va >= *lo && va < *hi)
    }

    /// Record a control transfer a reader needs: one that crosses a section
    /// boundary, leaves the image, or enters a page of written memory for the
    /// first time.
    fn note_transfer(&mut self, from: u64, to: u64, kind: &'static str, via: &'static str) {
        let from_sec = self.sec_of(from);
        let to_sec = self.sec_of(to);
        let crosses = from_sec != to_sec;
        let page = to / PAGE;
        let first_written = !self.written_pages_seen.contains(&page) && self.mem.was_written(to);
        if !crosses && !first_written {
            return;
        }
        if first_written {
            self.written_pages_seen.insert(page);
        }
        // A null target left the image; there is nothing there to count, and
        // watching it would report executions at address zero.
        if to != 0 {
            for a in to..to.saturating_add(16) {
                self.watch_set.insert(a);
            }
        }
        let rec = Transfer {
            step: self.steps,
            from,
            to,
            kind,
            via,
            to_written: self.mem.was_written(to),
            from_sec,
            to_sec,
            to_bytes: self.mem.fetch(to, 16).unwrap_or_default(),
        };
        if self.transfers_head.len() < 256 {
            self.transfers_head.push(rec);
        } else if self.transfers_tail.len() < 256 {
            self.transfers_tail.push_back(rec);
        } else {
            self.transfers_tail.pop_front();
            self.transfers_tail.push_back(rec);
            self.transfers_dropped += 1;
        }
    }

    /// Count one execution of an address, keeping the newest `exec_cap` distinct
    /// addresses and dropping the oldest. The distinct count is taken before any
    /// eviction, so a full window never passes for the run's coverage.
    fn note_exec_count(&mut self, rip: u64) {
        if let Some(c) = self.exec_counts.get_mut(&rip) {
            *c += 1;
            return;
        }
        if self.exec_counts.len() >= self.exec_cap {
            if let Some(old) = self.exec_count_order.pop_front() {
                self.exec_counts.remove(&old);
            }
        }
        self.exec_counts.insert(rip, 1);
        self.exec_count_order.push_back(rip);
        self.exec_counts_seen += 1;
    }

    /// The same for the section coverage set: newest kept, oldest dropped.
    fn note_exec_rip(&mut self, rip: u64) {
        if self.exec_rips.contains(&rip) {
            return;
        }
        if self.exec_rips.len() >= self.exec_cap {
            if let Some(old) = self.exec_order.pop_front() {
                self.exec_rips.remove(&old);
            }
        }
        self.exec_rips.insert(rip);
        self.exec_order.push_back(rip);
        self.exec_rips_seen += 1;
    }

    fn step(&mut self) {
        self.mem.last_read.set(None);
        self.mem.last_read_rip.set(None);
        let rip = self.cpu.rip;
        if self.trace {
            if self.exec_ring.len() >= self.exec_ring_cap {
                self.exec_ring.pop_front();
                self.exec_ring_dropped += 1;
            }
            self.exec_ring.push_back((self.steps, rip));
        }
        if !self.watch_set.is_empty() && self.watch_set.contains(&rip) {
            let e = self.watch_counts.entry(rip).or_insert((0, Some(self.steps), None));
            e.0 += 1;
            if e.1.is_none() {
                e.1 = Some(self.steps);
            }
            e.2 = Some(self.steps);
        }
        self.note_exec_count(rip);
        let mut cur_sec: Option<usize> = None;
        for i in 0..self.sec_ranges.len() {
            let (_, lo, hi) = &self.sec_ranges[i];
            if rip >= *lo && rip < *hi {
                self.sec_steps[i] += 1;
                if self.sec_first[i].is_none() {
                    self.sec_first[i] = Some(self.steps);
                }
                self.note_exec_rip(rip);
                cur_sec = Some(i);
                break;
            }
        }
        if self.unpack_armed && self.oep_va.is_none() && self.steps > 2000 {
            if let Some(i) = cur_sec {
                let code = self.sec_code.get(i).copied().unwrap_or(false);
                let outside_entry = match self.entry_span {
                    Some((lo, hi)) => !(rip >= lo && rip < hi),
                    None => true,
                };
                let excluded = self.no_entry.iter().any(|(lo, hi)| rip >= *lo && rip < *hi);
                if code && outside_entry && !excluded && !self.seh_handlers.contains(&rip) && !self.in_handler {
                    let name = self.sec_ranges[i].0.clone();
                    self.oep_step = Some(self.steps);
                    self.oep_va = Some(rip);
                    self.oep_outside_entry = true;
                    self.report.unpack_events.push(format!(
                        "entry-point boundary: control reached {rip:#x} (step {}), executable code in section {} - a different section from the one holding the entry point, so that transfer is the line between the stub and the code it started",
                        self.steps,
                        if name.trim().is_empty() { "(no name)" } else { name.as_str() }
                    ));
                }
            }
        }
        if self.trace {
            let r = &self.cpu.regs;
            let capture = match (self.trace_at, self.trace_from) {
                (Some(at), _) => rip == at,
                (None, Some(from)) => rip >= from && self.ring.len() < 256,
                (None, None) => self.steps >= self.trace_step,
            };
            if capture {
                let f = (self.cpu.cf as u8)
                    | ((self.cpu.zf as u8) << 1)
                    | ((self.cpu.sf as u8) << 2)
                    | ((self.cpu.of as u8) << 3)
                    | ((self.cpu.pf as u8) << 4)
                    | ((self.cpu.df as u8) << 5);
                self.ring.push((
                    rip,
                    snapshot(r),
                    f,
                    self.insn_text(rip),
                ));
                let keep_last = self.trace_at.is_some() || self.trace_from.is_none();
                if keep_last && self.ring.len() > self.trace_max {
                    self.ring.remove(0);
                }
            }
        }
        self.mem.cur_rip = rip;
        self.mem.cur_step = self.steps;
        self.recent.push_back((rip, self.cpu.regs[RAX], self.cpu.regs[RDX], self.cpu.regs[11]));
        if self.recent.len() > 24 {
            self.recent.pop_front();
        }
        let regs = [
            self.cpu.regs[RAX],
            self.cpu.regs[RBX],
            self.cpu.regs[RCX],
            self.cpu.regs[RDX],
            self.cpu.regs[RSI],
            self.cpu.regs[RDI],
            self.cpu.regs[RBP],
            self.cpu.regs[RSP],
        ];
        if rip == self.last_rip {
            self.same_rip_run += 1;
            if self.same_rip_run > self.same_rip_max {
                self.same_rip_max = self.same_rip_run;
            }
        } else {
            self.same_rip_run = 0;
        }
        if rip == self.last_rip && regs == self.last_regs {
            self.spin_streak += 1;
            if self.spin_streak > self.spin_max {
                self.spin_max = self.spin_streak;
            }
            if self.spin_streak >= 500 {
                self.report.stop_class = Some(StopClass::StuckInstruction);
                self.stop = Some(format!(
                    "the instruction at {rip:#x} repeated {} times with identical registers - a handler that does not advance the pointer, so the run stops here instead of burning the step budget",
                    self.spin_streak
                ));
                return;
            }
        } else {
            self.spin_streak = 0;
            self.last_rip = rip;
            self.last_regs = regs;
        }
        if rip == SEH_RETURN {
            self.finish_seh();
            return;
        }
        if rip == VEH_RETURN {
            self.finish_veh();
            return;
        }
        if rip == CALL_GUEST_RETURN {
            self.finish_guest_call();
            return;
        }
        if rip == LOADER_RETURN {
            // The loader put this address on the stack before the entry point
            // ran, so a return that reaches it is the entry point returning to
            // the code that called it. On Windows that code takes the value the
            // entry point returned and ends the thread with it, so this is the
            // thread finishing, not a run that failed to finish. The report still
            // says the entry point returned rather than exiting, because for a
            // packer stub that is the part worth knowing.
            let from = self.recent.iter().rev().nth(1).map(|r| r.0).unwrap_or(0);
            self.report.returned_to_loader = true;
            self.report.seh.push(format!(
                "the run reached the loader's return address {LOADER_RETURN:#x} from {from:#x}: the entry point returned instead of exiting, and the thread-start code ends the thread with the value it returned, so the run finished"
            ));
            self.report.stop_class = Some(StopClass::CleanExit);
            self.stop = Some(format!(
                "returned from entry point (clean exit) at {from:#x}: the entry point returned to the loader's return address and the thread-start code ends the thread with the value it returned"
            ));
            return;
        }
        if rip == EXIT_SENTINEL || rip == entry_return(self.bits != 32) {
            self.report.stop_class = Some(StopClass::CleanExit);
            self.stop = Some("returned from entry point (clean exit)".into());
            return;
        }
        if rip == INITTERM_RETURN {
            match self.initterm_queue.pop() {
                Some(next) => {
                    let w = self.word() as u64;
                    self.cpu.regs[RSP] -= w;
                    let _ = self.mem.write_int(self.cpu.regs[RSP], INITTERM_RETURN, w as usize);
                    self.cpu.rip = next;
                }
                None => {
                    self.cpu.rip = self.initterm_ret;
                    self.report.unpack_events.push(format!(
                        "crt initializers: ran the table the startup code handed to _initterm up to {:#x}",
                        self.initterm_ret
                    ));
                }
            }
            return;
        }
        // API stub?
        if let Some((dll, name)) = self.apis.get(&rip).cloned() {
            self.arg_seen.set(0);
            let sp_entry = self.cpu.regs[RSP];
            self.in_api = true;
            let logged = self.report.api_calls.len();
            let wd_logged = self.watchdog.len();
            self.dispatch_api(&dll, &name);
            self.in_api = false;
            if self.cpu.regs[RAX] == 0 && POINTER_APIS.iter().any(|a| a.eq_ignore_ascii_case(&name)) {
                self.zero_api = Some((self.steps, format!("{dll}!{name}")));
            }
            if self.watchdog.len() == wd_logged {
                let ret = format!("{:#x}", self.cpu.regs[RAX]);
                self.watchdog.observe_api(self.steps, &name, "", &ret);
            }
            let aw = self.word() as u64;
            let mut stack = Vec::new();
            for i in 0..8 {
                if let Ok(v) = self.mem.read_int(sp_entry + aw + i * aw, aw as usize) {
                    stack.push(format!("{v:#x}"));
                }
            }
            let cleanup_words = if self.bits == 32 {
                match declared_args(&dll, &name) {
                    Some(n) => n,
                    None => {
                        self.report.unsupported.push(format!(
                            "{dll}!{name} has no declared prototype, so the call removes none of its arguments: every word the caller pushed is still on the stack when the stub returns, and the caller's epilogue will pop one of them as if it were a saved register - a leak of one word per argument, which puts the frame after this call that many words out of line (the handler read {} of them)",
                            self.arg_seen.get()
                        ));
                        0
                    }
                }
            } else {
                0
            };
            if self.bits == 32
                && !CDECL_APIS.contains(&name.as_str())
                && !is_crt_dll(&dll)
                && self.arg_seen.get() > cleanup_words
            {
                self.report.unsupported.push(format!(
                    "{dll}!{name} declares {cleanup_words} arguments but the handler read {} of them",
                    self.arg_seen.get()
                ));
            }
            let note = format!("stack=[{}] read={} cleanup={} esp_entry={:#x}", stack.join(","), self.arg_seen.get(), cleanup_words, sp_entry);
            if self.report.api_calls.len() > logged {
                if let Some(c) = self.report.api_calls.last_mut() {
                    c.args = format!("{} {note}", c.args);
                }
            } else if !self.report.trace_capped && self.report.api_calls.len() < 5000 {
                let ret = format!("{:#x}", self.cpu.regs[RAX]);
                self.report.api_calls.push(ApiCall { step: self.steps, dll: dll.clone(), name: name.clone(), args: note, ret });
            }
            if self.defer_return {
                self.defer_return = false;
                return;
            }
            // emulate `ret`: pop return address
            let width = self.word();
            let cleanup = if self.bits == 32 { width as u64 * cleanup_words as u64 } else { 0 };
            match self.mem.read_int(self.cpu.regs[RSP], width) {
                Ok(ret) => {
                    self.cpu.regs[RSP] += width as u64 + cleanup;
                    self.cpu.rip = ret;
                }
                Err(e) => {
                    self.report.stop_class = Some(StopClass::StackError);
                    self.stop = Some(format!("stack error returning from {name}: {e}"));
                }
            }
            return;
        }
        if !self.mem.is_mapped(rip) {
            let from = self.recent.iter().rev().nth(1).map(|r| r.0).unwrap_or(0);
            let text = format!("execution at unmapped {rip:#x}");
            if self.bits == 32 {
                if self.dispatch_seh(rip, rip, &text) {
                    return;
                }
            } else if self.dispatch_veh(rip, rip, &text) {
                return;
            }
            let slot = self.ea_log.borrow().back().map(|(_, ea)| *ea).unwrap_or(0);
            self.report.stop_slot = Some((from, slot));
            let class = self.transfer_class(from);
            self.report.stop_transfer = Some((from, self.insn_text(from), class.to_string()));
            self.report.seh.push(self.fault_origin(from, rip));
            // A target that came out of a mapped slot as zero is a value the
            // program read, not a target the emulator failed to model. Say
            // which of the two it was, so the report does not call a real
            // read a coverage limit.
            let held_zero = class == "memory slot"
                && slot != 0
                && self.mem.is_mapped(slot)
                && matches!(self.mem.read_int(slot, self.word() as usize), Ok(0));
            // A return whose address came off the stack is a stack fact, not an
            // instruction the interpreter cannot model: say what the slot held
            // and do not call it a coverage limit.
            let ret_target = if class == "stack return" {
                let sp = self.cpu.regs[RSP];
                let w = self.word() as u64;
                let at = sp.wrapping_sub(w);
                Some((at, self.mem.read_int(at, w as usize).unwrap_or(0)))
            } else {
                None
            };
            self.report.stop_class = Some(if ret_target.is_some() { StopClass::StackError } else { StopClass::CoverageLimit });
            self.stop = Some(if let Some((at, value)) = ret_target {
                format!("left the image on a return whose target came from the stack: the return address at {at:#x} was {value:#x}, so the run stopped at {rip:#x}")
            } else if held_zero {
                format!("jumped to unmapped memory {rip:#x}: the target was read as zero from the slot at {slot:#x}")
            } else {
                format!("jumped to unmapped memory {rip:#x} (coverage limit: indirect/dynamic target)")
            });
            return;
        }
        // write-then-execute detection. The byte-accurate check comes first: a
        // page can be dirty because the decryptor wrote a buffer inside it, while
        // the address being executed is still the decryptor's own code.
        if let (Some(os), Some((lo, hi))) = (self.oep_step, self.entry_span) {
            if self.steps > os && self.oep_outside_entry && rip >= lo && rip < hi {
                self.returned_after_oep = true;
            }
        }
        if (!self.oep_precise || self.oep_va.is_none()) && self.mem.was_written(rip) {
            let refined = self.oep_va.is_some_and(|old| old != rip);
            if self.oep_step.is_none() {
                self.oep_step = Some(self.steps);
            }
            let outside = match self.entry_span {
                Some((lo, hi)) => !(rip >= lo && rip < hi),
                None => true,
            } && !self.seh_handlers.contains(&rip) && !self.in_handler && (!self.entry_in_image_only || self.rip_in_image(rip));
            if outside {
                let first = self.oep_va.is_none();
                self.oep_precise = true;
                self.oep_outside_entry = true;
                self.oep_va = Some(rip);
                self.report.unpack_events.push(if refined {
                    format!("write-then-execute: first executed byte the program wrote itself is {rip:#x} - OEP refined from the earlier dirty-page guess (step {})", self.steps)
                } else if first {
                    format!("write-then-execute: executing code at {rip:#x} that the program wrote itself (step {})", self.steps)
                } else {
                    format!("write-then-execute: the stub decrypted its own section first and then handed control to {rip:#x}, outside it - that is the entry point of the code it wrote (step {})", self.steps)
                });
            } else if !self.oep_precise {
                self.oep_precise = true;
                self.oep_outside_entry = false;
                self.oep_own_section = Some(rip);
                self.report.unpack_events.push(format!(
                    "write-then-execute: the first code the program wrote and then ran is at {rip:#x} (step {}), inside the section that holds the entry point or entered as an exception handler - that is the stub's own code, not an entry point",
                    self.steps
                ));
            }
        }
        let pg = rip / PAGE;
        if self.mem.dirty.contains(&pg) && self.executed_dirty.insert(pg) {
            self.report.unpack_events.push(format!(
                "write-then-execute: code at {rip:#x} was written by the program earlier - classic unpack/decrypt-in-memory behavior (step {})", self.steps));
            if self.oep_step.is_none() && !self.oep_precise {
                self.oep_step = Some(self.steps);
                let outside = match self.entry_span {
                    Some((lo, hi)) => !(rip >= lo && rip < hi),
                    None => true,
                } && !self.seh_handlers.contains(&rip) && !self.in_handler && (!self.entry_in_image_only || self.rip_in_image(rip));
                if outside {
                    self.oep_va = Some(rip);
                } else {
                    self.oep_own_section = Some(rip);
                }
            }
        }
        if let Some(os) = self.oep_step {
            // Adaptive window: the fixed 2000 steps cut long decryption loops in
            // half. Keep going while the program is still writing memory (that is
            // what decryption looks like), and stop 2000 quiet steps after the last
            // write - with a hard ceiling so a write loop cannot run forever.
            if self.unpack_armed && self.oep_va.is_some() && self.steps >= os + 100_000 {
                if self.oep_window == 0 {
                    self.oep_window = (self.max_steps / 10).max(2_000_000);
                }
                let still_writing = self.steps.saturating_sub(self.last_heap_write) < QUIET_STEPS;
                if !still_writing {
                    self.report.stop_class = Some(StopClass::CleanExit);
                    self.stop = Some(format!(
                        "the stub handed control to code it wrote itself at {} (step {os}); the emulator ran {} more steps of the program it handed control to and stopped there",
                        self.oep_label(),
                        self.steps - os
                    ));
                    return;
                }
                if self.steps >= os + self.oep_window {
                    if self.oep_window < self.step_ceiling {
                        let before = self.oep_window;
                        self.oep_window = (self.oep_window * 2).min(self.step_ceiling);
                        self.report.unpack_events.push(format!(
                            "step window after the entry candidate extended from {before} to {} steps: the code there was still writing memory at step {} (a decoder still running, not a finished handoff)",
                            self.oep_window, self.last_write_step
                        ));
                    } else {
                        self.report.stop_class = Some(StopClass::CleanExit);
                        self.stop = Some(format!(
                            "the stub handed control to code it wrote itself at {} (step {os}); the emulator ran {} more steps of the program it handed control to, which was still writing memory when the window closed",
                            self.oep_label(),
                            self.steps - os
                        ));
                        return;
                    }
                }
            }
            if self.unpack_armed && self.steps >= os + QUIET_STEPS {
                let quiet = self.steps.saturating_sub(self.last_heap_write.max(os));
                if quiet >= QUIET_STEPS {
                    self.report.stop_class = Some(StopClass::CleanExit);
                    self.stop = Some(format!(
                        "unpacking heuristic: stopped {QUIET_STEPS} steps after the last memory write (OEP candidate {}, {} steps total, last rip {:#x}, decryption window extended while writes continued)",
                        self.oep_label(), self.steps, self.cpu.rip));
                    return;
                }
                if self.steps >= self.step_ceiling {
                    self.report.stop_class = Some(StopClass::StepLimit);
                    self.stop = Some(format!(
                        "unpacking heuristic: step ceiling ({}) reached while memory was still being written - decryption did not finish",
                        self.step_ceiling
                    ));
                    return;
                }
            }
        }
        if self.oep_step.is_some() {
            let in_image = self.sec_ranges.iter().any(|(_, lo, hi)| rip >= *lo && rip < *hi);
            if in_image && self.img_trace.len() < 4096 {
                let pg = rip & !0xFFF;
                if self.img_pages.insert(pg) {
                    self.img_trace.push(rip);
                }
            }
        }
        if self.handoff_return.is_none() {
            if let Some(os) = self.oep_step {
                let in_image = self.sec_ranges.iter().any(|(_, lo, hi)| rip >= *lo && rip < *hi);
                if self.steps > os && in_image && self.mem.was_written(rip) {
                    self.handoff_return = Some(rip);
                }
            }
        }
        let bytes = self.mem.fetch(rip, 16).unwrap_or_else(|_| vec![0; 16]);
        let mut dec = Decoder::with_ip(self.bits as u32, &bytes, rip, DecoderOptions::NONE);
        let ins = dec.decode();
        if ins.is_invalid() {
            self.report.stop_class = Some(StopClass::UnsupportedInstruction);
            self.stop = Some(format!("undecodable bytes at {rip:#x} (may be data or a stub the subset cannot decode)"));
            return;
        }
        self.mem.mark_exec(rip, ins.len() as u64);
        if self.mem.was_written(rip) && self.wx_seen.insert(rip) {
            if self.wx_events.len() < WX_CAP {
                self.wx_events.push((self.steps, rip, ins.len() as u64));
            } else {
                self.wx_dropped += 1;
            }
        }
        let (kind, mut imm) = crate::packer_tail::classify(&ins);
        if kind == crate::packer_tail::PUSH_MEM {
            imm = self.push_mem_value(&ins).unwrap_or(u64::MAX);
        }
        if let Some(finding) = self.shape.observe(rip, kind, imm) {
            if self.report.packer_shapes.len() < 8 {
                let line = if finding.0 == crate::packer_tail::UNRESOLVED {
                    crate::packer_tail::unresolved_line(finding.1, &self.insn_text(finding.1))
                } else {
                    crate::packer_tail::line(finding)
                };
                if !self.report.packer_shapes.contains(&line) {
                    self.report.packer_shapes.push(line);
                }
            }
        }
        let pre_regs = self.cpu.regs;
        let pre_flags = (self.cpu.cf as u8)
            | ((self.cpu.zf as u8) << 1)
            | ((self.cpu.sf as u8) << 2)
            | ((self.cpu.of as u8) << 3)
            | ((self.cpu.pf as u8) << 4)
            | ((self.cpu.df as u8) << 5);
        let mut exec_ok = true;
        let writes_before = self.mem.writes;
        let heap_before = self.mem.writes_heap;
        if let Err(e) = self.exec(&ins) {
            let text = fmt_insn(&ins);
            if self.recover_synthetic(&e, rip, &text) {
                return;
            }
            if self.bits == 32 {
                if let Some(fault) = fault_addr(&e) {
                    if self.dispatch_seh(fault, rip, &text) {
                        return;
                    }
                }
            } else if let Some(fault) = fault_addr(&e) {
                if self.dispatch_veh(fault, rip, &text) {
                    return;
                }
            }
            if self.in_handler {
                self.handler_faults += 1;
            }
            let msg = format!("{e} at {rip:#x} (`{text}`)");
            if self.report.unsupported.len() < 32 {
                self.report.unsupported.push(msg.clone());
            }
            self.report.stop_class = Some(StopClass::UnsupportedInstruction);
            self.stop = Some(format!("unsupported instruction - coverage limit: {msg}"));
            exec_ok = false;
        }
        if self.step_log && exec_ok && self.step_states.len() < 200_000 {
            let n = ins.len().min(bytes.len());
            self.step_states.push(crate::audit::Step {
                rip,
                bytes: bytes[..n].to_vec(),
                pre: pre_regs,
                pre_flags,
                post: self.cpu.regs,
                post_flags: (self.cpu.cf as u8)
                    | ((self.cpu.zf as u8) << 1)
                    | ((self.cpu.sf as u8) << 2)
                    | ((self.cpu.of as u8) << 3)
                    | ((self.cpu.pf as u8) << 4)
                    | ((self.cpu.df as u8) << 5),
            });
        }
        for i in 0..16 {
            let v = self.cpu.regs[i];
            if v != self.prev_regs[i] {
                let h = &mut self.reg_last[i];
                h.push_back((rip, v));
                if h.len() > 4 {
                    h.pop_front();
                }
                self.prev_regs[i] = v;
            }
        }
        if self.mem.writes != writes_before {
            self.last_write_step = self.steps;
        }
        if self.mem.writes_heap != heap_before {
            self.last_heap_write = self.steps;
        }
    }

    fn op_value(&self, ins: &Instruction, n: u32) -> Result<u64, String> {
        match ins.op_kind(n) {
            OpKind::Register => self.cpu.read_reg(ins.op_register(n)),
            OpKind::Immediate8 | OpKind::Immediate8to16 | OpKind::Immediate8to32 | OpKind::Immediate8to64 => {
                Ok(ins.immediate(n) as u64)
            }
            OpKind::Immediate16 | OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate64 => Ok(ins.immediate(n)),
            OpKind::Memory => {
                let (addr, size) = self.mem_op(ins)?;
                self.mem.read_int(addr, size)
            }
            k => Err(format!("unsupported operand kind {k:?}")),
        }
    }

    fn set_op(&mut self, ins: &Instruction, n: u32, v: u64) -> Result<(), String> {
        let src = self.value_src(ins);
        match ins.op_kind(n) {
            OpKind::Register => {
                let r = ins.op_register(n);
                self.cpu.write_reg(r, v)?;
                if let Some((i, _, _)) = reg_part(r) {
                    self.reg_src[i] = src;
                    self.reg_rip[i] = self.cpu.rip;
                }
                Ok(())
            }
            OpKind::Memory => {
                let (addr, size) = self.mem_op(ins)?;
                if src.is_some() {
                    self.mem.last_read.set(src);
                    self.mem.last_read_rip.set(self.value_src_rip(ins));
                }
                self.mem.write_int(addr, v, size)
            }
            k => Err(format!("unsupported destination kind {k:?}")),
        }
    }

    /// The instruction that produced the value being stored, when the value
    /// came out of a register: that is where a copy chain ends.
    fn value_src_rip(&self, ins: &Instruction) -> Option<u64> {
        match ins.op_kind(1) {
            OpKind::Register => reg_part(ins.op_register(1)).and_then(|(i, _, _)| Some(self.reg_rip[i])).filter(|r| *r != 0),
            _ => None,
        }
    }

    fn value_src(&self, ins: &Instruction) -> Option<u64> {
        match ins.op_kind(1) {
            OpKind::Memory => self.mem_op(ins).ok().map(|(a, _)| a),
            OpKind::Register => reg_part(ins.op_register(1)).and_then(|(i, _, _)| self.reg_src[i]),
            _ => None,
        }
    }

    fn mem_target(&self, ins: &Instruction) -> Result<Option<(u64, usize)>, String> {
        let has_mem = matches!(ins.op_kind(0), OpKind::Memory) || matches!(ins.op_kind(1), OpKind::Memory);
        if has_mem {
            Ok(Some(self.mem_op(ins)?))
        } else {
            Ok(None)
        }
    }

    fn op_write_at(&mut self, ins: &Instruction, n: u32, v: u64, tgt: Option<(u64, usize)>) -> Result<(), String> {
        match (ins.op_kind(n), tgt) {
            (OpKind::Memory, Some((addr, size))) => self.mem.write_int(addr, v, size),
            _ => self.set_op(ins, n, v),
        }
    }

    fn op_size(&self, ins: &Instruction, n: u32) -> usize {
        match ins.op_kind(n) {
            OpKind::Register => reg_part(ins.op_register(n)).map(|(_, _, s)| s as usize).unwrap_or(8),
            OpKind::Memory => ins.memory_size().size().max(1),
            _ => 8,
        }
    }

    fn mem_op(&self, ins: &Instruction) -> Result<(u64, usize), String> {
        let mut addr = ins.memory_displacement64();
        let base = ins.memory_base();
        if base == Register::RIP {
            // displacement64 is already absolute for RIP-relative
        } else if base != Register::None {
            addr = addr.wrapping_add(self.cpu.read_reg(base)?);
        }
        let idx = ins.memory_index();
        if idx != Register::None {
            addr = addr.wrapping_add(self.cpu.read_reg(idx)?.wrapping_mul(ins.memory_index_scale() as u64));
        }
        if matches!(ins.segment_prefix(), Register::FS | Register::GS) || base == Register::FS || base == Register::GS {
            addr = addr.wrapping_add(self.cpu.fs_base);
        }
        if self.bits == 32 {
            addr &= 0xFFFF_FFFF;
        }
        {
            let mut log = self.ea_log.borrow_mut();
            log.push_back((self.cpu.rip, addr));
            if log.len() > 32 {
                log.pop_front();
            }
        }
        if let Some(p) = self.probe {
            if self.cpu.rip == p {
                let size = ins.memory_size().size().max(1);
                let v = self.mem.read_int(addr, size).unwrap_or(u64::MAX);
                let mut ph = self.probe_hits.borrow_mut();
                if ph.len() >= 32 {
                    ph.remove(0);
                }
                ph.push((self.steps, addr, v));
            }
        }
        if let Some(w) = self.mem.watch {
            let size = ins.memory_size().size().max(1) as u64;
            if addr <= w && w < addr + size {
                let mut rd = self.watch_reads.borrow_mut();
                if rd.len() >= 64 {
                    rd.remove(0);
                }
                rd.push((self.steps, self.cpu.rip, addr));
            }
        }
        Ok((addr, ins.memory_size().size().max(1)))
    }

    fn set_szp(&mut self, v: u64, size: usize) {
        let bits = 8 * size as u32;
        let masked = if size >= 8 { v } else { v & ((1u64 << bits) - 1) };
        self.cpu.zf = masked == 0;
        self.cpu.sf = size > 0 && (masked >> (bits - 1)) & 1 == 1;
        self.cpu.pf = (masked as u8).count_ones() % 2 == 0;
    }

    fn cond(&self, m: Mnemonic) -> Result<bool, String> {
        let c = &self.cpu;
        Ok(match m {
            Mnemonic::Jo => c.of,
            Mnemonic::Jno => !c.of,
            Mnemonic::Jb => c.cf,
            Mnemonic::Jae => !c.cf,
            Mnemonic::Je => c.zf,
            Mnemonic::Jne => !c.zf,
            Mnemonic::Jbe => c.cf || c.zf,
            Mnemonic::Ja => !c.cf && !c.zf,
            Mnemonic::Js => c.sf,
            Mnemonic::Jns => !c.sf,
            Mnemonic::Jp => c.pf,
            Mnemonic::Jnp => !c.pf,
            Mnemonic::Jl => c.sf != c.of,
            Mnemonic::Jge => c.sf == c.of,
            Mnemonic::Jle => c.zf || (c.sf != c.of),
            Mnemonic::Jg => !c.zf && (c.sf == c.of),
            _ => return Err(format!("unsupported condition {m:?}")),
        })
    }

    fn target(&self, ins: &Instruction) -> Result<u64, String> {
        match ins.op_kind(0) {
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => Ok(ins.near_branch_target()),
            OpKind::Register => self.cpu.read_reg(ins.op_register(0)),
            OpKind::Memory => {
                let (addr, size) = self.mem_op(ins)?;
                self.mem.read_int(addr, size)
            }
            k => Err(format!("unsupported branch target {k:?}")),
        }
    }

    fn exec(&mut self, ins: &Instruction) -> Result<(), String> {
        let next = ins.next_ip();
        let m = ins.mnemonic();
        match m {
            Mnemonic::Mov => {
                let v = self.op_value(ins, 1)?;
                self.set_op(ins, 0, v)?;
            }
            Mnemonic::Movsxd => {
                // move with sign-extension dword -> qword (crucial for negative
                // match offsets in decompressor stubs, e.g. UPX NRV)
                let v = self.op_value(ins, 1)? & 0xFFFF_FFFF;
                let v = if v & 0x8000_0000 != 0 { v | 0xFFFF_FFFF_0000_0000 } else { v };
                self.set_op(ins, 0, v)?;
            }
            Mnemonic::Movzx | Mnemonic::Movsx => {
                let v = self.op_value(ins, 1)?;
                let v = if m == Mnemonic::Movsx {
                    let bits = 8 * self.op_size(ins, 1) as u32;
                    let sign = 1u64 << (bits - 1);
                    if v & sign != 0 { v | !((1u64 << bits) - 1) } else { v }
                } else { v };
                self.set_op(ins, 0, v)?;
            }
            Mnemonic::Lea => {
                let (addr, _) = self.mem_op(ins)?;
                self.cpu.write_reg(ins.op_register(0), addr)?;
            }
            Mnemonic::Push => {
                let v = self.op_value(ins, 0)?;
                let w = self.stack_step(&ins);
                if let OpKind::Register = ins.op_kind(0) {
                    if let Some((i, _, _)) = reg_part(ins.op_register(0)) {
                        self.mem.last_read.set(self.reg_src[i]);
                        self.mem.last_read_rip.set(Some(self.reg_rip[i]).filter(|r| *r != 0));
                    }
                }
                self.cpu.regs[RSP] -= w as u64;
                self.mem.write_int(self.cpu.regs[RSP], v, w)?;
            }
            Mnemonic::Pushfq | Mnemonic::Pushfd => {
                let w = self.word();
                self.cpu.regs[RSP] -= w as u64;
                self.mem.write_int(self.cpu.regs[RSP], self.flags_word(), w)?;
            }
            Mnemonic::Pushf => {
                self.cpu.regs[RSP] -= 2;
                self.mem.write_int(self.cpu.regs[RSP], self.flags_word(), 2)?;
            }
            Mnemonic::Pop => {
                let w = self.stack_step(&ins);
                let v = self.mem.read_int(self.cpu.regs[RSP], w)?;
                self.cpu.regs[RSP] += w as u64;
                self.set_op(ins, 0, v)?;
            }
            Mnemonic::Pushad | Mnemonic::Pusha => {
                let w = self.word();
                let orig = self.cpu.regs[RSP];
                for r in [RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI] {
                    let v = if r == RSP { orig } else { self.cpu.regs[r] };
                    self.cpu.regs[RSP] -= w as u64;
                    self.mem.write_int(self.cpu.regs[RSP], v, w)?;
                }
            }
            Mnemonic::Popad | Mnemonic::Popa => {
                let w = self.word();
                for r in [RDI, RSI, RBP, RSP, RBX, RDX, RCX, RAX] {
                    let v = self.mem.read_int(self.cpu.regs[RSP], w)?;
                    self.cpu.regs[RSP] += w as u64;
                    if r != RSP {
                        self.cpu.regs[r] = match w {
                            4 => v & 0xFFFF_FFFF,
                            2 => v & 0xFFFF,
                            _ => v,
                        };
                    }
                }
            }
            Mnemonic::Popf => {
                let x = self.mem.read_int(self.cpu.regs[RSP], 2)?;
                self.cpu.regs[RSP] += 2;
                self.cpu.cf = x & 1 != 0;
                self.cpu.df = x & 0x400 != 0;
                self.cpu.pf = x & 4 != 0;
                self.cpu.zf = x & 0x40 != 0;
                self.cpu.sf = x & 0x80 != 0;
                self.cpu.of = x & 0x800 != 0;
            }
            Mnemonic::Popfq | Mnemonic::Popfd => {
                let w = self.word();
                let x = self.mem.read_int(self.cpu.regs[RSP], w)?;
                self.cpu.regs[RSP] += w as u64;
                self.cpu.cf = x & 1 != 0;
                self.cpu.df = x & 0x400 != 0;
                self.cpu.pf = x & 4 != 0;
                self.cpu.zf = x & 0x40 != 0;
                self.cpu.sf = x & 0x80 != 0;
                self.cpu.of = x & 0x800 != 0;
            }
            Mnemonic::Xchg => {
                let tgt = self.mem_target(ins)?;
                let a = self.op_value(ins, 0)?;
                let b = self.op_value(ins, 1)?;
                self.op_write_at(ins, 0, b, tgt)?;
                self.op_write_at(ins, 1, a, tgt)?;
            }
            Mnemonic::Add | Mnemonic::Sub | Mnemonic::Cmp | Mnemonic::And | Mnemonic::Or | Mnemonic::Xor | Mnemonic::Test | Mnemonic::Adc | Mnemonic::Sbb => {
                let size = self.op_size(ins, 0);
                let bits = 8 * size as u32;
                let mask = if size >= 8 { u64::MAX } else { (1u64 << bits) - 1 };
                let a = self.op_value(ins, 0)? & mask;
                let mut b = self.op_value(ins, 1)? & mask;
                let write = !matches!(m, Mnemonic::Cmp | Mnemonic::Test);
                let r = match m {
                    Mnemonic::Add | Mnemonic::Adc => {
                        let (am, bm) = (a & mask, b & mask);
                        let carry = u64::from(m == Mnemonic::Adc && self.cpu.cf);
                        let (s1, o1) = am.overflowing_add(bm);
                        let c1 = o1 || s1 > mask;
                        let (s2, o2) = s1.overflowing_add(carry);
                        let c2 = o2 || s2 > mask;
                        let r = s2 & mask;
                        self.cpu.cf = c1 || c2;
                        let be = bm.wrapping_add(carry) & mask;
                        self.cpu.of = ((am ^ r) & (be ^ r)) >> (bits - 1) & 1 == 1;
                        r
                    }
                    Mnemonic::Sub | Mnemonic::Sbb | Mnemonic::Cmp => {
                        let (am, bm) = (a & mask, b & mask);
                        let borrow = u64::from(m == Mnemonic::Sbb && self.cpu.cf);
                        let (d1, b1) = am.overflowing_sub(bm);
                        let (r, b2) = d1.overflowing_sub(borrow);
                        self.cpu.cf = b1 || b2;
                        let be = bm.wrapping_add(borrow) & mask;
                        self.cpu.of = ((am ^ be) & (am ^ r)) >> (bits - 1) & 1 == 1;
                        r & mask
                    }
                    Mnemonic::And | Mnemonic::Test => { self.cpu.cf = false; self.cpu.of = false; a & b }
                    Mnemonic::Or => { self.cpu.cf = false; self.cpu.of = false; a | b }
                    Mnemonic::Xor => { self.cpu.cf = false; self.cpu.of = false; a ^ b }
                    _ => unreachable!(),
                };
                self.set_szp(r, size);
                if write {
                    self.set_op(ins, 0, r)?;
                }
            }
            Mnemonic::Inc | Mnemonic::Dec => {
                let size = self.op_size(ins, 0);
                let a = self.op_value(ins, 0)?;
                let r = if m == Mnemonic::Inc { a.wrapping_add(1) } else { a.wrapping_sub(1) };
                self.set_szp(r, size);
                let bits = 8 * size as u32;
                let sign = 1u64 << (bits - 1);
                self.cpu.of = if m == Mnemonic::Inc { r == sign } else { r == sign - 1 };
                self.set_op(ins, 0, r)?;
            }
            Mnemonic::Neg | Mnemonic::Not => {
                let size = self.op_size(ins, 0);
                let bits = 8 * size as u32;
                let mask = if size >= 8 { u64::MAX } else { (1u64 << bits) - 1 };
                let a = self.op_value(ins, 0)? & mask;
                let r = if m == Mnemonic::Neg { a.wrapping_neg() } else { !a };
                if m == Mnemonic::Neg {
                    self.set_szp(r, size);
                    self.cpu.cf = a != 0;
                    self.cpu.of = a == (1u64 << (bits - 1));
                }
                self.set_op(ins, 0, r)?;
            }
            Mnemonic::Rcl | Mnemonic::Rcr => {
                let size = self.op_size(ins, 0);
                let bits = 8 * size as u32;
                let mask = if size >= 8 { u64::MAX } else { (1u64 << bits) - 1 };
                let a = self.op_value(ins, 0)? & mask;
                // The count is masked to five bits (8/16/32-bit operands) or six
                // (64-bit), and only then reduced mod (width + 1), because the
                // rotate runs through CF and so spans width + 1 positions. Doing
                // it the other way round makes a count of 32 rotate a 32-bit
                // operand by 32 instead of by 0.
                let n = (self.op_value(ins, 1)? & if size >= 8 { 63 } else { 31 }) as u32 % (bits + 1);
                if n != 0 {
                    let total = bits + 1;
                    // width + 1 is 65 for a 64-bit operand and does not fit a u64,
                    // so the window is held in u128 with CF at bit `bits`. In u64
                    // every shift here overflows for that size.
                    let wide = (a as u128) | ((if self.cpu.cf { 1u128 } else { 0 }) << bits);
                    let win = (1u128 << total) - 1;
                    let r = if m == Mnemonic::Rcl {
                        ((wide << n) | (wide >> (total - n))) & win
                    } else {
                        ((wide >> n) | (wide << (total - n))) & win
                    };
                    self.cpu.cf = if m == Mnemonic::Rcl {
                        (wide >> (bits - n)) & 1 == 1
                    } else {
                        (wide >> (n - 1)) & 1 == 1
                    };
                    let out = r as u64 & mask;
                    // RCL/RCR set CF always and OF only for a count of one; SF,
                    // ZF, PF and AF are left exactly as they were. Calling
                    // set_szp here invented flags the instruction never writes.
                    if n == 1 {
                        let msb = (out >> (bits - 1)) & 1 == 1;
                        self.cpu.of = if m == Mnemonic::Rcl {
                            msb ^ self.cpu.cf
                        } else {
                            msb ^ ((out >> (bits - 2)) & 1 == 1)
                        };
                    }
                    self.set_op(ins, 0, out)?;
                }
            }
            Mnemonic::Shl | Mnemonic::Sal | Mnemonic::Shr | Mnemonic::Sar | Mnemonic::Rol | Mnemonic::Ror => {
                let size = self.op_size(ins, 0);
                let bits = 8 * size as u32;
                let mask = if size >= 8 { u64::MAX } else { (1u64 << bits) - 1 };
                let a = self.op_value(ins, 0)? & mask;
                let n = (self.op_value(ins, 1)? & if size >= 8 { 63 } else { 31 }) as u32;
                let n_eff = n % bits.max(1);
                let over = n >= bits && !matches!(m, Mnemonic::Rol | Mnemonic::Ror);
                let sign = a & (1u64 << (bits - 1)) != 0;
                let r = match m {
                    Mnemonic::Shl | Mnemonic::Sal => {
                        if over {
                            0
                        } else {
                            (a << n_eff) & mask
                        }
                    }
                    Mnemonic::Shr => {
                        if over {
                            0
                        } else {
                            a >> n_eff
                        }
                    }
                    Mnemonic::Sar => {
                        if over {
                            if sign {
                                mask
                            } else {
                                0
                            }
                        } else {
                            let mut r = a >> n_eff;
                            if sign && n_eff > 0 {
                                r |= mask << (bits - n_eff);
                            }
                            r & mask
                        }
                    }
                    Mnemonic::Rol => ((a << n_eff) | (a >> (bits - n_eff).max(1) % bits.max(1))) & mask,
                    Mnemonic::Ror => ((a >> n_eff) | (a << (bits - n_eff).max(1) % bits.max(1))) & mask,
                    _ => unreachable!(),
                };
                if n > 0 {
                    let cfv = match m {
                        _ if over => false,
                        Mnemonic::Shl | Mnemonic::Sal => (a >> (bits - n_eff)) & 1 == 1,
                        Mnemonic::Shr | Mnemonic::Sar => (a >> (n_eff - 1)) & 1 == 1,
                        Mnemonic::Rol => r & 1 == 1,
                        Mnemonic::Ror => (r >> (bits - 1)) & 1 == 1,
                        _ => false,
                    };
                    self.cpu.cf = cfv;
                    if matches!(m, Mnemonic::Rol | Mnemonic::Ror) {
                        if n_eff == 1 {
                            self.cpu.of = match m {
                                Mnemonic::Rol => ((r >> (bits - 1)) & 1 == 1) ^ cfv,
                                _ => ((r >> (bits - 1)) & 1 == 1) ^ ((r >> (bits - 2)) & 1 == 1),
                            };
                        }
                    } else {
                        self.set_szp(r, size);
                        if n_eff == 1 {
                            self.cpu.of = match m {
                                Mnemonic::Shl | Mnemonic::Sal => ((r >> (bits - 1)) & 1 == 1) ^ cfv,
                                Mnemonic::Shr => sign,
                                _ => false,
                            };
                        }
                    }
                }
                self.set_op(ins, 0, r)?;
            }
            Mnemonic::Imul => {
                let count = ins.op_count();
                if count == 3 || count == 2 {
                    // The product is formed at the operand width, so CF and OF
                    // say whether it fits the destination, not whether it fits
                    // 64 bits: 0x40000000 * 4 overflows 32 bits and sets both.
                    let (ia, ib) = if count == 3 { (1, 2) } else { (0, 1) };
                    let size = self.op_size(ins, 0);
                    let a = sign_extend_to_i128(self.op_value(ins, ia)?, size);
                    let b = sign_extend_to_i128(self.op_value(ins, ib)?, size);
                    let p = a * b;
                    self.set_op(ins, 0, p as u64)?;
                    let fits = match size {
                        8 => p >= i64::MIN as i128 && p <= i64::MAX as i128,
                        4 => p >= i32::MIN as i128 && p <= i32::MAX as i128,
                        2 => p >= i16::MIN as i128 && p <= i16::MAX as i128,
                        _ => p >= i8::MIN as i128 && p <= i8::MAX as i128,
                    };
                    self.cpu.cf = !fits;
                    self.cpu.of = !fits;
                } else {
                    let size = self.op_size(ins, 0);
                    let v = self.op_value(ins, 0)?;
                    if size == 8 {
                        let r = (self.cpu.regs[RAX] as i64 as i128) * (v as i64 as i128);
                        self.cpu.regs[RAX] = r as u64;
                        self.cpu.regs[RDX] = (r >> 64) as u64;
                        self.cpu.cf = r != (r as i64 as i128);
                        self.cpu.of = self.cpu.cf;
                    } else if size == 4 {
                        let a = self.cpu.regs[RAX] as u32 as i32 as i64;
                        let b = v as u32 as i32 as i64;
                        let r = a * b;
                        self.cpu.regs[RAX] = (self.cpu.regs[RAX] & !0xFFFF_FFFF) | (r as u32 as u64);
                        self.cpu.regs[RDX] = (self.cpu.regs[RDX] & !0xFFFF_FFFF) | (((r >> 32) as u32) as u64);
                        self.cpu.cf = r != (r as i32 as i64);
                        self.cpu.of = self.cpu.cf;
                    } else if size == 2 {
                        let a = self.cpu.regs[RAX] as u16 as i16 as i32;
                        let b = v as u16 as i16 as i32;
                        let r = a * b;
                        self.cpu.regs[RAX] = (self.cpu.regs[RAX] & !0xFFFF) | (r as u16 as u64);
                        self.cpu.regs[RDX] = (self.cpu.regs[RDX] & !0xFFFF) | (((r >> 16) as u16) as u64);
                        self.cpu.cf = r != (r as i16 as i32);
                        self.cpu.of = self.cpu.cf;
                    } else if size == 1 {
                        let a = self.cpu.regs[RAX] as u8 as i8 as i16;
                        let b = v as u8 as i8 as i16;
                        let r = a * b;
                        self.cpu.regs[RAX] = (self.cpu.regs[RAX] & !0xFFFF) | (r as u16 as u64);
                        self.cpu.cf = r != (r as i8 as i16);
                        self.cpu.of = self.cpu.cf;
                    } else {
                        return Err(format!("imul with size {size} not implemented"));
                    }
                }
            }
            Mnemonic::Cmove | Mnemonic::Cmovne | Mnemonic::Cmovb | Mnemonic::Cmovae | Mnemonic::Cmovbe
            | Mnemonic::Cmova | Mnemonic::Cmovs | Mnemonic::Cmovns | Mnemonic::Cmovp | Mnemonic::Cmovnp
            | Mnemonic::Cmovl | Mnemonic::Cmovge | Mnemonic::Cmovle | Mnemonic::Cmovg | Mnemonic::Cmovo | Mnemonic::Cmovno => {
                let jm = match m {
                    Mnemonic::Cmove => Mnemonic::Je, Mnemonic::Cmovne => Mnemonic::Jne,
                    Mnemonic::Cmovb => Mnemonic::Jb, Mnemonic::Cmovae => Mnemonic::Jae,
                    Mnemonic::Cmovbe => Mnemonic::Jbe, Mnemonic::Cmova => Mnemonic::Ja,
                    Mnemonic::Cmovs => Mnemonic::Js, Mnemonic::Cmovns => Mnemonic::Jns,
                    Mnemonic::Cmovp => Mnemonic::Jp, Mnemonic::Cmovnp => Mnemonic::Jnp,
                    Mnemonic::Cmovl => Mnemonic::Jl, Mnemonic::Cmovge => Mnemonic::Jge,
                    Mnemonic::Cmovle => Mnemonic::Jle, Mnemonic::Cmovg => Mnemonic::Jg,
                    Mnemonic::Cmovo => Mnemonic::Jo, Mnemonic::Cmovno => Mnemonic::Jno,
                    _ => unreachable!(),
                };
                if self.cond(jm)? {
                    let v = self.op_value(ins, 1)?;
                    self.set_op(ins, 0, v)?;
                }
            }
            Mnemonic::Jmp => {
                let from = ins.ip();
                let to = self.target(ins)?;
                let via = self.via_of(ins);
                self.note_transfer(from, to, "jmp", via);
                self.cpu.rip = to;
                return Ok(());
            }
            Mnemonic::Call => {
                let t = self.target(ins)?;
                {
                    let via = self.via_of(ins);
                    self.note_transfer(ins.ip(), t, "call", via);
                }
                let w = self.word();
                if !self.apis.contains_key(&t) && self.call_stack.len() < 512 {
                    let entry = (self.cpu.regs[RSP] - w as u64) & 0xFFFF_FFFF;
                    self.call_stack.push((ins.ip(), entry, next));
                    self.calls_tracked += 1;
                }
                self.cpu.regs[RSP] -= w as u64;
                self.mem.write_int(self.cpu.regs[RSP], next, w)?;
                self.cpu.rip = t;
                return Ok(());
            }
            Mnemonic::Ret => {
                let w = self.word();
                let here = self.cpu.regs[RSP] & 0xFFFF_FFFF;
                if let Some((site, entry, expected)) = self.call_stack.pop() {
                    self.rets_compared += 1;
                    let v = self.mem.read_int(here, w)?;
                    if v == expected {
                        self.returns_matched += 1;
                        if here > entry {
                            self.cleanups_above += 1;
                        } else if here < entry && self.call_leaks.len() < 32 {
                            self.call_leaks.push(format!(
                                "the call at {site:#x} returned to the right address but with esp {here:#x}, below the {entry:#x} its call left - the callee took {} byte(s) the caller owns",
                                entry as i64 - here as i64
                            ));
                        }
                    } else if !self.mem.is_mapped(v) {
                        if self.call_leaks.len() < 32 {
                            self.call_leaks.push(format!(
                                "the ret at {:#x} popped {v:#x}, which is not mapped code - control left through a value that is data, not an address (the call at {site:#x} had pushed {expected:#x}, esp {here:#x} against entry {entry:#x})",
                                ins.ip()
                            ));
                        }
                    } else {
                        self.returns_elsewhere += 1;
                    }
                }
                let v = self.mem.read_int(self.cpu.regs[RSP], w)?;
                self.cpu.regs[RSP] += w as u64;
                // ret imm16
                if ins.op_count() > 0 {
                    self.cpu.regs[RSP] += self.op_value(ins, 0)?;
                }
                self.note_transfer(ins.ip(), v, "ret", "mem");
                self.cpu.rip = v;
                return Ok(());
            }
            Mnemonic::Je | Mnemonic::Jne | Mnemonic::Jb | Mnemonic::Jae | Mnemonic::Jbe | Mnemonic::Ja
            | Mnemonic::Js | Mnemonic::Jns | Mnemonic::Jp | Mnemonic::Jnp | Mnemonic::Jl | Mnemonic::Jge
            | Mnemonic::Jle | Mnemonic::Jg | Mnemonic::Jo | Mnemonic::Jno => {
                if self.cond(m)? {
                    self.cpu.rip = self.target(ins)?;
                    return Ok(());
                }
            }
            Mnemonic::Jecxz | Mnemonic::Jrcxz => {
                let mask = if self.bits == 32 { 0xFFFF_FFFF } else { u64::MAX };
                if self.cpu.regs[RCX] & mask == 0 {
                    self.cpu.rip = self.target(ins)?;
                    return Ok(());
                }
            }
            Mnemonic::Loop | Mnemonic::Loope | Mnemonic::Loopne => {
                let mask = if self.bits == 32 { 0xFFFF_FFFF } else { u64::MAX };
                let n = (self.cpu.regs[RCX] & mask).wrapping_sub(1) & mask;
                self.cpu.regs[RCX] = (self.cpu.regs[RCX] & !mask) | n;
                let take = n != 0
                    && match m {
                        Mnemonic::Loope => self.cpu.zf,
                        Mnemonic::Loopne => !self.cpu.zf,
                        _ => true,
                    };
                if take {
                    self.cpu.rip = self.target(ins)?;
                    return Ok(());
                }
            }
            Mnemonic::Seta | Mnemonic::Setae | Mnemonic::Setb | Mnemonic::Setbe | Mnemonic::Sete
            | Mnemonic::Setg | Mnemonic::Setge | Mnemonic::Setl | Mnemonic::Setle | Mnemonic::Setne
            | Mnemonic::Setno | Mnemonic::Setnp | Mnemonic::Setns | Mnemonic::Seto | Mnemonic::Setp | Mnemonic::Sets => {
                let jm = match m {
                    Mnemonic::Seta => Mnemonic::Ja, Mnemonic::Setae => Mnemonic::Jae,
                    Mnemonic::Setb => Mnemonic::Jb, Mnemonic::Setbe => Mnemonic::Jbe,
                    Mnemonic::Sete => Mnemonic::Je, Mnemonic::Setg => Mnemonic::Jg,
                    Mnemonic::Setge => Mnemonic::Jge, Mnemonic::Setl => Mnemonic::Jl,
                    Mnemonic::Setle => Mnemonic::Jle, Mnemonic::Setne => Mnemonic::Jne,
                    Mnemonic::Setno => Mnemonic::Jno, Mnemonic::Setnp => Mnemonic::Jnp,
                    Mnemonic::Setns => Mnemonic::Jns, Mnemonic::Seto => Mnemonic::Jo,
                    Mnemonic::Setp => Mnemonic::Jp, Mnemonic::Sets => Mnemonic::Js,
                    _ => unreachable!(),
                };
                let v = if self.cond(jm)? { 1 } else { 0 };
                self.set_op(ins, 0, v)?;
            }
            Mnemonic::Cdqe => {
                let v = self.cpu.regs[RAX] as u32 as i32;
                self.cpu.regs[RAX] = v as i64 as u64;
            }
            Mnemonic::Div | Mnemonic::Idiv => {
                let size = self.op_size(ins, 0);
                let dv = self.op_value(ins, 0)?;
                if dv == 0 {
                    return Err("guest divide by zero".into());
                }
                if size == 8 {
                    if m == Mnemonic::Div {
                        let num: u128 = ((self.cpu.regs[RDX] as u128) << 64) | self.cpu.regs[RAX] as u128;
                        let d = dv as u128;
                        self.cpu.regs[RAX] = (num / d) as u64;
                        self.cpu.regs[RDX] = (num % d) as u64;
                    } else {
                        let num: i128 = (((self.cpu.regs[RDX] as i64) as i128) << 64) | (self.cpu.regs[RAX] as u128 & u64::MAX as u128) as i128;
                        let d = dv as i64 as i128;
                        self.cpu.regs[RAX] = (num / d) as i64 as u64;
                        self.cpu.regs[RDX] = (num % d) as i64 as u64;
                    }
                } else if size == 4 {
                    let num: u64 = ((self.cpu.regs[RDX] as u32 as u64) << 32) | self.cpu.regs[RAX] as u32 as u64;
                    let d = dv as u32 as u64;
                    if m == Mnemonic::Div {
                        self.cpu.regs[RAX] = (num / d) as u32 as u64;
                        self.cpu.regs[RDX] = (num % d) as u32 as u64;
                    } else {
                        let snum = num as i64;
                        let sd = dv as u32 as i32 as i64;
                        self.cpu.regs[RAX] = (snum / sd) as i32 as u32 as u64;
                        self.cpu.regs[RDX] = (snum % sd) as i32 as u32 as u64;
                    }
                } else if size == 2 {
                    let num: u32 = ((self.cpu.regs[RDX] as u32 & 0xFFFF) << 16) | (self.cpu.regs[RAX] as u32 & 0xFFFF);
                    if m == Mnemonic::Div {
                        let d = (dv & 0xFFFF) as u32;
                        let q = num / d;
                        let r = num % d;
                        if q > 0xFFFF {
                            return Err("divide overflow".into());
                        }
                        self.cpu.regs[RAX] = (self.cpu.regs[RAX] & !0xFFFF) | q as u64;
                        self.cpu.regs[RDX] = (self.cpu.regs[RDX] & !0xFFFF) | r as u64;
                    } else {
                        let snum = num as i32;
                        let sd = (dv & 0xFFFF) as u16 as i16 as i32;
                        let q = snum / sd;
                        let r = snum % sd;
                        if !(-32768..=32767).contains(&q) {
                            return Err("divide overflow".into());
                        }
                        self.cpu.regs[RAX] = (self.cpu.regs[RAX] & !0xFFFF) | (q as u16 as u64);
                        self.cpu.regs[RDX] = (self.cpu.regs[RDX] & !0xFFFF) | (r as u16 as u64);
                    }
                } else if size == 1 {
                    let ax = self.cpu.regs[RAX] & 0xFFFF;
                    let d = dv & 0xFF;
                    if m == Mnemonic::Div {
                        let q = ax / d;
                        let r = ax % d;
                        if q > 0xFF {
                            return Err("divide overflow".into());
                        }
                        self.cpu.regs[RAX] = (self.cpu.regs[RAX] & !0xFFFF) | (r << 8) | q;
                    } else {
                        let sx = ax as u16 as i16 as i32;
                        let sd = (d as u8 as i8) as i32;
                        let q = sx / sd;
                        let r = sx % sd;
                        if !(-128..=127).contains(&q) {
                            return Err("divide overflow".into());
                        }
                        self.cpu.regs[RAX] = (self.cpu.regs[RAX] & !0xFFFF) | (((r as u8 as u64) << 8) | (q as u8 as u64));
                    }
                } else {
                    return Err(format!("div/idiv with size {size} not implemented"));
                }
            }
            Mnemonic::Mul => {
                let size = self.op_size(ins, 0);
                let v = self.op_value(ins, 0)?;
                if size == 8 {
                    let r = (self.cpu.regs[RAX] as u128) * (v as u128);
                    self.cpu.regs[RAX] = r as u64;
                    self.cpu.regs[RDX] = (r >> 64) as u64;
                    self.cpu.cf = r >> 64 != 0;
                    self.cpu.of = self.cpu.cf;
                } else if size == 4 {
                    let r = (self.cpu.regs[RAX] as u32 as u64) * (v as u32 as u64);
                    self.cpu.regs[RAX] = (self.cpu.regs[RAX] & !0xFFFF_FFFF) | (r as u32 as u64);
                    self.cpu.regs[RDX] = (self.cpu.regs[RDX] & !0xFFFF_FFFF) | ((r >> 32) as u32 as u64);
                    self.cpu.cf = r >> 32 != 0;
                    self.cpu.of = self.cpu.cf;
                } else if size == 2 {
                    let r = (self.cpu.regs[RAX] as u16 as u32) * (v as u16 as u32);
                    self.cpu.regs[RAX] = (self.cpu.regs[RAX] & !0xFFFF) | (r as u16 as u64);
                    self.cpu.regs[RDX] = (self.cpu.regs[RDX] & !0xFFFF) | ((r >> 16) as u16 as u64);
                    self.cpu.cf = r >> 16 != 0;
                    self.cpu.of = self.cpu.cf;
                } else if size == 1 {
                    let r = (self.cpu.regs[RAX] as u8 as u16) * (v as u8 as u16);
                    self.cpu.regs[RAX] = (self.cpu.regs[RAX] & !0xFFFF) | (r as u64);
                    self.cpu.cf = r >> 8 != 0;
                    self.cpu.of = self.cpu.cf;
                } else {
                    return Err(format!("mul with size {size} not implemented"));
                }
            }
            Mnemonic::Cqo => {
                let sign = (self.cpu.regs[RAX] as i64) < 0;
                self.cpu.regs[RDX] = if sign { u64::MAX } else { 0 };
            }
            Mnemonic::Cdq => {
                let sign = (self.cpu.regs[RAX] as i32) < 0;
                self.cpu.regs[RDX] = if sign { 0xFFFF_FFFF } else { 0 };
            }
            Mnemonic::Cmc => self.cpu.cf = !self.cpu.cf,
            Mnemonic::Clc => self.cpu.cf = false,
            Mnemonic::Stc => self.cpu.cf = true,
            Mnemonic::Sahf => {
                let v = (self.cpu.regs[RAX] >> 8) as u8;
                self.cpu.cf = v & 1 != 0;
                self.cpu.pf = v & 4 != 0;
                self.cpu.zf = v & 0x40 != 0;
                self.cpu.sf = v & 0x80 != 0;
            }
            Mnemonic::Lahf => {
                let mut v = 0x02u64;
                if self.cpu.cf {
                    v |= 1;
                }
                if self.cpu.pf {
                    v |= 4;
                }
                if self.cpu.zf {
                    v |= 0x40;
                }
                if self.cpu.sf {
                    v |= 0x80;
                }
                self.cpu.regs[RAX] = (self.cpu.regs[RAX] & !0xFF00) | (v << 8);
            }
            Mnemonic::Cbw => {
                let v = self.cpu.regs[RAX] as u8 as i8 as i16 as u16 as u64;
                self.cpu.regs[RAX] = (self.cpu.regs[RAX] & !0xFFFF) | v;
            }
            Mnemonic::Cwde => {
                let v = self.cpu.regs[RAX] as u16 as i16 as i32 as u32 as u64;
                self.cpu.regs[RAX] = (self.cpu.regs[RAX] & !0xFFFF_FFFF) | v;
            }
            Mnemonic::Cwd => {
                let sign = (self.cpu.regs[RAX] as u16 as i16) < 0;
                self.cpu.regs[RDX] = (self.cpu.regs[RDX] & !0xFFFF) | if sign { 0xFFFF } else { 0 };
            }
            Mnemonic::Shld | Mnemonic::Shrd => {
                let size = self.op_size(ins, 0);
                let bits = 8 * size as u32;
                let mask = if size >= 8 { u64::MAX } else { (1u64 << bits) - 1 };
                let dst = self.op_value(ins, 0)? & mask;
                let src = self.op_value(ins, 1)? & mask;
                let n = (self.op_value(ins, 2)? & 63) as u32 % bits;
                // Safe at every width, though it reads like the count-masking bug
                // RCL/RCR had: (arg & 63) mod 2^k equals arg mod 2^k for every
                // k <= 5, so masking to six bits and reducing mod width is the
                // same as masking to five bits first. bits is 8, 16, 32 or 64.
                if n != 0 {
                    let r = if m == Mnemonic::Shld {
                        ((dst << n) | (src >> (bits - n))) & mask
                    } else {
                        ((dst >> n) | (src << (bits - n))) & mask
                    };
                    self.cpu.cf = if m == Mnemonic::Shld {
                        (dst >> (bits - n)) & 1 == 1
                    } else {
                        (dst >> (n - 1)) & 1 == 1
                    };
                    self.set_szp(r, size);
                    self.set_op(ins, 0, r)?;
                }
            }
            Mnemonic::Bsf | Mnemonic::Bsr => {
                let size = self.op_size(ins, 0);
                let bits = 8 * size as u32;
                let mask = if size >= 8 { u64::MAX } else { (1u64 << bits) - 1 };
                let src = self.op_value(ins, 1)? & mask;
                self.cpu.zf = src == 0;
                if src != 0 {
                    let r = if m == Mnemonic::Bsf {
                        src.trailing_zeros() as u64
                    } else {
                        (bits - 1 - (src.leading_zeros() - (64 - bits))) as u64
                    };
                    self.set_op(ins, 0, r)?;
                }
            }
            Mnemonic::Bswap => {
                let v = self.op_value(ins, 0)?;
                let size = self.op_size(ins, 0);
                let r = if size == 8 { v.swap_bytes() } else { (v as u32).swap_bytes() as u64 };
                self.set_op(ins, 0, r)?;
            }
            Mnemonic::Leave => {
                self.cpu.regs[RSP] = self.cpu.regs[RBP];
                let w = self.word();
                let v = self.mem.read_int(self.cpu.regs[RSP], w)?;
                self.cpu.regs[RSP] += w as u64;
                self.cpu.regs[RBP] = v;
            }
            Mnemonic::Movsd | Mnemonic::Cmpsd if (0..ins.op_count()).any(|i| ins.op_kind(i) == OpKind::Register && ins.op_register(i).is_vector_register()) => {
                if !self.vector_exec(ins, m)? {
                    self.report.vector_skipped += 1;
                }
            }
            Mnemonic::Stosb | Mnemonic::Stosw | Mnemonic::Stosd | Mnemonic::Stosq
            | Mnemonic::Movsb | Mnemonic::Movsw | Mnemonic::Movsd | Mnemonic::Movsq => {
                let size = match m {
                    Mnemonic::Stosb | Mnemonic::Movsb => 1,
                    Mnemonic::Stosw | Mnemonic::Movsw => 2,
                    Mnemonic::Stosd | Mnemonic::Movsd => 4,
                    _ => 8,
                };
                let rep = ins.has_rep_prefix();
                let mut count = if rep { self.cpu.regs[RCX] } else { 1 };
                if self.trace && self.trace_copy {
                    eprintln!(
                        "[emu copy] dst={:#x} src={:#x} count={count} at {:#x}",
                        self.cpu.regs[RDI], self.cpu.regs[RSI], self.cpu.rip
                    );
                }
                if rep && count > 1_000_000 {
                    return Err(format!("rep with rcx={count} exceeds emulator cap"));
                }
                while count > 0 {
                    if matches!(m, Mnemonic::Stosb | Mnemonic::Stosw | Mnemonic::Stosd | Mnemonic::Stosq) {
                        let v = self.cpu.regs[RAX];
                        self.mem.write_int(self.cpu.regs[RDI], v, size)?;
                        self.advance(RDI, size);
                    } else {
                        let v = self.mem.read_int(self.cpu.regs[RSI], size)?;
                        self.mem.write_int(self.cpu.regs[RDI], v, size)?;
                        self.advance(RSI, size);
                        self.advance(RDI, size);
                    }
                    count -= 1;
                }
                if rep {
                    self.cpu.regs[RCX] = 0;
                }
            }
            Mnemonic::Lodsb | Mnemonic::Lodsw | Mnemonic::Lodsd | Mnemonic::Lodsq => {
                let size = match m {
                    Mnemonic::Lodsb => 1,
                    Mnemonic::Lodsw => 2,
                    Mnemonic::Lodsd => 4,
                    _ => 8,
                };
                let mask = if size >= 8 { u64::MAX } else { (1u64 << (8 * size)) - 1 };
                let rep = ins.has_rep_prefix();
                let mut count = if rep { self.cpu.regs[RCX] } else { 1 };
                if rep && count > 1_000_000 {
                    return Err(format!("rep with rcx={count} exceeds emulator cap"));
                }
                while count > 0 {
                    let v = self.mem.read_int(self.cpu.regs[RSI], size)?;
                    self.cpu.regs[RAX] = (self.cpu.regs[RAX] & !mask) | (v & mask);
                    self.advance(RSI, size);
                    count -= 1;
                }
                if rep {
                    self.cpu.regs[RCX] = 0;
                }
            }
            Mnemonic::Scasb | Mnemonic::Scasw | Mnemonic::Scasd | Mnemonic::Scasq
            | Mnemonic::Cmpsb | Mnemonic::Cmpsw | Mnemonic::Cmpsd | Mnemonic::Cmpsq => {
                let size = match m {
                    Mnemonic::Scasb | Mnemonic::Cmpsb => 1,
                    Mnemonic::Scasw | Mnemonic::Cmpsw => 2,
                    Mnemonic::Scasd | Mnemonic::Cmpsd => 4,
                    _ => 8,
                };
                let scas = matches!(m, Mnemonic::Scasb | Mnemonic::Scasw | Mnemonic::Scasd | Mnemonic::Scasq);
                let repe = ins.has_repe_prefix();
                let rep = repe || ins.has_repne_prefix();
                let mut count = if rep { self.cpu.regs[RCX] } else { 1 };
                let mut done = 0u64;
                while count > 0 {
                    done += 1;
                    if done > 4_000_000 {
                        return Err(format!("repeated compare ran {done} iterations without a match, past the emulator cap"));
                    }
                    let a = if scas {
                        self.cpu.regs[RAX]
                    } else {
                        self.mem.read_int(self.cpu.regs[RSI], size)?
                    };
                    let b = self.mem.read_int(self.cpu.regs[RDI], size)?;
                    self.cpu.cf = (a & if size >= 8 { u64::MAX } else { (1u64 << (8 * size)) - 1 }) < b;
                    self.set_szp(a.wrapping_sub(b), size);
                    self.advance(RDI, size);
                    if !scas {
                        self.advance(RSI, size);
                    }
                    count -= 1;
                    if rep && self.cpu.regs[RCX] > 0 {
                        self.cpu.regs[RCX] -= 1;
                    }
                    if rep && ((repe && !self.cpu.zf) || (!repe && self.cpu.zf)) {
                        break;
                    }
                }
            }
            Mnemonic::Xadd => {
                let size = self.op_size(ins, 0);
                let bits = (size * 8) as u32;
                let mask = if bits >= 64 { u64::MAX } else { (1u64 << bits) - 1 };
                let tgt = self.mem_target(ins)?;
                let dst = self.op_value(ins, 0)?;
                let src = self.op_value(ins, 1)? & mask;
                let (r, c) = dst.overflowing_add(src);
                let r = r & mask;
                self.cpu.cf = c && bits >= 64 || (dst & mask) + src > mask;
                self.cpu.of = ((dst ^ r) & (src ^ r)) >> (bits - 1) & 1 == 1;
                self.set_szp(r, size);
                self.op_write_at(ins, 1, dst & mask, tgt)?;
                self.op_write_at(ins, 0, r, tgt)?;
            }
            Mnemonic::Cmpxchg => {
                let size = self.op_size(ins, 0);
                let bits = (size * 8) as u32;
                let mask = if bits >= 64 { u64::MAX } else { (1u64 << bits) - 1 };
                let dst = self.op_value(ins, 0)?;
                let src = self.op_value(ins, 1)? & mask;
                let acc = self.cpu.regs[RAX] & mask;
                self.cpu.cf = acc < dst;
                self.cpu.of = false;
                self.set_szp(acc.wrapping_sub(dst) & mask, size);
                if acc == dst {
                    self.set_op(ins, 0, src)?;
                } else {
                    let keep = self.cpu.regs[RAX] & !mask;
                    self.cpu.regs[RAX] = keep | dst;
                }
            }
            Mnemonic::Bt | Mnemonic::Bts | Mnemonic::Btr | Mnemonic::Btc => {
                let a = self.op_value(ins, 0)?;
                let obits = 8 * self.op_size(ins, 0) as u64;
                let bit = self.op_value(ins, 1)? & (obits - 1);
                self.cpu.cf = (a >> bit) & 1 == 1;
                let r = match m {
                    Mnemonic::Bts => a | (1u64 << bit),
                    Mnemonic::Btr => a & !(1u64 << bit),
                    Mnemonic::Btc => a ^ (1u64 << bit),
                    _ => a,
                };
                if m != Mnemonic::Bt {
                    self.set_op(ins, 0, r)?;
                }
            }
            Mnemonic::Rdtsc => {
                let v = self.steps.wrapping_mul(antianalysis::ticks_per_step("rdtsc", self.anti_analysis));
                self.cpu.regs[RAX] = v & 0xFFFF_FFFF;
                self.cpu.regs[RDX] = (v >> 32) & 0xFFFF_FFFF;
                self.note_clock("rdtsc", v);
            }
            Mnemonic::Cpuid => {
                // report a generic modern CPU
                match self.cpu.regs[RAX] {
                    0 => {
                        self.cpu.regs[RAX] = 0x16;
                        self.cpu.regs[RBX] = u32::from_le_bytes(*b"Genu") as u64;
                        self.cpu.regs[RDX] = u32::from_le_bytes(*b"ineI") as u64;
                        self.cpu.regs[RCX] = u32::from_le_bytes(*b"ntel") as u64;
                    }
                    1 => {
                        let mut ecx: u32 = 1 | (1 << 9) | (1 << 19) | (1 << 20) | (1 << 23) | (1 << 28);
                        if !self.anti_analysis {
                            ecx |= antianalysis::CPUID_HYPERVISOR_BIT;
                        }
                        let seen = if ecx & antianalysis::CPUID_HYPERVISOR_BIT != 0 { "set" } else { "clear" };
                        self.aa_hit(
                            "vm.cpuid_hypervisor_bit",
                            "cpuid leaf 1, ecx bit 31 (hypervisor present)".into(),
                            format!("ecx bit 31 {seen}"),
                        );
                        self.cpu.regs[RAX] = 0x0003_06A9;
                        self.cpu.regs[RCX] = ecx as u64;
                        self.cpu.regs[RDX] = 1 << 4 | 1 << 5 | 1 << 8 | 1 << 15 | 1 << 23 | 1 << 24 | 1 << 25 | 1 << 26;
                    }
                    0x4000_0000 => {
                        if self.anti_analysis {
                            self.cpu.regs[RAX] = 0;
                            self.cpu.regs[RBX] = 0;
                            self.cpu.regs[RCX] = 0;
                            self.cpu.regs[RDX] = 0;
                            self.aa_hit(
                                "vm.cpuid_hypervisor_vendor",
                                "cpuid leaf 0x40000000 (hypervisor vendor)".into(),
                                "0 (leaf not supported)".into(),
                            );
                        } else {
                            self.cpu.regs[RAX] = antianalysis::VM_MAX_HYPERVISOR_LEAF as u64;
                            self.cpu.regs[RBX] = antianalysis::VM_VENDOR_WORDS[0] as u64;
                            self.cpu.regs[RCX] = antianalysis::VM_VENDOR_WORDS[1] as u64;
                            self.cpu.regs[RDX] = antianalysis::VM_VENDOR_WORDS[2] as u64;
                            self.aa_hit(
                                "vm.cpuid_hypervisor_vendor",
                                "cpuid leaf 0x40000000 (hypervisor vendor)".into(),
                                format!("max leaf {:#x}, vendor VMwareVMware", antianalysis::VM_MAX_HYPERVISOR_LEAF),
                            );
                        }
                    }
                    0x4000_0001 => {
                        let v = if self.anti_analysis { 0 } else { antianalysis::VM_INTERFACE_MAGIC };
                        self.cpu.regs[RAX] = v as u64;
                        self.cpu.regs[RBX] = 0;
                        self.cpu.regs[RCX] = 0;
                        self.cpu.regs[RDX] = 0;
                    }
                    _ => {
                        self.cpu.regs[RAX] = 0;
                        self.cpu.regs[RBX] = 0;
                        self.cpu.regs[RCX] = 0;
                        self.cpu.regs[RDX] = 0;
                    }
                }
            }
            Mnemonic::Salc => {
                let al = if self.cpu.cf { 0xFF } else { 0 };
                self.cpu.regs[RAX] = (self.cpu.regs[RAX] & !0xFF) | al;
            }
            Mnemonic::Cld => self.cpu.df = false,
            Mnemonic::Std => self.cpu.df = true,
            Mnemonic::Nop | Mnemonic::Endbr64 | Mnemonic::Endbr32 | Mnemonic::Int3 => {}
            Mnemonic::Int => {
                let n = if ins.op_count() > 0 && ins.op_kind(0) == OpKind::Immediate8 { ins.immediate8() } else { 3 };
                self.report.stop_class = Some(StopClass::FastFail);
                self.stop = Some(match n {
                    0x29 => format!(
                        "the program reached the MSVC fast-fail instruction (int 29h) at {:#x} - Windows treats it as an immediate abort, so the run stops here; a CRT check or an argument was rejected earlier in this run",
                        self.cpu.rip
                    ),
                    0x2C | 0x2D | 0x2E => format!(
                        "the program issued a debug-service interrupt ({n:#04x}) at {:#x}; that service belongs to the host debugger, which the interpreter does not provide",
                        self.cpu.rip
                    ),
                    _ => format!("software interrupt {n:#04x} at {:#x}: the interpreter has no handler for it", self.cpu.rip),
                });
                self.cpu.rip = next;
                return Ok(());
            }
            Mnemonic::Syscall => {
                let ssn = self.cpu.regs[RAX] & 0xFFFF;
                self.report.syscalls.push(format!("{ssn:#06x} at {:#x}", self.cpu.rip));
                self.report.stop_class = Some(StopClass::UnsupportedInstruction);
                self.stop = Some(format!(
                    "direct syscall (SSN {ssn:#06x}) at {:#x}: the interpreter cannot follow kernel calls, so everything recovered up to here is all this run can give; going further needs kernel-level tracing",
                    self.cpu.rip
                ));
                self.cpu.rip = next;
                return Ok(());
            }
            Mnemonic::Pause | Mnemonic::Mfence | Mnemonic::Lfence | Mnemonic::Sfence
            | Mnemonic::Prefetchnta | Mnemonic::Prefetcht0 | Mnemonic::Prefetcht1 | Mnemonic::Prefetcht2
            | Mnemonic::Ldmxcsr | Mnemonic::Stmxcsr | Mnemonic::Emms
            | Mnemonic::Fninit | Mnemonic::Fnclex | Mnemonic::Wait | Mnemonic::Fldcw => {}
            Mnemonic::Fnstcw => { self.set_op(ins, 0, 0x037F)?; }
            other if self.vector_exec(ins, other)? => {}
            other => {
                // SSE/AVX: no vector register file is modeled. Skipping keeps the
                // scalar execution going; the count is reported as a coverage limit.
                let vector = (0..ins.op_count()).any(|i| {
                    ins.op_kind(i) == OpKind::Register
                        && (ins.op_register(i).is_vector_register() || ins.op_register(i).is_mm())
                });
                if vector {
                    self.report.vector_skipped += 1;
                } else {
                    return Err(format!("unsupported instruction {other:?}"));
                }
            }
        }
        self.cpu.rip = next;
        Ok(())
    }

    fn vec_read(&self, ins: &Instruction, n: u32) -> Result<u128, String> {
        match ins.op_kind(n) {
            OpKind::Register => {
                let r = ins.op_register(n);
                if r.is_xmm() { Ok(self.cpu.xmm[r.number()]) } else { Ok(self.cpu.read_reg(r)? as u128) }
            }
            OpKind::Memory => {
                let (addr, _) = self.mem_op(ins)?;
                let size = ins.memory_size().size().clamp(1, 16);
                let b = self.mem.read(addr, size)?;
                let mut a = [0u8; 16];
                a[..size].copy_from_slice(&b);
                Ok(u128::from_le_bytes(a))
            }
            k => Err(format!("unsupported vector operand kind {k:?}")),
        }
    }

    fn vec_write(&mut self, ins: &Instruction, n: u32, v: u128, bytes: usize) -> Result<(), String> {
        match ins.op_kind(n) {
            OpKind::Register => {
                let r = ins.op_register(n);
                if r.is_xmm() {
                    self.cpu.xmm[r.number()] = v;
                    Ok(())
                } else {
                    self.cpu.write_reg(r, v as u64)
                }
            }
            OpKind::Memory => {
                let (addr, _) = self.mem_op(ins)?;
                self.mem.write(addr, &v.to_le_bytes()[..bytes])
            }
            k => Err(format!("unsupported vector destination kind {k:?}")),
        }
    }

    fn vector_exec(&mut self, ins: &Instruction, m: Mnemonic) -> Result<bool, String> {
        let xmm_only = (0..ins.op_count()).all(|i| ins.op_kind(i) != OpKind::Register || !ins.op_register(i).is_vector_register() || ins.op_register(i).is_xmm());
        if !xmm_only || ins.op_count() == 0 {
            return Ok(false);
        }
        let lanes = |a: u128, b: u128, w: usize, f: &dyn Fn(u64, u64) -> u64| -> u128 {
            let bits = w * 8;
            let mask: u128 = if bits == 128 { u128::MAX } else { (1u128 << bits) - 1 };
            let mut out = 0u128;
            for i in 0..(128 / bits) {
                let sh = i * bits;
                let r = f(((a >> sh) & mask) as u64, ((b >> sh) & mask) as u64) as u128 & mask;
                out |= r << sh;
            }
            out
        };
        match m {
            Mnemonic::Movdqu | Mnemonic::Movdqa | Mnemonic::Movups | Mnemonic::Movaps | Mnemonic::Movupd | Mnemonic::Movapd
            | Mnemonic::Vmovdqu | Mnemonic::Vmovdqa | Mnemonic::Vmovups | Mnemonic::Vmovaps | Mnemonic::Lddqu => {
                let v = self.vec_read(ins, 1)?;
                self.vec_write(ins, 0, v, 16)?;
            }
            Mnemonic::Movsd if ins.op_count() == 2 => {
                let mem_src = ins.op_kind(1) == OpKind::Memory;
                let v = self.vec_read(ins, 1)? & u64::MAX as u128;
                if mem_src {
                    self.vec_write(ins, 0, v, 8)?;
                } else if ins.op_kind(0) == OpKind::Register {
                    let r = ins.op_register(0);
                    let keep = self.cpu.xmm[r.number()] & !(u64::MAX as u128);
                    self.cpu.xmm[r.number()] = keep | v;
                } else {
                    self.vec_write(ins, 0, v, 8)?;
                }
            }
            Mnemonic::Movq | Mnemonic::Vmovq => {
                let v = self.vec_read(ins, 1)? & u64::MAX as u128;
                self.vec_write(ins, 0, v, 8)?;
            }
            Mnemonic::Movd | Mnemonic::Vmovd => {
                let v = self.vec_read(ins, 1)? & u32::MAX as u128;
                self.vec_write(ins, 0, v, 4)?;
            }
            Mnemonic::Pxor | Mnemonic::Xorps | Mnemonic::Xorpd | Mnemonic::Pand | Mnemonic::Andps | Mnemonic::Andpd
            | Mnemonic::Por | Mnemonic::Orps | Mnemonic::Orpd | Mnemonic::Pandn | Mnemonic::Andnps | Mnemonic::Andnpd
            | Mnemonic::Paddb | Mnemonic::Paddw | Mnemonic::Paddd | Mnemonic::Paddq
            | Mnemonic::Psubb | Mnemonic::Psubw | Mnemonic::Psubd | Mnemonic::Psubq => {
                if ins.op_count() != 2 {
                    return Ok(false);
                }
                let (a, b) = (self.vec_read(ins, 0)?, self.vec_read(ins, 1)?);
                let r = match m {
                    Mnemonic::Pxor | Mnemonic::Xorps | Mnemonic::Xorpd => a ^ b,
                    Mnemonic::Pand | Mnemonic::Andps | Mnemonic::Andpd => a & b,
                    Mnemonic::Por | Mnemonic::Orps | Mnemonic::Orpd => a | b,
                    Mnemonic::Pandn | Mnemonic::Andnps | Mnemonic::Andnpd => !a & b,
                    Mnemonic::Paddb => lanes(a, b, 1, &|x, y| x.wrapping_add(y)),
                    Mnemonic::Paddw => lanes(a, b, 2, &|x, y| x.wrapping_add(y)),
                    Mnemonic::Paddd => lanes(a, b, 4, &|x, y| x.wrapping_add(y)),
                    Mnemonic::Paddq => lanes(a, b, 8, &|x, y| x.wrapping_add(y)),
                    Mnemonic::Psubb => lanes(a, b, 1, &|x, y| x.wrapping_sub(y)),
                    Mnemonic::Psubw => lanes(a, b, 2, &|x, y| x.wrapping_sub(y)),
                    Mnemonic::Psubd => lanes(a, b, 4, &|x, y| x.wrapping_sub(y)),
                    _ => lanes(a, b, 8, &|x, y| x.wrapping_sub(y)),
                };
                self.vec_write(ins, 0, r, 16)?;
            }
            Mnemonic::Pshufd => {
                let src = self.vec_read(ins, 1)?;
                let imm = ins.immediate(2) as u8;
                let mut out = 0u128;
                for i in 0..4 {
                    let sel = (imm >> (i * 2)) & 3;
                    out |= ((src >> (sel as u32 * 32)) & u32::MAX as u128) << (i * 32);
                }
                self.vec_write(ins, 0, out, 16)?;
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn advance(&mut self, reg: usize, size: usize) {
        let d = if self.cpu.df { -(size as i64) } else { size as i64 };
        self.cpu.regs[reg] = (self.cpu.regs[reg] as i64).wrapping_add(d) as u64;
    }

    fn flags_word(&self) -> u64 {
        let mut w = 2u64;
        if self.cpu.cf { w |= 1; }
        if self.cpu.pf { w |= 4; }
        if self.cpu.zf { w |= 0x40; }
        if self.cpu.sf { w |= 0x80; }
        if self.cpu.of { w |= 0x800; }
        if self.cpu.df { w |= 0x400; }
        w
    }
}


impl Emu {
    fn insn_text(&self, at: u64) -> String {
        let Ok(bytes) = self.mem.fetch(at, 16) else {
            return "(unreadable)".into();
        };
        if bytes.is_empty() {
            return "(unreadable)".into();
        }
        let mut dec = Decoder::with_ip(self.bits as u32, &bytes, at, DecoderOptions::NONE);
        let ins = dec.decode();
        if ins.is_invalid() {
            return "(undecodable)".into();
        }
        fmt_insn(&ins)
    }

    fn fault_origin(&self, rip: u64, fault: u64) -> String {
        let text = self.insn_text(rip);
        let mut operand = String::new();
        let mut operand_regs: Vec<(&'static str, u64)> = Vec::new();
        let mut slot: Option<u64> = None;
        let mut from_stack = false;
        if let Ok(bytes) = self.mem.fetch(rip, 16) {
            if !bytes.is_empty() {
                let mut dec = Decoder::with_ip(self.bits as u32, &bytes, rip, DecoderOptions::NONE);
                let ins = dec.decode();
                if !ins.is_invalid() {
                    from_stack = ins.mnemonic() == iced_x86::Mnemonic::Ret;
                    for i in 0..ins.op_count() {
                        if ins.op_kind(i) != OpKind::Memory {
                            continue;
                        }
                        let base = ins.memory_base();
                        let index = ins.memory_index();
                        let disp = ins.memory_displacement64();
                        let scale = ins.memory_index_scale();
                        let mut parts: Vec<String> = Vec::new();
                        let mut ea = disp;
                        if base != Register::None {
                            let v = self.cpu.read_reg(base).unwrap_or(0);
                            ea = ea.wrapping_add(v);
                            parts.push(format!("{base:?}={v:#x}"));
                            if let Some(rn) = reg_name(base) {
                                operand_regs.push((rn, v));
                            }
                        }
                        if index != Register::None {
                            let v = self.cpu.read_reg(index).unwrap_or(0);
                            ea = ea.wrapping_add(v.wrapping_mul(scale as u64));
                            parts.push(format!("{index:?}={v:#x} scale={scale}"));
                            if let Some(rn) = reg_name(index) {
                                operand_regs.push((rn, v));
                            }
                        }
                        parts.push(format!("disp={disp:#x}"));
                        if self.bits == 32 {
                            ea &= 0xFFFF_FFFF;
                        }
                        let size = ins.memory_size().size().max(1);
                        let held = match self.mem.read_int(ea, size) {
                            Ok(v) => format!(", ea {ea:#x} held {v:#x}"),
                            Err(_) => format!(", ea {ea:#x} is not mapped"),
                        };
                        slot = Some(ea);
                        operand = format!(", addressing it through [{}]{held}", parts.join(" "));
                        break;
                    }
                }
            }
        }
        // Only the registers the transfer itself used can be where the target
        // came from. Naming any other register that happens to hold an API
        // return points at a value that never reached the target.
        let mut named: Vec<String> = Vec::new();
        for (rn, v) in operand_regs.iter().copied() {
            let v = v & 0xFFFF_FFFF;
            if v == 0 {
                continue;
            }
            if let Some(c) = self.report.api_calls.iter().rev().find(|c| ret_value(&c.ret) == Some(v)) {
                named.push(format!(
                    "{rn}={v:#x} is what {}!{} returned at step {}",
                    c.dll, c.name, c.step
                ));
            }
        }
        let named = if !named.is_empty() {
            named.join("; ")
        } else if let Some(ea) = slot {
            format!("the target came from the memory slot at {ea:#x}, not from a register")
        } else if from_stack {
            "the target came from the return address on the stack".to_string()
        } else if operand_regs.is_empty() {
            "the transfer names no register or slot the target could come from".to_string()
        } else {
            "no register the transfer used holds a value a stub returned".to_string()
        };
        let zero = match self.zero_slot_note(fault) {
            Some(note) => format!("; {note}"),
            None => String::new(),
        };
        format!("the fault at {fault:#x} is taken by `{text}` at {rip:#x}{operand}; {named}{zero}")
    }

    /// The stack slots the run read before a fault at a small address, and what
    /// is known about each one.
    ///
    /// A chain that ends at a small address is the shape a zero leaves behind:
    /// the stub read a slot nothing wrote, added something to it, and read
    /// through the result. Windows leaves that slot zero as well when the loader
    /// never filled it, so the fault is the stub's and not the model's; naming
    /// the slot and saying whether anything wrote it is what tells the two
    /// apart, and it is also how a slot in the frame above the initial pointer
    /// is kept from being read as the model's silence.
    fn zero_slot_note(&self, fault: u64) -> Option<String> {
        if fault >= 0x10000 {
            return None;
        }
        let mut slots: Vec<(u64, u64)> = Vec::new();
        for (rip, ea) in self.ea_log.borrow().iter().rev() {
            if !is_stack_region(*ea) || slots.iter().any(|(_, a)| a == ea) {
                continue;
            }
            slots.push((*rip, *ea));
            if slots.len() == 3 {
                break;
            }
        }
        if slots.is_empty() {
            return None;
        }
        let capped = if self.report.writes > self.report.write_log.len() as u64 {
            " (the write log dropped entries, so an absent record is not proof)"
        } else {
            ""
        };
        let initial = if self.report.initial_sp != 0 { self.report.initial_sp } else { INITIAL_SP };
        let mut parts: Vec<String> = Vec::new();
        for (rip, slot) in slots {
            let last = self.report.write_log.iter().rev().find(|(_, a, _, _)| *a == slot);
            let origin = match last {
                Some((w_rip, _, v, _)) => format!("the last write to it was {w_rip:#x} storing {v:#x}"),
                None if slot >= initial => format!(
                    "nothing wrote it and it is at or above the initial stack pointer {initial:#x}, inside the frame the loader leaves, so the frame is what has to answer for it"
                ),
                None => format!(
                    "nothing wrote it and it is below the initial stack pointer {initial:#x}, where Windows leaves the page zero as well, so this fault is the stub's and not the model's"
                ),
            };
            parts.push(format!("{rip:#x} read [{slot:#x}]: {origin}{capped}"));
        }
        Some(format!(
            "the fault address {fault:#x} is a small one, the shape a zero leaves behind; the stack slots the run read before it: {}",
            parts.join("; ")
        ))
    }

    fn disasm_now(&self) -> Vec<String> {
        let Some((va, n)) = self.asm_spec else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut at = va;
        for _ in 0..n {
            let bytes = match self.mem.fetch(at, 16) {
                Ok(b) if !b.is_empty() => b,
                _ => break,
            };
            let mut dec = Decoder::with_ip(self.bits as u32, &bytes, at, DecoderOptions::NONE);
            let ins = dec.decode();
            if ins.is_invalid() {
                out.push(format!("{at:#x}  (undecodable)"));
                break;
            }
            out.push(format!("{at:#x}  {}", fmt_insn(&ins)));
            at = at.wrapping_add(ins.len() as u64);
        }
        out
    }
}

impl Emu {
    fn transfer_class(&self, at: u64) -> &'static str {
        let Ok(bytes) = self.mem.fetch(at, 16) else {
            return "unknown";
        };
        let mut dec = Decoder::with_ip(self.bits as u32, &bytes, at, DecoderOptions::NONE);
        let ins = dec.decode();
        if ins.is_invalid() {
            return "unknown";
        }
        if ins.mnemonic() == iced_x86::Mnemonic::Ret {
            return "stack return";
        }
        for i in 0..ins.op_count() {
            match ins.op_kind(i) {
                OpKind::Memory => return "memory slot",
                OpKind::Register => return "register",
                _ => {}
            }
        }
        "unknown"
    }
}

fn reg_name(r: Register) -> Option<&'static str> {
    Some(match r {
        Register::EAX | Register::RAX => "rax",
        Register::EBX | Register::RBX => "rbx",
        Register::ECX | Register::RCX => "rcx",
        Register::EDX | Register::RDX => "rdx",
        Register::ESI | Register::RSI => "rsi",
        Register::EDI | Register::RDI => "rdi",
        Register::EBP | Register::RBP => "rbp",
        Register::ESP | Register::RSP => "rsp",
        _ => return None,
    })
}

fn fmt_insn(ins: &Instruction) -> String {
    use iced_x86::Formatter as _;
    let mut f = iced_x86::IntelFormatter::new();
    let mut s = String::new();
    f.format(ins, &mut s);
    s
}

fn summarize(r: &EmuReport) -> Vec<String> {
    let mut out = Vec::new();
    if !r.not_implemented.is_empty() {
        let mut names: Vec<String> = r.not_implemented.iter().map(|(n, c)| format!("{n} ({c})")).collect();
        names.sort();
        let total: u64 = r.not_implemented.iter().map(|(_, c)| *c).sum();
        out.push(format!(
            "{total} call(s) to {} API(s) returned failure because the emulator does not implement them: {}",
            r.not_implemented.len(),
            names.join(", ")
        ));
    }
    out.push(format!("{} instructions executed, {} API calls observed", r.steps, r.api_calls.len()));
    if let Some((lo, hi)) = r.esp_range {
        let line = match r.esp_off_stack {
            Some((step, sp)) => format!(
                "stack: esp stayed between {lo:#x} and {hi:#x} and left the thread stack at step {step} with esp={sp:#x} - the run switched to a stack of its own"
            ),
            None => format!("stack: esp stayed between {lo:#x} and {hi:#x}, always inside the thread stack {STACK_BASE:#x}..{STACK_TOP:#x}"),
        };
        out.push(line);
    }
    if r.vector_skipped > 0 {
        out.push(format!("{} SSE/AVX instructions skipped (vector values not modeled - coverage limit)", r.vector_skipped));
    }
    if !r.files.is_empty() {
        let bait: Vec<_> = r.files.iter().filter(|f| f.path.contains("Login Data") || f.path.contains("Cookies") || f.path.contains("wallet") || f.path.contains("passwords") || f.path.contains("logins.json") || f.path.contains("tokens")).collect();
        out.push(format!("{} file operations; {} touched the fake credential/wallet files (STEALER-LIKE INTEREST)", r.files.len(), bait.len()));
    }
    if !r.registry.is_empty() {
        out.push(format!("{} registry operations", r.registry.len()));
        if r.registry.iter().any(|e| e.key.contains("CurrentVersion\\Run")) {
            out.push("wrote/queried a Run key - persistence behavior".into());
        }
    }
    if !r.network.is_empty() {
        out.push(format!("{} network operations attempted (all answered by the fake network layer)", r.network.len()));
    }
    if !r.processes.is_empty() {
        out.push(format!("{} process operations (all fake - nothing was spawned)", r.processes.len()));
    }
    if !r.mutexes.is_empty() {
        out.push(format!("mutexes: {}", r.mutexes.join(", ")));
    }
    if let Some(wx) = &r.wx_events {
        if !wx.is_empty() {
            let capped = if r.wx_dropped > 0 {
                format!(" (and {} more address(es) past the cap)", r.wx_dropped)
            } else {
                String::new()
            };
            out.push(format!(
                "{} write-then-execute event(s) - in-memory unpacking/decoding observed{capped}",
                wx.len()
            ));
        }
    }
    if !r.unsupported.is_empty() {
        out.push(format!("coverage limits hit (unstubbed APIs or unsupported instructions); trace may be partial"));
    }
    out
}

// ---------------------------------------------------------------- fake Windows API layer
// Every handler is in-memory only. No host fs, registry, socket or process
// call exists below - that is the isolation property the tests assert on.

impl Emu {
    fn ret(&mut self, v: u64) {
        self.cpu.regs[RAX] = if self.bits == 32 { v & 0xFFFF_FFFF } else { v };
    }
    fn module_stem(name: &str) -> String {
        let l = name.trim().to_ascii_lowercase();
        let base = l.rsplit(['\\', '/']).next().unwrap_or(&l).to_string();
        base.strip_suffix(".dll").unwrap_or(&base).to_string()
    }

    fn module_region(&self) -> (u64, u64) {
        if self.bits == 32 { (0x7E20_0000, 0x7F00_0000) } else { (0x7FEF_F200_0000, 0x7FEF_F800_0000) }
    }

    /// A loaded module's handle is the base of a mapped image with a readable
    /// DOS/NT header, so a program that walks from the handle to the header
    /// finds one. kernel32 and ntdll keep their own bases; every other name gets
    /// the next slot of the module region, the same slot on every load. When the
    /// region is full the old small handle is the fallback and the caller can
    /// tell, since it is not inside the region.
    fn module_base_for(&mut self, name: &str) -> u64 {
        let stem = Self::module_stem(name);
        let (ntdll_base, k32_base) = fake_module_bases(self.bits != 32);
        if stem == "kernel32" {
            return k32_base;
        }
        if stem == "ntdll" {
            return ntdll_base;
        }
        if let Some((&h, _)) = self.handles.iter().find(|(_, v)| Self::module_stem(v) == stem) {
            return h;
        }
        let (lo, hi) = self.module_region();
        let used = self.handles.keys().filter(|h| **h >= lo && **h < hi).count() as u64;
        let base = lo + used * FAKE_MODULE_SIZE;
        if base + FAKE_MODULE_SIZE > hi {
            return self.handle();
        }
        self.mem.map(base, FAKE_MODULE_SIZE);
        let _ = write_fake_pe_header(&mut self.mem, base, self.bits != 32);
        self.publish_module_exports(base, name);
        base
    }

    /// Give a module image a real export directory: the names the offline
    /// catalogue lists for that module, each pointing at the emulator's stub for
    /// it, sorted the way a loader's binary search expects. A program that walks
    /// the export table by name now finds the name instead of an empty table, and
    /// a call through it lands on a stub that is logged. The names are the
    /// catalogue's, which for most modules are API-metadata names and not a read
    /// of the real export table, and the ordinals are sequential, not the real
    /// ones. Returns (published, skipped); a name whose stub cannot be reached by
    /// a 32-bit RVA or that does not fit in the image is skipped and counted,
    /// never written wrong.
    fn publish_module_exports(&mut self, base: u64, dll: &str) -> (usize, usize) {
        static CATALOGUE: std::sync::OnceLock<Option<crate::exportcat::Catalogue>> = std::sync::OnceLock::new();
        let cat = match CATALOGUE.get_or_init(|| crate::exportcat::Catalogue::load().ok()) {
            Some(c) => c,
            None => return (0, 0),
        };
        let stem = Self::module_stem(dll);
        let norm = format!("{stem}.dll");
        let dll = norm.as_str();
        let mut names: Vec<String> = Vec::new();
        for m in cat.modules() {
            if Self::module_stem(&m.name) == stem && (m.bits == 0 || m.bits == self.bits) {
                for e in &m.exports {
                    if let (Some(n), None) = (&e.name, &e.forwarder) {
                        names.push(n.clone());
                    }
                }
            }
        }
        names.sort();
        names.dedup();
        if names.is_empty() {
            return (0, 0);
        }
        let dir = base + EXPORT_RVA;
        let room = FAKE_MODULE_SIZE - EXPORT_RVA;
        let mut skipped = 0usize;
        let mut kept: Vec<(String, u32)> = Vec::new();
        let mut used = 40u64 + (dll.len() as u64 + 1);
        for n in names {
            let va = self.stub_for(dll, &n);
            let rva = va.wrapping_sub(base);
            let cost = 4 + 4 + 2 + n.len() as u64 + 1;
            if va <= base || rva > 0x7FFF_FFFF || used + cost > room {
                skipped += 1;
                continue;
            }
            used += cost;
            kept.push((n, rva as u32));
        }
        let count = kept.len() as u64;
        let functions = dir + 40;
        let name_ptrs = functions + count * 4;
        let ordinals = name_ptrs + count * 4;
        let dll_name = ordinals + count * 2;
        let mut strings = dll_name + dll.len() as u64 + 1;
        let rva_of = |va: u64| (va - base) as u32;
        let mut ok = true;
        let mut put = |mem: &mut Memory, at: u64, b: &[u8]| {
            if mem.write_at_load(at, b).is_err() {
                ok = false;
            }
        };
        put(&mut self.mem, dll_name, dll.as_bytes());
        for (i, (n, rva)) in kept.iter().enumerate() {
            let i = i as u64;
            put(&mut self.mem, functions + i * 4, &rva.to_le_bytes());
            put(&mut self.mem, name_ptrs + i * 4, &rva_of(strings).to_le_bytes());
            put(&mut self.mem, ordinals + i * 2, &(i as u16).to_le_bytes());
            put(&mut self.mem, strings, n.as_bytes());
            strings += n.len() as u64 + 1;
        }
        put(&mut self.mem, dir + 12, &rva_of(dll_name).to_le_bytes());
        put(&mut self.mem, dir + 16, &1u32.to_le_bytes());
        put(&mut self.mem, dir + 20, &(count as u32).to_le_bytes());
        put(&mut self.mem, dir + 24, &(count as u32).to_le_bytes());
        put(&mut self.mem, dir + 28, &rva_of(functions).to_le_bytes());
        put(&mut self.mem, dir + 32, &rva_of(name_ptrs).to_le_bytes());
        put(&mut self.mem, dir + 36, &rva_of(ordinals).to_le_bytes());
        let nt = base + self.mem.read_int(base + 0x3c, 4).unwrap_or(0x80);
        let dir_off = if self.bits == 32 { 0x60 } else { 0x70 };
        put(&mut self.mem, nt + 24 + dir_off + 4, &((strings - dir) as u32).to_le_bytes());
        if !ok {
            return (0, kept.len() + skipped);
        }
        (kept.len(), skipped)
    }

    fn handle(&mut self) -> u64 {
        self.next_handle += 0x10;
        self.next_handle
    }
    fn crt_var(&mut self, key: &str) -> u64 {
        if let Some(a) = self.crt_vars.get(key) {
            return *a;
        }
        let a = self.heap_next;
        self.heap_next += 16;
        self.mem.map(a, 16);
        self.crt_vars.insert(key.to_string(), a);
        a
    }

    fn crt_block(&mut self) -> u64 {
        if let Some(a) = self.crt_vars.get("block") {
            return *a;
        }
        let path = "C:\\Users\\Sandbox\\AppData\\Local\\Temp\\sample.exe";
        let base = self.heap_next;
        self.heap_next += 0x400;
        self.mem.map(base, 0x400);
        let ansi = format!("{path}\0").into_bytes();
        let _ = self.mem.write(base, &ansi);
        let wide: Vec<u8> = format!("{path}\0").encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        let _ = self.mem.write(base + 0x100, &wide);
        let _ = self.mem.write_int(base + 0x200, base, 4);
        let _ = self.mem.write_int(base + 0x204, 0, 4);
        let _ = self.mem.write_int(base + 0x220, 0, 4);
        self.crt_vars.insert("block".to_string(), base);
        base
    }

    fn crt_data_symbol(&mut self, n: &str) -> Option<u64> {
        let data = matches!(
            n,
            "_acmdln" | "_wcmdln" | "_pgmptr" | "_wpgmptr" | "__argv" | "__argc" | "_environ" | "_wenviron"
        );
        if !data {
            return None;
        }
        self.crt_symbol(n)
    }

    fn crt_symbol(&mut self, n: &str) -> Option<u64> {
        let known = matches!(
            n,
            "_acmdln" | "__p__acmdln" | "_pgmptr" | "__p__pgmptr"
                | "_wcmdln" | "__p__wcmdln" | "_wpgmptr" | "__p__wpgmptr"
                | "__argv" | "__p___argv" | "__argc" | "__p___argc"
                | "_environ" | "__p__environ" | "_wenviron" | "__p__wenviron"
                | "__p__fmode" | "__p__commode" | "_errno" | "__doserrno"
        );
        if !known {
            return None;
        }
        let b = self.crt_block();
        let w = self.word();
        let val = match n {
            "_wcmdln" | "__p__wcmdln" | "_wpgmptr" | "__p__wpgmptr" => b + 0x100,
            "__argv" | "__p___argv" => b + 0x200,
            "_environ" | "__p__environ" | "_wenviron" | "__p__wenviron" => b + 0x220,
            "__argc" | "__p___argc" => 1,
            "__p__fmode" | "__p__commode" | "_errno" | "__doserrno" => 0,
            _ => b,
        };
        let v = self.crt_var(n);
        let _ = self.mem.write_int(v, val, w);
        Some(v)
    }
    fn arg_str(&self, n: usize, wide: bool) -> String {
        let va = self.arg(n);
        if va == 0 {
            return "NULL".into();
        }
        let s = self.mem.read_cstr(va, wide, 260);
        if s.is_empty() { format!("{va:#x}") } else { s }
    }
    fn env_get(&self, name: &str) -> Option<&str> {
        self.fake_env.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
    fn fs_find(&self, path: &str) -> Option<&(String, Vec<u8>)> {
        self.fake_fs.iter().find(|(p, _)| p.eq_ignore_ascii_case(path))
    }
    fn expand_env(&self, s: &str) -> String {
        let mut out = s.to_string();
        for (k, v) in &self.fake_env {
            out = out.replace(&format!("%{k}%"), v);
        }
        out
    }
}

fn fault_addr(err: &str) -> Option<u64> {
    for pat in ["unmapped 0x", "read-only 0x", "no-access 0x"] {
        if let Some(rest) = err.split(pat).nth(1) {
            if let Ok(v) = u64::from_str_radix(rest.split(|c: char| !c.is_ascii_hexdigit()).next().unwrap_or(""), 16) {
                return Some(v);
            }
        }
    }
    None
}

impl Emu {
    fn dispatch_seh(&mut self, fault: u64, rip: u64, text: &str) -> bool {
        if self.report.fault_rip.is_none() {
            self.report.fault_rip = Some(rip);
            self.report.fault_bytes = self.mem.read(rip, 8).ok();
        }
        if self.seh_used >= 8 {
            return false;
        }
        let mut list = match self.mem.read_int(self.cpu.fs_base, 4) {
            Ok(v) => v,
            Err(_) => return false,
        };
        let mut frames: Vec<(u64, u64)> = Vec::new();
        self.call_stack.clear();
        while list != 0 && list != u32::MAX as u64 && frames.len() < 8 {
            let next = match self.mem.read_int(list, 4) {
                Ok(v) => v,
                Err(_) => break,
            };
            let handler = match self.mem.read_int(list + 4, 4) {
                Ok(v) => v,
                Err(_) => break,
            };
            if handler == 0 || self.mem.read(handler, 1).is_err() {
                break;
            }
            frames.push((list, handler));
            list = next;
        }
        if frames.is_empty() {
            return false;
        }
        let walked = frames.len();
        // The emulator's own top-level frame is the end of the chain: when the
        // walk reaches it, the program has no handler left. Continuing past an
        // unhandled exception would be inventing execution, so the run stops
        // and says which frame ended it.
        if frames.iter().any(|(_, h)| *h == SEH_BASE_HANDLER) {
            frames.retain(|(_, h)| *h != SEH_BASE_HANDLER);
            if frames.is_empty() {
                let audit = format!(
                    "stack audit at the stop: {} call(s) tracked, {} return(s) compared, {} to the address their call pushed ({} above entry, a callee that removed its own arguments), {} popped a value that is not mapped code, {} returned into mapped code by a different door, {} call(s) still open - the audit restarts at every exception dispatch, because a dispatch rewrites the stack",
                    self.calls_tracked,
                    self.rets_compared,
                    self.returns_matched,
                    self.cleanups_above,
                    self.rets_compared.saturating_sub(self.returns_matched).saturating_sub(self.returns_elsewhere),
                    self.returns_elsewhere,
                    self.call_stack.len()
                );
                self.report.seh.push(audit);
                let leaks: Vec<String> = self.call_leaks.clone();
                for line in leaks.iter() {
                    self.report.seh.push(line.clone());
                }
                self.report.stop_class = Some(StopClass::HandlerChainExhausted);
                self.stop = Some(format!(
                    "the program's own exception chain is exhausted: the fault at {fault:#x} reached the thread's top-level frame, which ends the thread - the run stops here"
                ));
                return true;
            }
        }
        frames.retain(|(_, h)| !self.seh_tried.contains(h));
        if frames.is_empty() {
            self.report.stop_class = Some(StopClass::HandlerChainExhausted);
            self.stop = Some(format!(
                "every handler in the chain ({walked} frame(s)) was tried for the fault at {fault:#x} and none of them continued execution - the emulated 32-bit dispatch stops here{}",
                if self.in_handler || self.handler_faults > 0 {
                    format!(
                        "; it faulted inside the program's own exception handler, at an address that handler computed - the usual way that happens is a handler walking the exception chain to recover saved registers, and the chain's head is modelled here while the thread start-up frames below it are not, so state a handler recovers from there is not there to find"
                    )
                } else {
                    String::new()
                }
            ));
            return true;
        }
        let (frame, handler) = frames[0];
        let rsp = self.cpu.regs[RSP];
        self.report.seh.push(format!(
            "dispatch entry: fault {fault:#x} at {rip:#x} handler {handler:#x} regs rax={:#x} rcx={:#x} rdx={:#x} rbx={:#x} rbp={:#x} rsi={:#x} rdi={:#x} rsp={:#x}",
            self.cpu.regs[RAX], self.cpu.regs[RCX], self.cpu.regs[RDX], self.cpu.regs[RBX], self.cpu.regs[RBP], self.cpu.regs[RSI], self.cpu.regs[RDI], self.cpu.regs[RSP]
        ));
        let record = SEH_SCRATCH;
        let context = SEH_SCRATCH + 0x100;
        let mut sp = (rsp.saturating_sub(0x40)) & !0xF;
        self.mem.map(record & !0xFFF, 0x400);
        let _ = self.mem.write_int(record, 0xC000_0005, 4);
        let _ = self.mem.write_int(record + 4, 0, 4);
        let _ = self.mem.write_int(record + 8, 0, 4);
        let _ = self.mem.write_int(record + 0xc, rip, 4);
        let _ = self.mem.write_int(record + 0x10, 2, 4);
        let _ = self.mem.write_int(record + 0x14, 1, 4);
        let _ = self.mem.write_int(record + 0x18, fault, 4);
        let _ = self.mem.write_int(context, 0x10007, 4);
        for (off, idx) in [(0x9c, RDI), (0xa0, RSI), (0xa4, RBX), (0xa8, RDX), (0xac, RCX), (0xb0, RAX), (0xb4, RBP)] {
            let _ = self.mem.write_int(context + off, self.cpu.regs[idx] & 0xFFFF_FFFF, 4);
        }
        let _ = self.mem.write_int(context + 0xb8, rip, 4);
        let _ = self.mem.write_int(context + 0xc0, 0x202, 4);
        let _ = self.mem.write_int(context + 0xc4, rsp, 4);
        for v in [0u64, context, frame, record, SEH_RETURN] {
            sp -= 4;
            if self.mem.write_int(sp, v, 4).is_err() {
                return false;
            }
        }
        self.cpu.regs[RSP] = sp;
        self.cpu.rip = handler;
        self.seh_handlers.push(handler);
        self.in_handler = true;
        self.seh_step = self.steps;
        self.handler_faults = 0;
        self.seh_used += 1;
        self.seh_last = Some((fault, handler));
        self.seh_frame = frame;
        self.seh_tried.push(handler);
        self.seh_context = context;
        self.seh_fault_rip = rip;
        if self.report.fault_rip.is_none() {
            self.report.fault_rip = Some(rip);
            self.report.fault_bytes = self.mem.read(rip, 8).ok();
        }
        self.report.seh.push(format!(
            "fault {fault:#x} at {rip:#x} (`{text}`) handed to the handler at {handler:#x} from frame {frame:#x} ({} frame(s) walked from fs:[0]); the 32-bit dispatch is emulated, not a real exception dispatcher",
            frames.len()
        ));
        self.report.seh.push(self.fault_origin(rip, fault));
        true
    }

    fn dispatch_veh(&mut self, fault: u64, rip: u64, text: &str) -> bool {
        if self.bits == 32 || self.veh_handlers.is_empty() || self.veh_used >= 4 || self.veh_pending {
            return false;
        }
        let handler = self.veh_handlers[0];
        self.mem.map(VEH_SCRATCH, PAGE * 2);
        let record = VEH_SCRATCH;
        let context = VEH_SCRATCH + 0x100;
        let pointers = VEH_SCRATCH + 0x700;
        let _ = self.mem.write_int(record, 0xC000_0005, 4);
        let _ = self.mem.write_int(record + 4, 0, 4);
        let _ = self.mem.write_int(record + 8, 0, 8);
        let _ = self.mem.write_int(record + 0x10, rip, 8);
        let _ = self.mem.write_int(record + 0x18, 2, 4);
        let _ = self.mem.write_int(record + 0x1c, 0, 4);
        let _ = self.mem.write_int(record + 0x20, 0, 8);
        let _ = self.mem.write_int(record + 0x28, fault, 8);
        let _ = self.mem.write_int(context, 0x0010_000F, 4);
        let _ = self.mem.write_int(context + 0x34, 0x1F80, 4);
        let _ = self.mem.write_int(context + 0x44, 0x202, 4);
        for (off, idx) in [(0x78, RAX), (0x80, RCX), (0x88, RDX), (0x90, RBX), (0x98, RSP), (0xa0, RBP), (0xa8, RSI), (0xb0, RDI)] {
            let v = self.cpu.regs[idx];
            let _ = self.mem.write_int(context + off, v, 8);
        }
        for (i, off) in (0xb8..=0xf0).step_by(8).enumerate() {
            let v = self.cpu.regs[8 + i];
            let _ = self.mem.write_int(context + off, v, 8);
        }
        let _ = self.mem.write_int(context + 0xf8, rip, 8);
        let _ = self.mem.write_int(pointers, record, 8);
        let _ = self.mem.write_int(pointers + 8, context, 8);
        let mut sp = self.cpu.regs[RSP] & !0xF;
        sp -= 8;
        if self.mem.write_int(sp, VEH_RETURN, 8).is_err() {
            return false;
        }
        self.cpu.regs[RSP] = sp;
        self.cpu.regs[RCX] = pointers;
        self.cpu.rip = handler;
        self.veh_pending = true;
        self.veh_used += 1;
        self.report.seh.push(format!(
            "fault {fault:#x} at {rip:#x} (`{text}`) handed to the vectored exception handler at {handler:#x}, registered through AddVectoredExceptionHandler; the 64-bit dispatch is emulated, not a real exception dispatcher"
        ));
        true
    }

    fn finish_veh(&mut self) {
        self.veh_pending = false;
        let context = VEH_SCRATCH + 0x100;
        let action = self.cpu.regs[RAX] as u32 as i32;
        if action == -1 {
            for (off, idx) in [(0x78, RAX), (0x80, RCX), (0x88, RDX), (0x90, RBX), (0x98, RSP), (0xa0, RBP), (0xa8, RSI), (0xb0, RDI)] {
                if let Ok(v) = self.mem.read_int(context + off, 8) {
                    self.cpu.regs[idx] = v;
                }
            }
            for (i, off) in (0xb8..=0xf0).step_by(8).enumerate() {
                if let Ok(v) = self.mem.read_int(context + off, 8) {
                    self.cpu.regs[8 + i] = v;
                }
            }
            if let Ok(v) = self.mem.read_int(context + 0xf8, 8) {
                self.cpu.rip = v;
            }
            let rip = self.cpu.rip;
            self.report.seh.push(format!("the vectored handler asked to continue execution and resumed at {rip:#x}"));
        } else {
            let handler = self.veh_handlers.first().copied().unwrap_or(0);
            self.report.stop_class = Some(StopClass::HandlerChainExhausted);
            self.stop = Some(format!(
                "the vectored exception handler at {handler:#x} returned {action} instead of continuing execution, so the run stops here"
            ));
        }
    }

    fn seh4_role(&self, va: u64) -> &'static str {
        if va == 0 {
            return "null";
        }
        let d = |off: u64| self.mem.read_int(va.wrapping_add(off), 4).unwrap_or(u64::MAX);
        let first = d(0);
        if first == 0x10007 {
            return "context (first dword is the CONTEXT_i386 flags value 0x10007)";
        }
        if first != u64::MAX && (first as u32) >= 0xC000_0000 && (first as u32) != 0xFFFF_FFFF {
            return "exception record (first dword is an error-severity status)";
        }
        let second = d(4);
        if second != u64::MAX && self.mem.prot_of(second) & P_EXEC != 0 && self.mem.read(second, 1).is_ok() {
            return "registration (second dword is executable code)";
        }
        if first != u64::MAX {
            let level = d(0x10) as u32 as i32;
            let handler = d(0x18);
            if (level == 0 || level == -1) && self.mem.prot_of(handler) & P_EXEC != 0 && self.mem.read(handler, 1).is_ok() {
                return "scope table (four-dword header, then triples ending in a code address)";
            }
        }
        if self.mem.prot_of(va) & P_EXEC != 0 && self.mem.read(va, 1).is_ok() {
            return "code address";
        }
        "unknown (matches none of the four shapes)"
    }

    fn seh_chain_report(&self, r: &mut EmuReport) {
        if self.bits != 32 || self.seh_used == 0 {
            return;
        }
        let mut list = match self.mem.read_int(self.cpu.fs_base, 4) {
            Ok(v) => v,
            Err(_) => return,
        };
        let mut rows: Vec<String> = Vec::new();
        for _ in 0..12 {
            if list == 0 || list == u32::MAX as u64 {
                break;
            }
            let next = match self.mem.read_int(list, 4) {
                Ok(v) => v,
                Err(_) => break,
            };
            let handler = match self.mem.read_int(list + 4, 4) {
                Ok(v) => v,
                Err(_) => break,
            };
            let home = if handler == SEH_BASE_HANDLER {
                "the emulator's own top-level frame".to_string()
            } else if handler >= self.img_base && handler < self.img_base + self.img_size {
                format!("the program's own image at rva {:#x}", handler - self.img_base)
            } else if (0x7ff0_0000..0x8000_0000).contains(&handler) {
                "a fake API stub".to_string()
            } else if self.mem.map_log.iter().any(|(b, _)| *b <= handler && handler < b + PAGE) {
                "a module mapped during the run".to_string()
            } else {
                "outside every image the emulator mapped".to_string()
            };
            rows.push(format!("frame {list:#x} handler {handler:#x} in {home}"));
            list = next;
        }
        if rows.is_empty() {
            r.seh.push("the SEH chain at the stop is empty".to_string());
        } else {
            r.seh.push(format!("the SEH chain at the stop, from fs:[0] down: {}", rows.join("; ")));
        }
    }

    fn call_guest(&mut self, target: u64, args: &[u64], call: GuestCall) {
        let w = self.word() as u64;
        if self.call_guest_depth >= 8 {
            self.report.stop_class = Some(StopClass::StackError);
            self.stop = Some(format!(
                "the emulator was asked to run guest code at {target:#x} while {} call(s) it started were still running - it stops here instead of recursing further",
                self.call_guest_depth
            ));
            return;
        }
        let mut sp = call.ret_rsp;
        for a in args.iter().rev() {
            sp -= w;
            if self.mem.write_int(sp, *a, w as usize).is_err() {
                self.report.stop_class = Some(StopClass::StackError);
                self.stop = Some(format!("stack error setting up a call to {target:#x}"));
                return;
            }
        }
        let expect_rsp = sp;
        sp -= w;
        if self.mem.write_int(sp, CALL_GUEST_RETURN, w as usize).is_err() {
            self.report.stop_class = Some(StopClass::StackError);
            self.stop = Some(format!("stack error setting up a call to {target:#x}"));
            return;
        }
        self.cpu.regs[RSP] = sp;
        self.cpu.regs[RBP] = call.frame_ebp;
        self.cpu.rip = target;
        if self.in_api {
            self.defer_return = true;
        }
        self.guest_calls.push(GuestCall { expect_rsp, ..call });
        self.call_guest_depth += 1;
    }

    fn finish_guest_call(&mut self) {
        let Some(call) = self.guest_calls.pop() else {
            return;
        };
        self.call_guest_depth = self.call_guest_depth.saturating_sub(1);
        if self.cpu.regs[RSP] != call.expect_rsp {
            self.report.stop_class = Some(StopClass::StackError);
            self.stop = Some(format!(
                "the sentinel at {CALL_GUEST_RETURN:#x} was reached with esp {:#x}, not the {:#x} the call left behind, so this is not that call returning - the emulator stops rather than guess",
                self.cpu.regs[RSP], call.expect_rsp
            ));
            return;
        }
        let answer = self.cpu.regs[RAX] as u32 as i32;
        self.cpu.regs[RSP] = call.ret_rsp;
        self.seh4_continue(call, answer);
    }

    fn guest_call_return(&mut self, call: GuestCall, value: i32) {
        self.cpu.regs[RAX] = if self.bits == 32 { value as u32 as u64 } else { value as i64 as u64 };
        self.cpu.regs[RSP] = call.ret_rsp;
        self.cpu.regs[RBP] = call.saved_ebp;
        self.cpu.rip = call.ret_addr;
    }

    fn seh4_start(&mut self, table: u64, record: u64, context: u64, dispatcher: u64, reg: u64) {
        let w = self.word() as u64;
        let rsp = self.cpu.regs[RSP];
        let ret_addr = match self.mem.read_int(rsp, w as usize) {
            Ok(v) => v,
            Err(e) => {
                self.report.stop_class = Some(StopClass::StackError);
                self.stop = Some(format!("stack error reading the return address for the SEH4 helper: {e}"));
                return;
            }
        };
        let call = GuestCall {
            saved_ebp: self.cpu.regs[RBP],
            frame_ebp: reg + w * 4,
            ret_addr,
            ret_rsp: rsp + w,
            expect_rsp: 0,
            phase: 0,
            table,
            idx: 0,
            level: -1,
            record,
            context,
            dispatcher,
        };
        self.seh4_enter(table, 0, call);
    }

    fn seh4_enter(&mut self, table: u64, idx: i32, call: GuestCall) {
        let base = table + 16 + idx as u64 * 12;
        let level = self.mem.read_int(base, 4).unwrap_or(0xFFFF_FFFF) as u32 as i32;
        let filter = self.mem.read_int(base + 4, 4).unwrap_or(0);
        let handler = self.mem.read_int(base + 8, 4).unwrap_or(0);
        let mut c = call;
        c.idx = idx;
        c.level = level;
        if filter != 0 {
            c.phase = 1;
            let _ = self.mem.write_int(GUEST_SCRATCH, c.record, 4);
            let _ = self.mem.write_int(GUEST_SCRATCH + 4, c.context, 4);
            let _ = self.mem.write_int(c.frame_ebp.wrapping_sub(0x14), GUEST_SCRATCH, 4);
            self.call_guest(filter, &[c.record, base], c);
        } else if handler != 0 {
            c.phase = 2;
            self.call_guest(handler, &[c.record, base, c.context, c.dispatcher], c);
        } else {
            self.seh4_next_level(c);
        }
    }

    fn seh4_next_level(&mut self, call: GuestCall) {
        if call.level < 0 {
            self.guest_call_return(call, 1);
            return;
        }
        self.seh4_enter(call.table, call.level, call);
    }

    fn seh4_continue(&mut self, call: GuestCall, answer: i32) {
        match call.phase {
            1 => {
                if answer == -1 {
                    self.guest_call_return(call, -1);
                } else if answer == 1 {
                    let base = call.table + 16 + call.idx as u64 * 12;
                    let handler = self.mem.read_int(base + 8, 4).unwrap_or(0);
                    if handler == 0 {
                        self.guest_call_return(call, 1);
                    } else {
                        let mut c = call;
                        c.phase = 2;
                        self.call_guest(handler, &[call.record, base, call.context, call.dispatcher], c);
                    }
                } else {
                    self.seh4_next_level(call);
                }
            }
            2 => self.guest_call_return(call, answer),
            _ => self.guest_call_return(call, 1),
        }
    }

    fn finish_seh(&mut self) {
        self.in_handler = false;
        let ctx = self.seh_context;
        let eax = self.cpu.regs[RAX] & 0xFFFF_FFFF;
        if eax == 0 || eax == u32::MAX as u64 {
            for (off, idx) in [(0x9c, RDI), (0xa0, RSI), (0xa4, RBX), (0xa8, RDX), (0xac, RCX), (0xb0, RAX), (0xb4, RBP)] {
                if let Ok(v) = self.mem.read_int(ctx + off, 4) {
                    self.cpu.regs[idx] = v;
                }
            }
            if let Ok(eip) = self.mem.read_int(ctx + 0xb8, 4) {
                self.cpu.rip = eip;
            }
            if let Ok(esp) = self.mem.read_int(ctx + 0xc4, 4) {
                self.cpu.regs[RSP] = esp;
            }
            self.report.seh.push(format!(
                "the handler returned {eax:#x} (CONTINUE_EXECUTION): the run resumes at {:#x} from the context it left, the faulting instruction was at {:#x}",
                self.cpu.rip, self.seh_fault_rip
            ));
            let r = &self.cpu.regs;
            self.report.seh.push(format!(
                "resumed with the register file the context held: rax={:#x} rbx={:#x} rcx={:#x} rdx={:#x} rsi={:#x} rdi={:#x} rbp={:#x} rsp={:#x} eip={:#x}",
                r[RAX], r[RBX], r[RCX], r[RDX], r[RSI], r[RDI], r[RBP], r[RSP], self.cpu.rip
            ));
            self.seh_last = None;
        } else {
            let ran = self.steps.saturating_sub(self.seh_step);
            let calls: Vec<String> = self
                .report
                .api_calls
                .iter()
                .filter(|c| c.step >= self.seh_step)
                .map(|c| format!("{}!{} -> {}", c.dll, c.name, c.ret))
                .collect();
            let calls = if calls.is_empty() { "no API calls".to_string() } else { calls.join(", ") };
            // __except_handler3 unlinks its own frame before returning
            // CONTINUE_SEARCH: fs:[0] becomes that frame's prev. Doing it here
            // too means a hand-written handler - packers write them by hand -
            // cannot leave the chain pointing at a frame already unwound.
            let mut next = "no frame left to pass it to".to_string();
            if self.seh_frame != 0 {
                if let Ok(prev) = self.mem.read_int(self.seh_frame, 4) {
                    let _ = self.mem.write_int(self.cpu.fs_base, prev, 4);
                    match self.mem.read_int(prev + 4, 4) {
                        Ok(h) if h == SEH_BASE_HANDLER => {
                            next = "the emulator's top-level frame, which ends the thread".to_string()
                        }
                        Ok(h) => next = format!("the handler at {h:#x}"),
                        Err(_) => {}
                    }
                }
            }
            self.report.seh.push(format!(
                "the handler returned {eax:#x} (CONTINUE_SEARCH) after {ran} step(s), {} fault(s) inside itself, {calls}: frame {:#x} is unlinked from fs:[0] and the fault at {:#x} goes to {next}",
                self.handler_faults, self.seh_frame, self.seh_fault_rip
            ));
            self.cpu.rip = self.seh_fault_rip;
        }
    }
}

impl Emu {
    fn oep_label(&self) -> String {
        match (self.oep_va, self.oep_own_section) {
            (Some(v), _) => format!("{v:#x}"),
            (None, Some(v)) => format!("{v:#x}, inside the stub's own section"),
            _ => "unknown".to_string(),
        }
    }

    fn recover_synthetic(&mut self, err: &str, rip: u64, text: &str) -> bool {
        if self.synthetic_used >= 8 {
            return false;
        }
        let Some(rest) = err.split("unmapped 0x").nth(1) else {
            return false;
        };
        let Ok(addr) = u64::from_str_radix(rest.split(|c: char| !c.is_ascii_hexdigit()).next().unwrap_or(""), 16) else {
            return false;
        };
        if addr >= 0x1_0000 {
            return false;
        }
        let Some((step, api)) = self.zero_api.clone() else {
            return false;
        };
        if self.steps.saturating_sub(step) > 500 {
            return false;
        }
        let base = self.heap_next;
        self.heap_next += PAGE;
        self.mem.map(base, PAGE);
        let mut moved: Vec<String> = Vec::new();
        for i in 0..16 {
            if self.cpu.regs[i] == addr {
                self.cpu.regs[i] = base;
                moved.push(REG_NAMES[i].to_string());
            }
        }
        if moved.is_empty() {
            return false;
        }
        self.synthetic_used += 1;
        self.zero_api = None;
        self.report.synthetic.push(format!(
            "{api} returned 0 at step {step}, so {addr:#x} at {rip:#x} (`{text}`) came from that failed call: {} set to synthetic {base:#x} (one page, invented, not what a real system would return) and the run continued",
            moved.join(", ")
        ));
        true
    }

    fn dispatch_api(&mut self, dll: &str, name: &str) {
        let d = dll.to_ascii_lowercase();
        let n = name;
        let wide = n.ends_with('W');
        match (d.as_str(), n) {
            (_, "IsDebuggerPresent") => {
                let v = if self.anti_analysis { 0 } else { 1 };
                self.aa_hit("debug.is_debugger_present", "IsDebuggerPresent()".into(), v.to_string());
                self.log_api(dll, n, "".into(), format!("{v}"));
                self.ret(v);
            }
            (_, "CheckRemoteDebuggerPresent") => {
                let p = self.arg(1);
                let v = if self.anti_analysis { 0 } else { 1 };
                let _ = self.mem.write_int(p, v, 4);
                self.aa_hit(
                    "debug.check_remote_debugger",
                    format!("CheckRemoteDebuggerPresent({:#x}, {p:#x})", self.arg(0)),
                    format!("*{p:#x} = {v}, returns 1"),
                );
                self.log_api(dll, n, format!("{:#x}, {p:#x}", self.arg(0)), format!("1, *{p:#x} = {v}"));
                self.ret(1);
            }
            (_, "GetLastError") => { let e = self.cpu.last_error; self.log_api(dll, n, "".into(), format!("{e}")); self.ret(e as u64); }
            (_, "SetLastError") => { self.cpu.last_error = self.arg(0) as u32; self.ret(0); }
            (_, "GetCurrentProcessId") => { self.log_api(dll, n, "".into(), "1337".into()); self.ret(1337); }
            (_, "GetCurrentThreadId") => { self.log_api(dll, n, "".into(), "1338".into()); self.ret(1338); }
            (_, "GetCurrentProcess") => { self.ret(u64::MAX); }
            (_, "GetTickCount") | (_, "GetTickCount64") => {
                let v = self.steps.wrapping_mul(antianalysis::ticks_per_step("tick", self.anti_analysis)) & 0x7FFF_FFFF;
                self.note_clock("tick", v);
                self.ret(v);
            }
            (_, "QueryPerformanceCounter") => {
                let v = self.steps.wrapping_mul(antianalysis::ticks_per_step("qpc", self.anti_analysis));
                let _ = self.mem.write_int(self.arg(0), v, 8);
                self.note_clock("qpc", v);
                self.log_api(dll, n, "".into(), format!("1 (fake counter {v:#x})"));
                self.ret(1);
            }
            (_, "QueryPerformanceFrequency") => {
                let _ = self.mem.write_int(self.arg(0), 10_000_000, 8);
                self.ret(1);
            }
            (_, "GetSystemTimeAsFileTime") | (_, "GetSystemTimePreciseAsFileTime") => {
                // fixed fake time: 2026-01-01T00:00:00Z as FILETIME
                let _ = self.mem.write_int(self.arg(0), 134_064_864_000_000_000, 8);
                self.log_api(dll, n, "".into(), "(fixed fake time 2026-01-01)".into());
            }
            (_, "GetSystemTime") | (_, "GetLocalTime") => {
                let p = self.arg(0);
                // SYSTEMTIME: y,mo,dow,d,h,mi,s,ms as u16s
                let fields: [u16; 8] = [2026, 1, 4, 1, 0, 0, 0, 0];
                for (i, f) in fields.iter().enumerate() {
                    let _ = self.mem.write_int(p + 2 * i as u64, *f as u64, 2);
                }
                self.log_api(dll, n, "".into(), "(fixed fake time 2026-01-01)".into());
            }
            (_, "Sleep") => { self.log_api(dll, n, format!("{}ms", self.arg(0)), "".into()); }
            (_, "GetModuleHandleA") | (_, "GetModuleHandleW") | (_, "GetModuleHandleExA") | (_, "GetModuleHandleExW") => {
                let idx = if n.ends_with("ExA") || n.ends_with("ExW") { 1 } else { 0 };
                let va = self.arg(idx);
                let m = self.arg_str(idx, wide);
                let known = self.handles.iter().find(|(_, v)| v.eq_ignore_ascii_case(&m)).map(|(&h, _)| h);
                let (ntdll_base, k32_base) = fake_module_bases(self.bits != 32);
                let lower = m.to_ascii_lowercase();
                let h = if va == 0 {
                    self.img_base
                } else if lower == "kernel32.dll" || lower == "kernel32" {
                    k32_base
                } else if lower == "ntdll.dll" || lower == "ntdll" {
                    ntdll_base
                } else {
                    known.unwrap_or(0)
                };
                if idx == 1 {
                    let ph = self.arg(2);
                    if ph != 0 {
                        let w = (self.bits / 8) as usize;
                        let _ = self.mem.write_int(ph, h, w);
                    }
                }
                self.log_api(dll, n, m, format!("{h:#x}"));
                self.ret(h);
            }
            (_, "GetModuleFileNameA") | (_, "GetModuleFileNameW") => {
                let buf = self.arg(1);
                let path = "C:\\Users\\Sandbox\\AppData\\Local\\Temp\\sample.exe";
                if wide {
                    let b: Vec<u8> = path.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
                    let _ = self.mem.write(buf, &b);
                    self.ret(path.len() as u64);
                } else {
                    let _ = self.mem.write(buf, path.as_bytes());
                    self.ret(path.len() as u64);
                }
                self.log_api(dll, n, format!("buf {buf:#x}"), format!("\"{path}\""));
            }
            (_, "GetProcAddress") => {
                let name_va = self.arg(1);
                let raw = if name_va == 0 { String::new() } else { self.mem.read_cstr(name_va, false, 260) };
                if raw.is_empty() && name_va > 0x10000 {
                    self.log_api(dll, n, format!("module {:#x}, no name at {name_va:#x}", self.arg(0)), "0 (the pointer holds no name)".into());
                    self.ret(0);
                    return;
                }
                let fname = if raw.is_empty() { format!("{name_va:#x}") } else { raw };
                if let Some(v) = self.crt_data_symbol(&fname) {
                    self.log_api(dll, n, format!("module {:#x}, \"{fname}\"", self.arg(0)), format!("{v:#x} (fake CRT variable)"));
                    self.ret(v);
                    return;
                }
                let (ntdll_base, k32_base) = fake_module_bases(self.bits != 32);
                let module = self.arg(0);
                let lib = if module == k32_base {
                    "kernel32.dll".to_string()
                } else if module == ntdll_base {
                    "ntdll.dll".to_string()
                } else {
                    match self.handles.get(&module) {
                        Some(name) => format!("{}.dll", Self::module_stem(name)),
                        None => "dynamic".to_string(),
                    }
                };
                let va = self.stub_for(&lib, &fname);
                self.log_api(dll, n, format!("module {:#x}, \"{fname}\"", self.arg(0)), format!("{va:#x} (fake stub)"));
                self.ret(va);
            }
            (_, "LoadLibraryA") | (_, "LoadLibraryW") | (_, "LoadLibraryExA") | (_, "LoadLibraryExW") => {
                let lib = self.arg_str(0, wide);
                let h = self.module_base_for(&lib);
                if !lib.is_empty() {
                    self.handles.insert(h, lib.clone());
                }
                self.log_api(dll, n, format!("\"{lib}\""), format!("handle {h:#x} (fake)"));
                self.ret(h);
            }
            (_, "FreeLibrary") => { self.ret(1); }
            (_, "SetDefaultDllDirectories") => {
                self.log_api(dll, n, format!("{:#x}", self.arg(0)), "1".into());
                self.ret(1);
            }
            (_, "VirtualAlloc") => {
                let (addr, size, _typ, prot) = (self.arg(0), self.arg(1), self.arg(2), self.arg(3));
                let a = if addr == 0 { let h = self.heap_next; self.heap_next += (size + PAGE - 1) / PAGE * PAGE; h } else { addr };
                self.mem.map_with(a, size.max(1), prot_from_win(prot));
                self.report.mem_events.push(MemEvent { op: "VirtualAlloc".into(), addr: a, size, detail: format!("prot {prot:#x}") });
                self.log_api(dll, n, format!("addr {addr:#x}, size {size:#x}, prot {prot:#x}"), format!("{a:#x}"));
                self.ret(a);
            }
            (_, "VirtualProtect") => {
                self.mem.set_prot(self.arg(0), self.arg(1), prot_from_win(self.arg(2)));
                self.report.mem_events.push(MemEvent { op: "VirtualProtect".into(), addr: self.arg(0), size: self.arg(1), detail: format!("new prot {:#x} (often: make the code it wrote executable)", self.arg(2)) });
                self.log_api(dll, n, format!("addr {:#x}, size {:#x}, new-prot {:#x} (often: make the code it wrote executable)", self.arg(0), self.arg(1), self.arg(2)), "1".into());
                self.ret(1);
            }
            (_, "ZwAllocateVirtualMemory") | (_, "NtAllocateVirtualMemory") => {
                let pw = (self.bits / 8) as usize;
                let (pbase, psize) = (self.arg(1), self.arg(3));
                let want = self.mem.read_int(pbase, pw).unwrap_or(0);
                let size = self.mem.read_int(psize, pw).unwrap_or(0).max(1);
                let first = want & !(PAGE - 1);
                let busy = want != 0 && (0..(size + PAGE - 1) / PAGE).any(|i| self.mem.is_mapped(first + i * PAGE));
                if busy {
                    self.log_api(dll, n, format!("base {want:#x}, size {size:#x}"), "STATUS_CONFLICTING_ADDRESSES".into());
                    self.ret(0xC000_0018);
                    return;
                }
                let a = if want == 0 { let h = self.heap_next; self.heap_next += (size + PAGE - 1) / PAGE * PAGE; h } else { first };
                self.mem.map_with(a, size, prot_from_win(self.arg(5)));
                let _ = self.mem.write_int(pbase, a, pw);
                let _ = self.mem.write_int(psize, (size + PAGE - 1) / PAGE * PAGE, pw);
                self.report.mem_events.push(MemEvent { op: n.to_string(), addr: a, size, detail: format!("prot {:#x}", self.arg(5)) });
                self.log_api(dll, n, format!("base {want:#x}, size {size:#x}, prot {:#x}", self.arg(5)), format!("{a:#x}"));
                self.ret(0);
            }
            (_, "ZwProtectVirtualMemory") | (_, "NtProtectVirtualMemory") => {
                let pw = (self.bits / 8) as usize;
                let addr = self.mem.read_int(self.arg(1), pw).unwrap_or(0);
                let size = self.mem.read_int(self.arg(2), pw).unwrap_or(0);
                self.mem.set_prot(addr, size, prot_from_win(self.arg(3)));
                self.report.mem_events.push(MemEvent { op: n.to_string(), addr, size, detail: format!("new prot {:#x}", self.arg(3)) });
                self.log_api(dll, n, format!("addr {addr:#x}, size {size:#x}, new-prot {:#x}", self.arg(3)), "0".into());
                if self.arg(4) != 0 { let _ = self.mem.write_int(self.arg(4), 0x04, 4); }
                self.ret(0);
            }
            (_, "RtlAddFunctionTable") => { self.log_api(dll, n, format!("table {:#x}, entries {}, base {:#x}", self.arg(0), self.arg(1), self.arg(2)), "1".into()); self.ret(1); }
            (_, "RtlInsertInvertedFunctionTable") => { self.log_api(dll, n, format!("image {:#x}, size {:#x}", self.arg(0), self.arg(1)), "0".into()); self.ret(0); }
            (_, "ZwFreeVirtualMemory") | (_, "NtFreeVirtualMemory") => { self.ret(0); }
            (_, "RtlInitUnicodeString") => {
                let pw = (self.bits / 8) as usize;
                let (us, src) = (self.arg(0), self.arg(1));
                let len = if src == 0 { 0 } else { self.c_units(src, true).len() as u64 * 2 };
                let _ = self.mem.write_int(us, len, 2);
                let _ = self.mem.write_int(us + 2, if src == 0 { 0 } else { len + 2 }, 2);
                let _ = self.mem.write_int(us + pw as u64, src, pw);
                self.ret(0);
            }
            (_, "LdrLoadDll") => {
                let pw = (self.bits / 8) as usize;
                let us = self.arg(2);
                let buf = self.mem.read_int(us + pw as u64, pw).unwrap_or(0);
                let name = self.mem.read_cstr(buf, true, 260);
                let (ntdll_base, k32_base) = fake_module_bases(self.bits != 32);
                let h = if name.to_ascii_lowercase().starts_with("ntdll") { ntdll_base } else { k32_base };
                let _ = self.mem.write_int(self.arg(3), h, pw);
                self.publish_payload_imports();
                self.log_api(dll, n, format!("\"{name}\""), format!("{h:#x}"));
                self.ret(0);
            }
            (_, "VirtualFree") => { self.ret(1); }
            (_, "GetProcessHeap") => {
                let _ = build_fake_heap(&mut self.mem);
                self.log_api(dll, n, "".into(), format!("{HEAP_VA:#x} (fake heap)"));
                self.ret(HEAP_VA);
            }
            (_, "HeapCreate") => { let h = self.handle(); self.log_api(dll, n, "".into(), format!("{h:#x} (fake heap)")); self.ret(h); }
            (_, "__p__fmode") | (_, "__p__commode") | (_, "_errno") | (_, "__doserrno")
            | (_, "_acmdln") | (_, "__p__acmdln") | (_, "_pgmptr") | (_, "__p__pgmptr")
            | (_, "_wcmdln") | (_, "__p__wcmdln") | (_, "_wpgmptr") | (_, "__p__wpgmptr")
            | (_, "__argv") | (_, "__p___argv") | (_, "__argc") | (_, "__p___argc")
            | (_, "_environ") | (_, "__p__environ") | (_, "_wenviron") | (_, "__p__wenviron") => {
                let v = self.crt_symbol(n).unwrap_or(0);
                self.log_api(dll, n, "".into(), format!("{v:#x} (fake CRT variable)"));
                self.ret(v);
            }
            (_, "__wgetmainargs") | (_, "__getmainargs") => {
                let (p_argc, p_argv, p_env) = (self.arg(0), self.arg(1), self.arg(2));
                let w = self.word();
                let base = self.crt_block();
                let (argv_va, env_va) = (base + 0x200, base + 0x220);
                let _ = self.mem.write_int(p_argc, 1, w);
                let _ = self.mem.write_int(p_argv, argv_va, w);
                let _ = self.mem.write_int(p_env, env_va, w);
                self.log_api(dll, n, format!("{p_argc:#x}, {p_argv:#x}, {p_env:#x}"), "0 (fake argc/argv/env: one argument)".into());
                self.ret(0);
            }
            (_, "__set_app_type") | (_, "__setusermatherr") | (_, "_set_fmode") => { self.log_api(dll, n, "".into(), "0".into()); self.ret(0); }
            (_, "HeapValidate") | (_, "HeapQueryInformation") | (_, "HeapSetInformation") => { self.ret(1); }
            (_, "HeapAlloc") => {
                let size = self.arg(2).max(1);
                let a = self.heap_next;
                self.heap_next += (size + 15) & !15;
                self.mem.map(a, size);
                self.report.mem_events.push(MemEvent { op: "HeapAlloc".into(), addr: a, size, detail: String::new() });
                self.ret(a);
            }
            (_, "GlobalAlloc") | (_, "LocalAlloc") => {
                let size = self.arg(1).max(1);
                let a = self.heap_next;
                self.heap_next += (size + 15) & !15;
                self.mem.map(a, size);
                self.report.mem_events.push(MemEvent { op: n.to_string(), addr: a, size, detail: "fake allocation".into() });
                self.log_api(dll, n, format!("flags {:#x}, size {size:#x}", self.arg(0)), format!("{a:#x}"));
                self.ret(a);
            }
            (_, "GlobalLock") | (_, "LocalLock") => { let h = self.arg(0); self.ret(h); }
            (_, "GlobalUnlock") | (_, "LocalUnlock") | (_, "GlobalFree") | (_, "LocalFree") => { self.ret(0); }
            (_, "HeapSize") => { self.ret(0x1000); }
            (_, "HeapReAlloc") => { let mem = self.arg(2); self.report.mem_events.push(MemEvent { op: "HeapReAlloc".into(), addr: mem, size: self.arg(3), detail: "fake: same block returned".into() }); self.ret(mem); }
            (_, "HeapFree") | (_, "HeapDestroy") => { self.ret(1); }
            (_, "GetComputerNameA") | (_, "GetComputerNameW") => {
                let buf = self.arg(0);
                let name = "SANDBOX-PC";
                let _ = self.mem.write(buf, name.as_bytes());
                let _ = self.mem.write_int(self.arg(1), name.len() as u64, 4);
                self.log_api(dll, n, "".into(), format!("\"{name}\""));
                self.ret(1);
            }
            (_, "GetUserNameA") | (_, "GetUserNameW") => {
                let buf = self.arg(0);
                let name = "Sandbox";
                let _ = self.mem.write(buf, name.as_bytes());
                let _ = self.mem.write_int(self.arg(1), (name.len() + 1) as u64, 4);
                self.log_api(dll, n, "".into(), format!("\"{name}\""));
                self.ret(1);
            }
            (_, "GetEnvironmentVariableA") | (_, "GetEnvironmentVariableW") => {
                let name = self.arg_str(0, false);
                let buf = self.arg(1);
                let val = self.env_get(&name).map(|s| s.to_string());
                match val {
                    Some(v) => {
                        let _ = self.mem.write(buf, v.as_bytes());
                        self.log_api(dll, n, format!("\"{name}\""), format!("\"{v}\""));
                        self.ret(v.len() as u64);
                    }
                    None => {
                        self.cpu.last_error = 203;
                        self.log_api(dll, n, format!("\"{name}\""), "not set".into());
                        self.ret(0);
                    }
                }
            }
            (_, "ExpandEnvironmentStringsA") | (_, "ExpandEnvironmentStringsW") => {
                let src = self.arg_str(0, false);
                let exp = self.expand_env(&src);
                let _ = self.mem.write(self.arg(1), exp.as_bytes());
                self.log_api(dll, n, format!("\"{src}\""), format!("\"{exp}\""));
                self.ret(exp.len() as u64 + 1);
            }
            (_, "GetWindowsDirectoryA") | (_, "GetWindowsDirectoryW") | (_, "GetSystemDirectoryA") | (_, "GetSystemDirectoryW") => {
                let dir = "C:\\Windows\\System32";
                let _ = self.mem.write(self.arg(0), dir.as_bytes());
                self.ret(dir.len() as u64);
            }
            (_, "GetTempPathA") | (_, "GetTempPathW") => {
                let dir = "C:\\Users\\Sandbox\\AppData\\Local\\Temp\\";
                let _ = self.mem.write(self.arg(1), dir.as_bytes());
                self.ret(dir.len() as u64);
            }
            // -------- fake filesystem --------
            (_, "CreateFileA") | (_, "CreateFileW") => {
                let path = self.expand_env(&self.arg_str(0, wide));
                let access = self.arg(1);
                let art = antianalysis::artifact(&path);
                if self.anti_analysis {
                    if let Some(a) = art {
                        self.aa_hit(
                            "vm.driver_file",
                            format!("CreateFile \"{path}\""),
                            format!("INVALID_HANDLE_VALUE, ERROR_FILE_NOT_FOUND ({} artifact)", a.vendor),
                        );
                    }
                }
                let write_wanted = access & 0x4000_0000 != 0; // GENERIC_WRITE
                if write_wanted {
                    let h = self.handle();
                    self.files.insert(h, (path.clone(), Vec::new(), 0));
                    self.report.files.push(FakeFsEvent { op: "create/write".into(), path: path.clone(), detail: format!("handle {h:#x}") });
                    self.log_api(dll, n, format!("\"{path}\", access {access:#x}"), format!("handle {h:#x} (fake - no real file)"));
                    self.ret(h);
                } else if let Some((p, content)) = self.fs_find(&path).map(|(p, c)| (p.clone(), c.clone())) {
                    let h = self.handle();
                    let bait = p.contains("Login Data") || p.contains("Cookies") || p.contains("wallet") || p.contains("passwords") || p.contains("logins.json") || p.contains("tokens") || p.contains("tdata");
                    self.files.insert(h, (path.clone(), content.clone(), 0));
                    self.report.files.push(FakeFsEvent {
                        op: "open/read".into(), path: path.clone(),
                        detail: if bait { "SERVED FAKE BAIT FILE (stealer interest observed)".into() } else { format!("handle {h:#x}") },
                    });
                    self.log_api(dll, n, format!("\"{path}\", access {access:#x}"), format!("handle {h:#x} (fake{})" , if bait { " BAIT" } else { "" }));
                    self.ret(h);
                } else if let Some(a) = art.filter(|_| !self.anti_analysis) {
                    let h = self.handle();
                    let content = format!("DON-FAKE-VM-ARTIFACT: {}\0", a.vendor).into_bytes();
                    self.files.insert(h, (path.clone(), content.clone(), 0));
                    self.fake_fs.push((path.clone(), content));
                    self.aa_hit(
                        "vm.driver_file",
                        format!("CreateFile \"{path}\""),
                        format!("opened ({} artifact)", a.vendor),
                    );
                    self.report.files.push(FakeFsEvent {
                        op: "open/read".into(),
                        path: path.clone(),
                        detail: format!("VM ARTIFACT ({}): served by the patch set", a.vendor),
                    });
                    self.log_api(dll, n, format!("\"{path}\", access {access:#x}"), format!("handle {h:#x} (VM artifact)"));
                    self.ret(h);
                } else {
                    self.report.files.push(FakeFsEvent { op: "open/read".into(), path: path.clone(), detail: "not in fake FS -> INVALID_HANDLE".into() });
                    self.cpu.last_error = 2;
                    self.log_api(dll, n, format!("\"{path}\", access {access:#x}"), "INVALID_HANDLE (no such fake file)".into());
                    self.ret(u64::MAX);
                }
            }
            (_, "GetFileAttributesA") | (_, "GetFileAttributesW") => {
                let path = self.expand_env(&self.arg_str(0, wide));
                let art = antianalysis::artifact(&path);
                let vm_artifact = art.is_some() && !self.anti_analysis;
                let exists = self.fs_find(&path).is_some() || vm_artifact;
                if let Some(a) = art {
                    self.aa_hit(
                        "vm.driver_file",
                        format!("GetFileAttributes \"{path}\""),
                        if vm_artifact { format!("0x80, exists ({} artifact)", a.vendor) } else { "INVALID_FILE_ATTRIBUTES (not on a clean machine)".into() },
                    );
                }
                self.report.files.push(FakeFsEvent { op: "attrs".into(), path: path.clone(), detail: if exists { "exists (fake)".into() } else { "not found".into() } });
                self.log_api(dll, n, format!("\"{path}\""), if exists { "0x80".into() } else { "INVALID (not found)".into() });
                self.ret(if exists { 0x80 } else { u32::MAX as u64 });
            }
            (_, "DeleteFileA") | (_, "DeleteFileW") => {
                let path = self.expand_env(&self.arg_str(0, wide));
                self.report.files.push(FakeFsEvent { op: "delete".into(), path: path.clone(), detail: "fake delete (self-delete / cleanup behavior?)".into() });
                self.log_api(dll, n, format!("\"{path}\""), "1 (fake)".into());
                self.ret(1);
            }
            (_, "CopyFileA") | (_, "CopyFileW") | (_, "MoveFileA") | (_, "MoveFileW") | (_, "MoveFileExA") | (_, "MoveFileExW") => {
                let (src, dst) = (self.expand_env(&self.arg_str(0, wide)), self.expand_env(&self.arg_str(1, wide)));
                self.report.files.push(FakeFsEvent { op: n.trim_end_matches(['A', 'W']).to_lowercase().into(), path: format!("{src} -> {dst}"), detail: "fake copy/move (install / self-replication?)".into() });
                self.log_api(dll, n, format!("\"{src}\" -> \"{dst}\""), "1 (fake)".into());
                self.ret(1);
            }
            (_, "WriteFile") => {
                let (h, buf, len) = (self.arg(0), self.arg(1), self.arg(2));
                let data = self.mem.read(buf, len as usize).unwrap_or_default();
                if let Some((path, content, _)) = self.files.get_mut(&h) {
                    content.extend_from_slice(&data);
                    self.report.files.push(FakeFsEvent { op: "write".into(), path: path.clone(), detail: format!("{len} bytes, sha-like {:08x}", crc32(&data)) });
                }
                let _ = self.mem.write_int(self.arg(3), len, 4);
                self.log_api(dll, n, format!("handle {h:#x}, {len} bytes"), "1".into());
                self.ret(1);
            }
            (_, "ReadFile") => {
                let (h, buf, len) = (self.arg(0), self.arg(1), self.arg(2));
                let mut got = 0usize;
                if let Some((path, content, cur)) = self.files.get_mut(&h) {
                    let avail = content.len().saturating_sub(*cur).min(len as usize);
                    let chunk: Vec<u8> = content[*cur..*cur + avail].to_vec();
                    *cur += avail;
                    let _ = self.mem.write(buf, &chunk);
                    got = avail;
                    self.report.files.push(FakeFsEvent { op: "read".into(), path: path.clone(), detail: format!("{got} bytes served from fake content") });
                }
                let _ = self.mem.write_int(self.arg(3), got as u64, 4);
                self.log_api(dll, n, format!("handle {h:#x}, want {len}"), format!("{got} bytes (fake)"));
                self.ret(1);
            }
            (_, "GetFileSize") => {
                let h = self.arg(0);
                let sz = self.files.get(&h).map(|(_, c, _)| c.len() as u64).unwrap_or(0);
                self.ret(sz);
            }
            (_, "CloseHandle") => {
                self.files.remove(&self.arg(0));
                self.ret(1);
            }
            (_, "CreateMutexA") | (_, "CreateMutexW") | (_, "OpenMutexA") | (_, "OpenMutexW") => {
                let name = self.arg_str(if n.starts_with("Create") { 2 } else { 2 }, wide);
                if name != "NULL" && !self.report.mutexes.contains(&name) {
                    self.report.mutexes.push(name.clone());
                }
                let h = self.handle();
                self.log_api(dll, n, format!("name \"{name}\""), format!("handle {h:#x}"));
                self.ret(h);
            }
            (_, "WaitForSingleObject") => { self.ret(0); }
            (_, "ReleaseMutex") => { self.ret(1); }
            (_, "CreateThread") => {
                let start = self.arg(2);
                self.report.processes.push(format!("CreateThread -> start {start:#x} (NOT executed: emulator runs single-threaded, logged only)"));
                self.log_api(dll, n, format!("start {start:#x}, param {:#x}", self.arg(3)), "fake handle; thread body not run".into());
                { let h = self.handle(); self.ret(h); }
            }
            (_, "CreateProcessA") | (_, "CreateProcessW") | (_, "CreateProcessInternalW") => {
                let app = self.arg_str(if n == "CreateProcessInternalW" { 1 } else { 0 }, wide);
                let cmd = self.arg_str(if n == "CreateProcessInternalW" { 2 } else { 1 }, wide);
                self.report.processes.push(format!("spawn: {app} {cmd} (fake - nothing ran)"));
                let pi = self.arg(if n == "CreateProcessInternalW" { 6 } else { 9 });
                let h = self.handle();
                let _ = self.mem.write_int(pi, h, 8);
                let _ = self.mem.write_int(pi + 8, h, 8);
                let _ = self.mem.write_int(pi + 16, 1400, 4);
                self.log_api(dll, n, format!("\"{app}\" \"{cmd}\""), "1 (fake process, pid 1400)".into());
                self.ret(1);
            }
            (_, "ShellExecuteA") | (_, "ShellExecuteW") | (_, "ShellExecuteExA") | (_, "ShellExecuteExW") => {
                let file = self.arg_str(if n.ends_with("ExA") || n.ends_with("ExW") { 0 } else { 2 }, wide);
                self.report.processes.push(format!("ShellExecute: {file} (fake)"));
                self.log_api(dll, n, file, "42 (fake success)".into());
                self.ret(42);
            }
            (_, "OpenProcess") => {
                self.report.processes.push(format!("OpenProcess pid {} access {:#x} (possible injection target)", self.arg(2), self.arg(0)));
                self.log_api(dll, n, format!("access {:#x}, pid {}", self.arg(0), self.arg(2)), "fake handle".into());
                { let h = self.handle(); self.ret(h); }
            }
            (_, "VirtualAllocEx") | (_, "WriteProcessMemory") | (_, "CreateRemoteThread") | (_, "QueueUserAPC") | (_, "NtUnmapViewOfSection") => {
                self.report.processes.push(format!("{n} - CROSS-PROCESS MEMORY/INJECTION PRIMITIVE (args logged, nothing real)"));
                self.log_api(dll, n, format!("{:#x}, {:#x}, {:#x}, {:#x}", self.arg(0), self.arg(1), self.arg(2), self.arg(3)), "fake success".into());
                let v = if n == "VirtualAllocEx" { self.handle() } else { 1 };
                self.ret(v);
            }
            (_, "ExitProcess") | (_, "ExitThread") => {
                let code = self.arg(0) as u32;
                self.log_api(dll, n, format!("code {code}"), "".into());
                self.report.exit_code = Some(code);
                self.report.stop_class = Some(if code == 0 { StopClass::CleanExit } else { StopClass::ExitedNonZero });
                self.stop = Some(format!("sample called {n} (code {code})"));
            }
            (_, "TerminateProcess") => { self.log_api(dll, n, format!("h {:#x}, code {}", self.arg(0), self.arg(1)), "1".into()); self.ret(1); }
            // -------- fake registry --------
            (_, "RegOpenKeyExA") | (_, "RegOpenKeyExW") | (_, "RegCreateKeyExA") | (_, "RegCreateKeyExW") => {
                let (root, sub_idx, out_idx) = if n.starts_with("RegCreate") { (self.arg(0), 1, 8) } else { (self.arg(0), 1, 4) };
                let sub = self.arg_str(sub_idx, wide);
                let key = format!("{}\\{sub}", hive_name(root));
                let low = key.to_ascii_lowercase();
                let art = antianalysis::artifact(&key);
                let bios = low.contains("hardware\\description\\system\\bios");
                if let Some(a) = art {
                    if self.anti_analysis {
                        self.aa_hit(
                            "vm.registry_key",
                            format!("RegOpenKeyEx {key}"),
                            format!("ERROR_FILE_NOT_FOUND ({} artifact)", a.vendor),
                        );
                        self.cpu.last_error = 2;
                        self.log_api(dll, n, format!("{key}"), "2 (not found: a virtual-machine key on a clean machine)".into());
                        self.ret(2);
                        return;
                    }
                }
                let h = self.handle();
                self.write_out(self.arg(out_idx), h, OutWidth::Word);
                let persist = key.contains("CurrentVersion\\Run");
                self.report.registry.push(FakeRegEvent { op: n.trim_end_matches(['A', 'W']).into(), key: key.clone(), detail: if persist { "PERSISTENCE LOCATION".into() } else { String::new() } });
                self.log_api(dll, n, format!("{key}"), format!("0 (fake hkey {h:#x}){}", if persist { " - RUN KEY" } else { "" }));
                if let Some(a) = art {
                    self.aa_hit(
                        "vm.registry_key",
                        format!("RegOpenKeyEx {key}"),
                        format!("opened ({} artifact)", a.vendor),
                    );
                    self.reg_artifact.insert(h, ("vm.registry_value".into(), a.value.to_string()));
                } else if bios {
                    let v = if self.anti_analysis { "ASUSTeK COMPUTER INC." } else { "innotek GmbH" };
                    self.aa_hit(
                        "vm.bios_vendor",
                        format!("RegOpenKeyEx {key}"),
                        format!("opened, its vendor values answer \"{v}\""),
                    );
                    self.reg_artifact.insert(h, ("vm.bios_vendor".into(), v.to_string()));
                }
                self.ret(0);
            }
            (_, "RegSetValueExA") | (_, "RegSetValueExW") => {
                let name = self.arg_str(1, wide);
                let len = self.arg(4);
                let data = self.mem.read(self.arg(3), (len as usize).min(256)).unwrap_or_default();
                let preview = printable(&data);
                self.report.registry.push(FakeRegEvent { op: "set value".into(), key: name.clone(), detail: format!("{len} bytes: {preview}") });
                self.log_api(dll, n, format!("value \"{name}\", {len} bytes = {preview}"), "0 (fake)".into());
                self.ret(0);
            }
            (_, "RegQueryValueExA") | (_, "RegQueryValueExW") => {
                let name = self.arg_str(1, wide);
                if let Some((id, v)) = self.reg_artifact.get(&self.arg(0)).cloned() {
                    let data = self.arg(4);
                    let size = self.arg(5);
                    let bytes: Vec<u8> = if wide {
                        v.encode_utf16().flat_map(|c| c.to_le_bytes()).chain([0u8, 0]).collect()
                    } else {
                        format!("{v}\0").into_bytes()
                    };
                    let _ = self.mem.write(data, &bytes);
                    if size != 0 {
                        let _ = self.mem.write_int(size, bytes.len() as u64, 4);
                    }
                    self.report.registry.push(FakeRegEvent { op: "query value".into(), key: name.clone(), detail: format!("VM artifact answers \"{v}\"") });
                    self.aa_hit(&id, format!("RegQueryValueEx \"{name}\""), format!("\"{v}\" ({} bytes)", bytes.len()));
                    self.log_api(dll, n, format!("value \"{name}\""), format!("0, \"{v}\""));
                    self.ret(0);
                    return;
                }
                self.report.registry.push(FakeRegEvent { op: "query value".into(), key: name.clone(), detail: "not present in fake registry".into() });
                self.log_api(dll, n, format!("value \"{name}\""), "2 (not found - fake registry is empty)".into());
                self.cpu.last_error = 2;
                self.ret(2);
            }
            (_, "RegCloseKey") => { self.ret(0); }
            // -------- fake network (no sockets anywhere) --------
            (_, "WSAStartup") => { self.log_api(dll, n, "".into(), "0".into()); self.ret(0); }
            (_, "InternetOpenA") | (_, "InternetOpenW") => {
                let ua = self.arg_str(0, wide);
                self.report.network.push(FakeNetEvent { op: "InternetOpen".into(), target: ua.clone(), detail: "user-agent".into() });
                self.log_api(dll, n, format!("UA \"{ua}\""), "fake handle".into());
                { let h = self.handle(); self.ret(h); }
            }
            (_, "InternetConnectA") | (_, "InternetConnectW") => {
                let host = self.arg_str(1, wide);
                let port = self.arg(2);
                self.report.network.push(FakeNetEvent { op: "connect".into(), target: format!("{host}:{port}"), detail: "FAKE - no real connection".into() });
                self.log_api(dll, n, format!("{host}:{port}"), "fake handle (no real connection)".into());
                { let h = self.handle(); self.ret(h); }
            }
            (_, "HttpOpenRequestA") | (_, "HttpOpenRequestW") => {
                let verb = self.arg_str(1, wide);
                let path = self.arg_str(2, wide);
                self.report.network.push(FakeNetEvent { op: "HTTP request".into(), target: format!("{verb} {path}"), detail: String::new() });
                self.log_api(dll, n, format!("{verb} {path}"), "fake request handle".into());
                { let h = self.handle(); self.ret(h); }
            }
            (_, "HttpSendRequestA") | (_, "HttpSendRequestW") => {
                self.report.network.push(FakeNetEvent { op: "HTTP send".into(), target: String::new(), detail: "fake 200 OK".into() });
                self.log_api(dll, n, "".into(), "1 (fake 200 OK)".into());
                self.ret(1);
            }
            (_, "InternetReadFile") => {
                let (buf, len) = (self.arg(1), self.arg(2));
                let body = b"DON-FAKE-HTTP-BODY";
                let n2 = (len as usize).min(body.len());
                let _ = self.mem.write(buf, &body[..n2]);
                let _ = self.mem.write_int(self.arg(3), n2 as u64, 4);
                self.log_api(dll, n, format!("want {len}"), format!("{n2} fake bytes"));
                self.ret(1);
            }
            (_, "InternetCloseHandle") => { self.ret(1); }
            (_, "socket") => { self.log_api(dll, n, format!("af {}, type {}", self.arg(0), self.arg(1)), "fake socket".into()); { let h = self.handle(); self.ret(h); } }
            (_, "connect") => {
                let sa = self.arg(1);
                let fam = self.mem.read_int(sa, 2).unwrap_or(0);
                let target = if fam == 2 {
                    let port = u16::from_be(self.mem.read_int(sa + 2, 2).unwrap_or(0) as u16);
                    let b = self.mem.read(sa + 4, 4).unwrap_or_default();
                    format!("{}.{}.{}.{}:{port}", b[0], b[1], b[2], b[3])
                } else { format!("family {fam}") };
                self.report.network.push(FakeNetEvent { op: "socket connect".into(), target: target.clone(), detail: "FAKE - refused by design".into() });
                self.log_api(dll, n, target, "-1 (fake network never connects)".into());
                self.ret(u64::MAX);
            }
            (_, "send") | (_, "sendto") => {
                self.report.network.push(FakeNetEvent { op: n.into(), target: format!("{} bytes", self.arg(2)), detail: "logged, not sent".into() });
                self.log_api(dll, n, format!("{} bytes", self.arg(2)), "-1 (fake)".into());
                self.ret(u64::MAX);
            }
            (_, "recv") | (_, "recvfrom") => { self.log_api(dll, n, "".into(), "-1 (fake)".into()); self.ret(u64::MAX); }
            (_, "gethostbyname") | (_, "GetAddrInfoW") | (_, "getaddrinfo") => {
                let host = self.arg_str(0, wide);
                self.report.network.push(FakeNetEvent { op: "DNS lookup".into(), target: host.clone(), detail: "fake failure".into() });
                self.log_api(dll, n, format!("\"{host}\""), "fail (fake DNS)".into());
                self.ret(0);
            }
            (_, "MiniDumpWriteDump") => {
                self.report.processes.push(format!("MiniDumpWriteDump pid {} -> handle {:#x} (CREDENTIAL-DUMP SHAPE; fake file)", self.arg(1), self.arg(2)));
                self.log_api(dll, n, format!("pid {}, file handle {:#x}", self.arg(1), self.arg(2)), "1 (fake dump of nothing)".into());
                self.ret(1);
            }
            (_, "GetSysColorBrush") | (_, "CreateSolidBrush") | (_, "CreateBitmap") | (_, "CreateIconIndirect") | (_, "LoadIconW") | (_, "LoadIconA")
            | (_, "LoadCursorW") | (_, "LoadCursorA") | (_, "CreateCompatibleDC") | (_, "CreateCompatibleBitmap") | (_, "SelectObject") | (_, "CreateWindowExW") | (_, "CreateWindowExA") => {
                let h = self.handle();
                self.log_api(dll, n, String::new(), format!("{h:#x} (fake handle)"));
                self.ret(h);
            }
            (_, "AddVectoredExceptionHandler") => {
                let handler = self.arg(1);
                if handler != 0 {
                    self.veh_handlers.push(handler);
                }
                let h = self.handle();
                self.log_api(dll, n, format!("handler {handler:#x}"), format!("{h:#x} (fake handle)"));
                self.ret(h);
            }
            (_, "RegisterClassW") | (_, "RegisterClassA") | (_, "RegisterClassExW") | (_, "RegisterClassExA") => {
                self.log_api(dll, n, String::new(), "0xc001 (fake atom)".into());
                self.ret(0xC001);
            }
            (_, "AdjustWindowRect") | (_, "SetThreadStackGuarantee") | (_, "FillRect") | (_, "DeleteObject") | (_, "FlushInstructionCache") | (_, "ShowWindow") | (_, "UpdateWindow") => {
                self.ret(1);
            }
            (_, "GetMessageW") | (_, "GetMessageA") | (_, "SendMessageW") | (_, "SendMessageA") | (_, "IsBadStringPtrA") | (_, "IsBadStringPtrW") => { self.ret(0); }
            (_, "fputc") | (_, "putc") => {
                let c = self.arg(0) & 0xFF;
                self.ret(c);
            }
            (_, "MessageBoxA") | (_, "MessageBoxW") => {
                let (text, title) = (self.arg_str(1, wide), self.arg_str(2, wide));
                self.log_api(dll, n, format!("[{title}] {text}"), "1".into());
                self.ret(1);
            }
            (_, "SetWindowsHookExA") | (_, "SetWindowsHookExW") => {
                let id = self.arg(0);
                self.report.processes.push(format!("SetWindowsHookEx id {id} (13 = keyboard hook - keylogger shape)"));
                self.log_api(dll, n, format!("hook id {id}"), "fake hook handle".into());
                { let h = self.handle(); self.ret(h); }
            }
            (_, "GetAsyncKeyState") => { self.ret(0); }
            (_, "GetDC") => { { let h = self.handle(); self.ret(h); } }
            (_, "ReleaseDC") => { self.ret(1); }
            (_, "BitBlt") => {
                self.report.processes.push("BitBlt - screen capture shape (fake DC, nothing captured)".into());
                self.log_api(dll, n, format!("{}x{}", self.arg(4), self.arg(5)), "1 (fake)".into());
                self.ret(1);
            }
            (_, "GetVersion") => { self.ret(0x2800_000A); }
            (_, "GetVersionExA") | (_, "GetVersionExW") => {
                let base = self.arg(0);
                let size = self.mem.read_int(base, 4).unwrap_or(0);
                if base == 0 || size < 0x94 {
                    self.log_api(dll, n, format!("size {size:#x}"), "0".into());
                    self.ret(0);
                } else {
                    let _ = self.mem.write_int(base + 4, 10, 4);
                    let _ = self.mem.write_int(base + 8, 0, 4);
                    let _ = self.mem.write_int(base + 12, 10240, 4);
                    let _ = self.mem.write_int(base + 16, 2, 4);
                    let _ = self.mem.write(base + 20, &[0u8; 128]);
                    if size >= 0x9C {
                        let _ = self.mem.write_int(base + 0x94, 0, 2);
                        let _ = self.mem.write_int(base + 0x96, 0, 2);
                        let _ = self.mem.write_int(base + 0x98, 0, 2);
                        let _ = self.mem.write_int(base + 0x9A, 1, 1);
                        let _ = self.mem.write_int(base + 0x9B, 0, 1);
                    }
                    self.log_api(dll, n, format!("size {size:#x}"), "10.0.10240".into());
                    self.ret(1);
                }
            }
            (_, "EncodePointer") => { let p = self.arg(0); self.ret(encode_pointer(p, self.bits as u32)); }
            (_, "DecodePointer") => { let p = self.arg(0); self.ret(decode_pointer(p, self.bits as u32)); }
            (_, "InitializeCriticalSection") | (_, "InitializeCriticalSectionAndSpinCount") | (_, "InitializeCriticalSectionEx")
            | (_, "DeleteCriticalSection") | (_, "SetEvent") | (_, "ResetEvent") | (_, "CreateEventA") | (_, "CreateEventW") => {
                if n.starts_with("CreateEvent") { let h = self.handle(); self.ret(h); } else { self.ret(1); }
            }
            (_, "EnterCriticalSection") | (_, "TryEnterCriticalSection") => {
                let cs = self.arg(0);
                let c = self.crit_counts.entry(cs).or_insert(0);
                *c += 1;
                let depth = *c;
                self.log_api(dll, n, format!("{cs:#x}"), format!("1 (depth {depth})"));
                self.ret(1);
            }
            (_, "LeaveCriticalSection") => {
                let cs = self.arg(0);
                if let Some(c) = self.crit_counts.get_mut(&cs) { *c = c.saturating_sub(1); }
                self.ret(0);
            }
            (_, "TlsAlloc") => {
                let i = self.next_tls_index;
                self.next_tls_index += 1;
                self.log_api(dll, n, "".into(), format!("{i}"));
                self.ret(i as u64);
            }
            (_, "FlsAlloc") => {
                let i = self.next_fls_index;
                self.next_fls_index += 1;
                self.log_api(dll, n, "".into(), format!("{i}"));
                self.ret(i as u64);
            }
            (_, "TlsSetValue") | (_, "FlsSetValue") => {
                let idx = self.arg(0) as u32;
                let val = self.arg(1);
                if n == "FlsSetValue" { self.fls_slots.insert(idx, val); } else { self.tls_slots.insert(idx, val); }
                self.log_api(dll, n, format!("slot {idx}, value {val:#x}"), "1".into());
                self.ret(1);
            }
            (_, "TlsGetValue") | (_, "FlsGetValue") => {
                let idx = self.arg(0) as u32;
                let v = if n == "FlsGetValue" { self.fls_slots.get(&idx).copied() } else { self.tls_slots.get(&idx).copied() };
                self.log_api(dll, n, format!("slot {idx}"), format!("{:#x}", v.unwrap_or(0)));
                self.ret(v.unwrap_or(0));
            }
            (_, "TlsFree") | (_, "FlsFree") => {
                let idx = self.arg(0) as u32;
                if n == "FlsFree" { self.fls_slots.remove(&idx); } else { self.tls_slots.remove(&idx); }
                self.ret(1);
            }
            (_, "GetStartupInfoA") | (_, "GetStartupInfoW") => {
                let size: usize = if self.bits == 32 { 68 } else { 104 };
                let base = self.arg(0);
                let _ = self.mem.write(base, &vec![0u8; size]);
                let _ = self.mem.write_int(base, size as u64, 4);
                self.log_api(dll, n, "".into(), "(zeroed fake STARTUPINFO)".into());
            }
            (_, "GetStdHandle") => {
                let which = self.arg(0) as u32;
                let h = match which {
                    0xFFFF_FFF6 => 0x7,
                    0xFFFF_FFF5 => 0xB,
                    0xFFFF_FFF4 => 0xF,
                    _ => self.handle(),
                };
                self.log_api(dll, n, format!("{which:#x}"), format!("{h:#x}"));
                self.ret(h);
            }
            (_, "WriteConsoleA") | (_, "WriteConsoleW") => {
                let s = self.arg_str(1, wide);
                self.log_api(dll, n, format!("\"{}\"", &s.chars().take(80).collect::<String>()), "1".into());
                let _ = self.mem.write_int(self.arg(3), s.len() as u64, 4);
                self.ret(1);
            }
            (_, "GetConsoleMode") => {
                let h = self.arg(0) as u32;
                let console = matches!(h, 0x7 | 0xB | 0xF);
                if console {
                    let mode: u64 = if h == 0x7 { 0x7 } else { 0x3 };
                    let _ = self.mem.write_int(self.arg(1), mode, 4);
                }
                self.log_api(dll, n, format!("h {h:#x}"), if console { "1 (console mode written)".into() } else { "0 (not a console handle)".to_string() });
                self.ret(if console { 1 } else { 0 });
            }
            (_, "SetConsoleTextAttribute") => {
                let h = self.arg(0) as u32;
                let console = matches!(h, 0xB | 0xF);
                self.log_api(dll, n, format!("h {h:#x}, attributes {:#x}", self.arg(1)), if console { "1".into() } else { "0".to_string() });
                self.ret(if console { 1 } else { 0 });
            }
            (_, "GetConsoleScreenBufferInfo") if self.bits == 32 => {
                let h = self.arg(0) as u32;
                let out = self.arg(1);
                let console = matches!(h, 0xB | 0xF);
                if console {
                    let words: [(u64, usize); 11] = [(80, 2), (25, 2), (0, 2), (0, 2), (0x07, 2), (0, 2), (0, 2), (79, 2), (24, 2), (80, 2), (25, 2)];
                    let mut at = out;
                    for (v, w) in words {
                        let _ = self.mem.write_int(at, v, w);
                        at += w as u64;
                    }
                }
                self.log_api(dll, n, format!("h {h:#x}"), if console { "1 (80x25 buffer, cursor 0,0, attributes 0x07)".into() } else { "0 (not a console output handle)".to_string() });
                self.ret(if console { 1 } else { 0 });
            }
            (_, "ReadConsoleW") if self.bits == 32 => {
                let h = self.arg(0) as u32;
                let from = self.mem.read_int(self.cpu.regs[RSP], 4).unwrap_or(0);
                self.log_api(dll, n, format!("h {h:#x}"), "blocks: the run stops here".into());
                self.report.stop_class = Some(StopClass::WaitingForInput);
                self.stop = Some(format!(
                    "the program is waiting for console input: ReadConsoleW on handle {h:#x}, called from {from:#x}; no input is supplied, so the run stops instead of inventing any"
                ));
                self.ret(0);
            }
            (_, "GetConsoleOutputCP") => {
                self.log_api(dll, n, "".into(), "437".into());
                self.ret(437);
            }
            (_, "SetConsoleCtrlHandler") => {
                self.log_api(dll, n, format!("handler {:#x}, add {}", self.arg(0), self.arg(1)), "1".into());
                self.ret(1);
            }
            (_, "FillConsoleOutputAttribute") if self.bits == 32 => {
                let h = self.arg(0) as u32;
                let attr = self.arg(1);
                let cells = self.arg(2) as u32;
                let out = self.arg(4);
                let console = matches!(h, 0xB | 0xF);
                if console && out != 0 {
                    let _ = self.mem.write_int(out, cells as u64, 4);
                }
                self.log_api(dll, n, format!("h {h:#x}, attribute {attr:#x}, {cells} cell(s)"), if console { "1".into() } else { "0 (not a console output handle)".to_string() });
                self.ret(if console { 1 } else { 0 });
            }
            (_, "OpenThread") => {
                let tid = self.arg(2) as u32;
                let h = if tid == 0 {
                    0
                } else {
                    let h = self.next_handle;
                    self.next_handle += 4;
                    h
                };
                self.log_api(
                    dll,
                    n,
                    format!("access {:#x}, inherit {}, thread {tid}", self.arg(0), self.arg(1)),
                    if h == 0 { "0 (no such thread)".to_string() } else { format!("handle {h:#x} (fake)") },
                );
                self.ret(h);
            }
            (_, "VirtualQuery") if self.bits == 32 => {
                let addr = self.arg(0);
                let out = self.arg(1);
                let page = addr / PAGE * PAGE;
                let mapped = self.mem.is_mapped(addr);
                let p = self.mem.prot.get(&(page / PAGE)).copied().unwrap_or(P_READ | P_WRITE);
                let protect = prot_to_win(p);
                let in_image = addr >= self.img_base && addr < self.img_base + self.img_size;
                let state = if mapped { 0x1000u64 } else { 0x10000 };
                let ty = if !mapped { 0 } else if in_image { 0x1000000 } else { 0x20000 };
                if out != 0 {
                    for (i, v) in [page, page, protect, PAGE, state, protect, ty].into_iter().enumerate() {
                        let _ = self.mem.write_int(out + (i as u64) * 4, v, 4);
                    }
                }
                self.log_api(
                    dll,
                    n,
                    format!("{addr:#x}"),
                    format!("28 (base {page:#x}, state {state:#x}, protect {protect:#x}, type {ty:#x})"),
                );
                self.ret(28);
            }
            (_, "towupper") => {
                let c = self.arg(0) as u32;
                let up = if (0x61..=0x7A).contains(&c) { c - 0x20 } else { c };
                self.log_api(dll, n, format!("{c:#x}"), format!("{up:#x}"));
                self.ret(up as u64);
            }
            (_, "iswalpha") => {
                let c = self.arg(0) as u32;
                let alpha = (0x41..=0x5A).contains(&c) || (0x61..=0x7A).contains(&c);
                self.log_api(dll, n, format!("{c:#x}"), format!("{}", alpha as u64));
                self.ret(alpha as u64);
            }
            (_, "_ultoa") => {
                let v = self.arg(0) as u32;
                let buf = self.arg(1);
                let radix = (self.arg(2) as u32).clamp(2, 36);
                let digits = b"0123456789abcdefghijklmnopqrstuvwxyz";
                let mut left = v;
                let mut out = Vec::new();
                if left == 0 {
                    out.push(b'0');
                }
                while left > 0 {
                    out.push(digits[(left % radix) as usize]);
                    left /= radix;
                }
                out.reverse();
                out.push(0);
                if buf != 0 {
                    let _ = self.mem.write(buf, &out);
                }
                self.log_api(dll, n, format!("{v}, radix {radix}"), format!("{buf:#x}"));
                self.ret(buf);
            }
            (_, "SetEnvironmentVariableW") => {
                let name = self.arg_str(0, true);
                let val = self.arg_str(1, true);
                self.log_api(dll, n, format!("\"{name}\" = \"{val}\""), "1".into());
                self.ret(1);
            }
            (_, "SetConsoleMode") => {
                let h = self.arg(0) as u32;
                let console = matches!(h, 0x7 | 0xB | 0xF);
                self.log_api(dll, n, format!("h {h:#x}, mode {:#x}", self.arg(1)), if console { "1".into() } else { "0".to_string() });
                self.ret(if console { 1 } else { 0 });
            }
            (_, "_vsnwprintf") if self.bits == 32 => {
                let buf = self.arg(0);
                let count = self.arg(1) as usize;
                let fmt_va = self.arg(2);
                let va = self.arg(3);
                let fmt = self.mem.read_cstr(fmt_va, true, 4096);
                match crt_format(&self.mem, &fmt, va, true) {
                    Ok(text) => {
                        let units: Vec<u16> = text.encode_utf16().collect();
                        let n = units.len();
                        let r: u64 = if n > count {
                            for (k, u) in units.iter().take(count).enumerate() {
                                let _ = self.mem.write_int(buf + 2 * k as u64, *u as u64, 2);
                            }
                            u32::MAX as u64
                        } else {
                            for (k, u) in units.iter().enumerate() {
                                let _ = self.mem.write_int(buf + 2 * k as u64, *u as u64, 2);
                            }
                            if n < count {
                                let _ = self.mem.write_int(buf + 2 * n as u64, 0, 2);
                            }
                            n as u64
                        };
                        self.log_api(dll, "_vsnwprintf", format!("fmt {fmt:?} -> {text:?}"), format!("{r:#x}"));
                        self.ret(r);
                    }
                    Err(conv) => {
                        self.report.unsupported.push(format!(
                            "{dll}!_vsnwprintf: conversion '%{conv}' in format {fmt:?} is not implemented, so the call wrote nothing and returned -1"
                        ));
                        self.log_api(dll, "_vsnwprintf", format!("fmt {fmt:?}"), "-1 (conversion not implemented)".into());
                        self.ret(u32::MAX as u64);
                    }
                }
            }
            (_, "_setjmp3") if self.bits == 32 => {
                let buf = self.arg(0);
                let sp = self.cpu.regs[RSP];
                let eip = self.mem.read_int(sp, 4).unwrap_or(0);
                let reg = self.mem.read_int(self.cpu.fs_base, 4).unwrap_or(0xFFFF_FFFF);
                let saved = [
                    self.cpu.regs[RBP],
                    self.cpu.regs[RBX],
                    self.cpu.regs[RDI],
                    self.cpu.regs[RSI],
                    sp + 4,
                    eip,
                    reg,
                ];
                for (i, v) in saved.iter().enumerate() {
                    let _ = self.mem.write_int(buf + 4 * i as u64, *v & 0xFFFF_FFFF, 4);
                }
                self.log_api(dll, n, format!("buf {buf:#x}"), "0".into());
                self.ret(0);
            }
            (_, "longjmp") if self.bits == 32 => {
                let buf = self.arg(0);
                let v = self.arg(1) & 0xFFFF_FFFF;
                let v = if v == 0 { 1 } else { v };
                let rd = |e: &Self, i: u64| e.mem.read_int(buf + 4 * i, 4).unwrap_or(0);
                let (ebp, ebx, edi, esi, esp, eip, reg) = (rd(self, 0), rd(self, 1), rd(self, 2), rd(self, 3), rd(self, 4), rd(self, 5), rd(self, 6));
                self.cpu.regs[RBP] = ebp;
                self.cpu.regs[RBX] = ebx;
                self.cpu.regs[RDI] = edi;
                self.cpu.regs[RSI] = esi;
                self.cpu.regs[RSP] = esp;
                let _ = self.mem.write_int(self.cpu.fs_base, reg, 4);
                self.cpu.rip = eip;
                self.log_api(dll, n, format!("buf {buf:#x}, value {v:#x}"), format!("resumes at {eip:#x}"));
                self.ret(v);
                self.defer_return = true;
            }
            (_, "_get_osfhandle") => {
                let fd = self.arg(0) as u32;
                let h: u64 = match fd {
                    0 => 0x7,
                    1 => 0xB,
                    2 => 0xF,
                    _ => u32::MAX as u64,
                };
                self.log_api(dll, n, format!("fd {fd}"), format!("{h:#x}"));
                self.ret(h);
            }
            (_, "GetCommandLineA") | (_, "GetCommandLineW") => {
                let cmd = if wide { "sample.exe\u{0}".to_string(); 0 } else { 0 };
                let _ = cmd;
                // point at a static fake command line in the heap
                let a = self.heap_next; self.heap_next += 0x100;
                if wide {
                    let b: Vec<u8> = "sample.exe\0".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
                    let _ = self.mem.write(a, &b);
                } else {
                    let _ = self.mem.write(a, b"sample.exe\0");
                }
                self.ret(a);
            }
            (_, "GetACP") | (_, "GetOEMCP") | (_, "GetConsoleCP") => { self.ret(1252); }
            // -------- CRT startup / locale helpers (beta 72) --------
            (_, "GetFileType") => {
                let h = self.arg(0) as u32;
                let kind: u64 = match h {
                    0x7 | 0xB | 0xF => 2,
                    _ => {
                        self.cpu.last_error = 6;
                        0
                    }
                };
                self.log_api(dll, n, format!("h {h:#x}"), format!("{kind}"));
                self.ret(kind);
            }
            (_, "SetHandleCount") => { let c = self.arg(0); self.ret(c); }
            (_, "IsValidCodePage") | (_, "IsValidLocale") => { self.ret(1); }
            (_, "CorExitProcess") => {
                self.log_api(dll, n, format!("code {}", self.arg(0)), "".into());
                self.report.stop_class = Some(StopClass::CleanExit);
                self.stop = Some(format!("sample called {n} (code {})", self.arg(0)));
            }
            (_, "GetEnvironmentStringsA") | (_, "GetEnvironmentStringsW") => {
                let a = self.heap_next; self.heap_next += 0x200;
                let env = "SystemRoot=C:\\Windows\0USERNAME=analyst\0COMPUTERNAME=FAKE-PC\0\0";
                if wide {
                    let b: Vec<u8> = env.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
                    let _ = self.mem.write(a, &b);
                } else {
                    let _ = self.mem.write(a, env.as_bytes());
                }
                self.log_api(dll, n, "".into(), "(fake environment block)".into());
                self.ret(a);
            }
            (_, "FreeEnvironmentStringsA") | (_, "FreeEnvironmentStringsW") => { self.ret(1); }
            (_, "InitializeSListHead") | (_, "InterlockedFlushSList") => { self.ret(0); }
            (_, "InterlockedIncrement") | (_, "InterlockedDecrement") | (_, "InterlockedExchange") | (_, "InterlockedExchangeAdd") | (_, "InterlockedCompareExchange")
            | (_, "InterlockedIncrement64") | (_, "InterlockedDecrement64") | (_, "InterlockedExchange64") | (_, "InterlockedExchangeAdd64") | (_, "InterlockedCompareExchange64") => {
                // The atomic family on one location. Increment/Decrement return the NEW
                // value; Exchange, ExchangeAdd and CompareExchange return the OLD one.
                // A program that gets 0 from a counter it just incremented takes its
                // error path, so these must hand back the real value, not a failure.
                let wide_op = n.ends_with("64");
                let w = if wide_op { 8 } else { 4 };
                let mask = if wide_op { u64::MAX } else { 0xFFFF_FFFF };
                let at = self.arg(0);
                match self.mem.read_int(at, w) {
                    Err(_) => {
                        self.log_api(dll, n, format!("{at:#x}"), "0 (location not readable)".into());
                        self.ret(0);
                    }
                    Ok(old) => {
                        let (new, result) = match n.trim_end_matches("64") {
                            "InterlockedIncrement" => { let v = old.wrapping_add(1) & mask; (v, v) }
                            "InterlockedDecrement" => { let v = old.wrapping_sub(1) & mask; (v, v) }
                            "InterlockedExchange" => (self.arg(1) & mask, old),
                            "InterlockedExchangeAdd" => (old.wrapping_add(self.arg(1)) & mask, old),
                            _ => {
                                let exchange = self.arg(1) & mask;
                                let comparand = self.arg(2) & mask;
                                (if old == comparand { exchange } else { old }, old)
                            }
                        };
                        let _ = self.mem.write_int(at, new, w);
                        self.log_api(dll, n, format!("{at:#x}: {old:#x} -> {new:#x}"), format!("{result:#x}"));
                        self.ret(result);
                    }
                }
            }
            (_, "GetStringTypeW") | (_, "GetStringTypeA") | (_, "GetStringTypeExW") | (_, "GetStringTypeExA") => { self.ret(1); }
            (_, "GetLocaleInfoA") | (_, "GetLocaleInfoW") | (_, "GetLocaleInfoEx") => { self.ret(0); }
            (_, "GetUserDefaultLCID") | (_, "GetSystemDefaultLCID") => { self.ret(0x409); }
            (_, "LCMapStringW") | (_, "LCMapStringA") | (_, "LCMapStringEx") => { self.ret(0); }
            (_, "MultiByteToWideChar") => {
                let (src, slen, dst, dlen) = (self.arg(2), self.arg(3) as i32, self.arg(4), self.arg(5) as usize);
                let mut bytes = if slen < 0 {
                    let mut v = self.mem.read_cstr(src, false, 4096).into_bytes();
                    v.push(0);
                    v
                } else {
                    self.mem.read(src, (slen as usize).min(8192)).unwrap_or_default()
                };
                bytes.truncate(8192);
                if dlen != 0 {
                    let w: Vec<u8> = bytes.iter().flat_map(|b| (*b as u16).to_le_bytes()).collect();
                    if bytes.len() <= dlen { let _ = self.mem.write(dst, &w); }
                }
                self.log_api(dll, n, format!("{} bytes", bytes.len()), format!("{}", bytes.len()));
                self.ret(bytes.len() as u64);
            }
            (_, "WideCharToMultiByte") => {
                let (src, slen, dst, dlen) = (self.arg(2), self.arg(3) as i32, self.arg(4), self.arg(5) as usize);
                let mut units: Vec<u16> = Vec::new();
                let max = if slen < 0 { 2048 } else { (slen as usize).min(2048) };
                for i in 0..max {
                    let u = self.mem.read_int(src + (i as u64) * 2, 2).unwrap_or(0) as u16;
                    units.push(u);
                    if slen < 0 && u == 0 { break; }
                }
                if dlen != 0 && units.len() <= dlen {
                    let b: Vec<u8> = units.iter().map(|u| if *u < 0x80 { *u as u8 } else { b'?' }).collect();
                    let _ = self.mem.write(dst, &b);
                }
                self.log_api(dll, n, format!("{} chars", units.len()), format!("{}", units.len()));
                self.ret(units.len() as u64);
            }
            (_, "GetCPInfo") => { self.ret(1); }
            (_, "IsProcessorFeaturePresent") => { self.ret(1); }
            (_, "SetUnhandledExceptionFilter") | (_, "SetErrorMode") | (_, "SetThreadExecutionState") => { self.ret(0); }
            (_, "UnhandledExceptionFilter") => { self.ret(0); }
            (_, "GetCurrentThread") => { self.ret(u64::MAX - 1); }
            (_, "GetAdaptersInfo") => {
                let buf = self.arg(0);
                let lenp = self.arg(1);
                let is64 = self.bits != 32;
                let size: u64 = if is64 { 664 } else { 640 };
                let (combo, name_at, desc_at, addr_len_at, addr_at, idx_at, type_at, dhcp_at): (u64, u64, u64, u64, u64, u64, u64, u64) = if is64 {
                    (8, 12, 272, 404, 408, 416, 420, 424)
                } else {
                    (4, 8, 268, 400, 404, 412, 416, 420)
                };
                let have = if lenp == 0 { 0 } else { self.mem.read_int(lenp, 4).unwrap_or(0) };
                if buf == 0 || have < size {
                    if lenp != 0 {
                        let _ = self.mem.write_int(lenp, size, 4);
                    }
                    self.cpu.last_error = 111;
                    self.log_api(dll, n, "NULL or short buffer".into(), format!("111 (ERROR_BUFFER_OVERFLOW), size {size} written"));
                    self.ret(111);
                    return;
                }
                let _ = self.mem.write(buf, &vec![0u8; size as usize]);
                let _ = self.mem.write_int(buf + combo, 0, 4);
                let _ = self.mem.write(buf + name_at, b"\\DEVICE\\{DON-FAKE-ADAPTER}\0");
                let desc: &[u8] = if self.anti_analysis {
                    b"Intel(R) Ethernet Connection I219-V\0"
                } else {
                    b"VirtualBox Host-Only Ethernet Adapter\0"
                };
                let _ = self.mem.write(buf + desc_at, desc);
                let _ = self.mem.write_int(buf + addr_len_at, 6, 4);
                let mac: [u8; 6] = if self.anti_analysis { [0x3c, 0x97, 0x0e, 0x11, 0x22, 0x33] } else { [0x08, 0x00, 0x27, 0x11, 0x22, 0x33] };
                let _ = self.mem.write(buf + addr_at, &mac);
                let _ = self.mem.write_int(buf + idx_at, 1, 4);
                let _ = self.mem.write_int(buf + type_at, 6, 4);
                let _ = self.mem.write_int(buf + dhcp_at, 1, 4);
                let shown = if self.anti_analysis { "3c:97:0e:11:22:33 (Intel OUI)" } else { "08:00:27:11:22:33 (VirtualBox OUI)" };
                self.aa_hit(
                    "vm.mac_prefix",
                    format!("GetAdaptersInfo at {buf:#x} (AddressLength at +{addr_len_at:#x}, Address at +{addr_at:#x})"),
                    shown.into(),
                );
                self.log_api(dll, n, "".into(), format!("0, one adapter {shown}"));
                self.ret(0);
            }
            (_, "GetSystemFirmwareTable") => {
                let table = self.arg(0);
                let name = match table {
                    0x5253_4D42 => "RSMB (raw SMBIOS)".to_string(),
                    0x4143_5049 => "ACPI".to_string(),
                    0x4649_524D => "FIRM".to_string(),
                    other => format!("{other:#x}"),
                };
                self.aa_hit(
                    "vm.smbios_table",
                    format!("GetSystemFirmwareTable({name})"),
                    "0, the table is not modelled".into(),
                );
                self.log_api(dll, n, format!("{name}, buffer {:#x}", self.arg(2)), "0 (table not modelled)".into());
                self.ret(0);
            }
            (_, "GetSystemInfo") => {
                let p = self.arg(0);
                let _ = self.mem.write_int(p, 9, 4); // PROCESSOR_ARCHITECTURE_AMD64
                let _ = self.mem.write_int(p + 4, PAGE, 4);
                let _ = self.mem.write_int(p + 0x20, 8, 4); // 8 cores
                self.log_api(dll, n, "".into(), "(fake 8-core x64)".into());
            }
            (_, "GlobalMemoryStatusEx") => {
                let p = self.arg(0);
                let _ = self.mem.write_int(p + 8, 16u64 * 1024 * 1024 * 1024, 8);
                self.ret(1);
            }
            (_, "__security_check_cookie") | (_, "_guard_check_icall") => { self.ret(0); }
            (_, "_initterm") | (_, "_initterm_e") => {
                let (start, end) = (self.arg(0), self.arg(1));
                let w = self.word() as u64;
                let mut table: Vec<u64> = Vec::new();
                if start != 0 && end > start && (end - start) <= 0x4000 {
                    let mut a = start;
                    while a < end && table.len() < 512 {
                        if let Ok(v) = self.mem.read_int(a, w as usize) {
                            if v != 0 {
                                table.push(v);
                            }
                        }
                        a += w;
                    }
                }
                let shown: Vec<String> = table.iter().take(6).map(|v| format!("{v:#x}")).collect();
                let table: Vec<u64> = table.into_iter().filter(|v| self.mem.is_mapped(*v)).collect();
                self.log_api(dll, n, format!("{:#x}..{:#x}: {} entries {}", start, end, table.len(), shown.join(" ")), "0".into());
                self.ret(0);
                if !table.is_empty() {
                    let ret_addr = self.mem.read_int(self.cpu.regs[RSP], w as usize).unwrap_or(EXIT_SENTINEL);
                    self.initterm_ret = ret_addr;
                    self.initterm_queue = table;
                    self.initterm_queue.reverse();
                    let _ = self.mem.write_int(self.cpu.regs[RSP], INITTERM_RETURN, w as usize);
                    self.cpu.rip = INITTERM_RETURN;
                }
            }
            (_, "_controlfp") => {
                let cw = if self.bits == 32 { 0x027Fu64 } else { 0x1F80u64 };
                self.log_api(dll, n, format!("{:#x}", self.arg(0)), format!("{cw:#x}"));
                self.ret(cw);
            }
            (_, "_controlfp_s") => {
                let cw = if self.bits == 32 { 0x027Fu64 } else { 0x1F80u64 };
                let out = self.arg(2);
                if out != 0 { let _ = self.mem.write_int(out, cw, 4); }
                self.log_api(dll, n, "".into(), "0".into());
                self.ret(0);
            }
            (_, "_fpreset") | (_, "_clearfp") | (_, "_set_controlfp") | (_, "__control87_2") | (_, "_statusfp") => { self.ret(0); }
            (_, "malloc") | (_, "calloc") | (_, "realloc") => {
                let (count, each) = if n == "calloc" { (self.arg(0), self.arg(1)) } else if n == "realloc" { (1, self.arg(1)) } else { (1, self.arg(0)) };
                let size = count.saturating_mul(each).clamp(1, 1 << 28);
                let a = self.heap_next;
                self.heap_next += (size + 15) & !15;
                self.mem.map(a, size);
                if n == "realloc" {
                    let old = self.arg(0);
                    if old != 0 {
                        if let Ok(b) = self.mem.read(old, (size as usize).min(1 << 20)) { let _ = self.mem.write(a, &b); }
                    }
                }
                self.report.mem_events.push(MemEvent { op: n.to_string(), addr: a, size, detail: "fake allocation".into() });
                self.ret(a);
            }
            (_, "free") => { self.ret(0); }
            (_, "strlen") | (_, "wcslen") | (_, "strcmp") | (_, "wcscmp") | (_, "strncmp") | (_, "wcsncmp") | (_, "_stricmp") | (_, "_strnicmp") | (_, "_wcsicmp") | (_, "_wcsnicmp") | (_, "strcpy") | (_, "wcscpy") | (_, "strcat") | (_, "wcscat") | (_, "strncpy") | (_, "strchr") | (_, "strrchr") | (_, "wcschr") | (_, "wcsrchr") | (_, "_errno") | (_, "_lock") | (_, "_unlock") | (_, "_onexit") | (_, "atexit") => { let r = self.crt_string(n); self.ret(r); }
            (_, "__iob_func") => { self.ret(PEB_VA + 0xA00); }
            (_, "__acrt_iob_func") => { let i = self.arg(0).min(2); self.ret(PEB_VA + 0xA00 + i * 0x30); }
            (_, "memcpy") | (_, "memmove") => {
                let (d, sr, len) = (self.arg(0), self.arg(1), (self.arg(2) as usize).min(1 << 24));
                if let Ok(b) = self.mem.read(sr, len) { let _ = self.mem.write(d, &b); }
                self.ret(d);
            }
            (_, "memset") => {
                let (d, c, len) = (self.arg(0), self.arg(1) as u8, (self.arg(2) as usize).min(1 << 24));
                let _ = self.mem.write(d, &vec![c; len]);
                self.ret(d);
            }
            (_, "_cexit") | (_, "exit") => {
                let code = self.arg(0) as u32;
                self.log_api(dll, n, format!("code {code}"), "".into());
                self.report.exit_code = Some(code);
                self.report.stop_class = Some(if code == 0 { StopClass::CleanExit } else { StopClass::ExitedNonZero });
                self.stop = Some(format!("sample called {n}() (code {code})"));
            }
            // --- beta 63: deeper fake-API coverage (launch, download, services, recon, crypto) ---
            (_, "WinExec") => {
                let cmd = self.arg_str(0, wide);
                self.report.processes.push(format!("WinExec: {cmd} (fake - logged only)"));
                self.log_api(dll, n, cmd, "33 (fake success)".into());
                self.ret(33);
            }
            (_, "URLDownloadToFileA") | (_, "URLDownloadToFileW") => {
                let (url, dst) = (self.arg_str(1, wide), self.arg_str(2, wide));
                self.report.network.push(FakeNetEvent { op: "download".into(), target: url.clone(), detail: format!("-> {dst} (FAKE - nothing downloaded)") });
                self.log_api(dll, n, format!("{url} -> {dst}"), "0 (fake)".into());
                self.ret(0);
            }
            (_, "InternetOpenUrlA") | (_, "InternetOpenUrlW") => {
                let url = self.arg_str(1, wide);
                self.report.network.push(FakeNetEvent { op: "open url".into(), target: url.clone(), detail: "FAKE - no request made".into() });
                self.log_api(dll, n, url, "fake handle".into());
                let h = self.handle(); self.ret(h);
            }
            (_, "OpenSCManagerA") | (_, "OpenSCManagerW") => {
                let h = self.handle();
                self.log_api(dll, n, self.arg_str(1, wide), "fake SC manager handle".into());
                self.ret(h);
            }
            (_, "CreateServiceA") | (_, "CreateServiceW") => {
                let (name, disp, bin) = (self.arg_str(1, wide), self.arg_str(2, wide), self.arg_str(7, wide));
                self.report.processes.push(format!("CreateService {name} ({disp}) -> {bin} - SERVICE PERSISTENCE (fake)"));
                self.log_api(dll, n, format!("{name} -> {bin}"), "fake service handle".into());
                let h = self.handle(); self.ret(h);
            }
            (_, "OpenServiceA") | (_, "OpenServiceW") => {
                let name = self.arg_str(1, wide);
                if let Some(a) = antianalysis::artifact(&name) {
                    if self.anti_analysis {
                        self.aa_hit(
                            "vm.service_name",
                            format!("OpenService \"{name}\""),
                            format!("0, ERROR_SERVICE_DOES_NOT_EXIST ({} artifact)", a.vendor),
                        );
                        self.cpu.last_error = 1060;
                        self.log_api(dll, n, name, "0 (no such service on a clean machine)".into());
                        self.ret(0);
                        return;
                    }
                    let h = self.handle();
                    self.aa_hit(
                        "vm.service_name",
                        format!("OpenService \"{name}\""),
                        format!("opened ({} artifact)", a.vendor),
                    );
                    self.log_api(dll, n, name, format!("fake service handle {h:#x}"));
                    self.ret(h);
                    return;
                }
                let h = self.handle();
                self.log_api(dll, n, name, format!("fake service handle {h:#x}"));
                self.ret(h);
            }
            (_, "StartServiceA") | (_, "StartServiceW") | (_, "ControlService") | (_, "DeleteService") => {
                let h = 1;
                self.log_api(dll, n, self.arg_str(1, wide), if h != 0 { "fake service handle".into() } else { "1 (fake)".into() });
                self.ret(1);
            }
            (_, "GetSystemDefaultLangID") | (_, "GetUserDefaultLangID") | (_, "GetSystemDefaultUILanguage") | (_, "GetUserDefaultUILanguage") => {
                self.log_api(dll, n, "".into(), "0x0409 (en-US)".into());
                self.ret(0x0409);
            }
            (_, "FindWindowA") | (_, "FindWindowW") | (_, "FindWindowExA") | (_, "FindWindowExW") => {
                self.log_api(dll, n, format!("{} {}", self.arg_str(if n.contains("Ex") { 2 } else { 0 }, wide), self.arg_str(if n.contains("Ex") { 3 } else { 1 }, wide)), "0 (no such window)".into());
                self.ret(0);
            }
            (_, "CryptAcquireContextA") | (_, "CryptAcquireContextW") => {
                let h = self.handle();
                let _ = self.mem.write_int(self.arg(0), h, 8);
                self.log_api(dll, n, self.arg_str(4, wide), "fake crypto provider".into());
                self.ret(1);
            }
            (_, "CryptCreateHash") | (_, "CryptDeriveKey") | (_, "CryptGenKey") | (_, "CryptImportKey") => {
                let h = self.handle();
                let _ = self.mem.write_int(self.arg(4), h, 8);
                self.log_api(dll, n, format!("alg {:#x}", self.arg(1)), "fake key/hash handle".into());
                self.ret(1);
            }
            (_, "CryptHashData") => {
                self.log_api(dll, n, format!("{} bytes", self.arg(2)), "1 (fake)".into());
                self.ret(1);
            }
            (_, "CryptEncrypt") | (_, "CryptDecrypt") => {
                let n_bytes = self.arg(3);
                self.report.summary.push(format!("{}: {} bytes (fake crypto - bytes unchanged)", n, n_bytes));
                self.log_api(dll, n, format!("{} bytes", n_bytes), "1 (fake)".into());
                self.ret(1);
            }
            (_, "BCryptEncrypt") | (_, "BCryptDecrypt") | (_, "BCryptGenRandom") => {
                self.log_api(dll, n, "".into(), "0 (fake success)".into());
                self.ret(0);
            }
            (_, "NtQueryInformationProcess") => {
                let class = self.arg(1);
                let out = self.arg(2);
                let width = if self.bits != 32 { 8 } else { 4 };
                match class {
                    7 => {
                        let v = if self.anti_analysis { 0 } else { u64::MAX };
                        let _ = self.mem.write_int(out, v, width);
                        self.aa_hit(
                            "debug.nt_query_debug_port",
                            format!("NtQueryInformationProcess(ProcessDebugPort, {out:#x})"),
                            format!("*{out:#x} = {v:#x}"),
                        );
                        self.log_api(dll, n, format!("class {class}"), format!("0, *{out:#x} = {v:#x}"));
                        self.ret(0);
                    }
                    30 => {
                        let v = if self.anti_analysis { 0 } else { 0x4 };
                        let _ = self.mem.write_int(out, v, width);
                        self.aa_hit(
                            "debug.nt_query_debug_object",
                            format!("NtQueryInformationProcess(ProcessDebugObjectHandle, {out:#x})"),
                            format!("*{out:#x} = {v:#x}"),
                        );
                        self.log_api(dll, n, format!("class {class}"), format!("0, *{out:#x} = {v:#x}"));
                        self.ret(0);
                    }
                    31 => {
                        let v = if self.anti_analysis { 1 } else { 0 };
                        let _ = self.mem.write_int(out, v, 4);
                        self.aa_hit(
                            "debug.nt_query_debug_flags",
                            format!("NtQueryInformationProcess(ProcessDebugFlags, {out:#x})"),
                            format!("*{out:#x} = {v}"),
                        );
                        self.log_api(dll, n, format!("class {class}"), format!("0, *{out:#x} = {v}"));
                        self.ret(0);
                    }
                    _ => {
                        self.log_api(dll, n, format!("class {class}"), "0 (class not modelled)".into());
                        self.ret(0);
                    }
                }
            }
            (_, "NtSetInformationThread") => {
                let class = self.arg(1);
                if class == 17 {
                    self.aa_hit(
                        "debug.thread_hide_from_debugger",
                        "NtSetInformationThread(ThreadHideFromDebugger = 17)".into(),
                        "returns 0, the thread stays traced".into(),
                    );
                }
                self.log_api(dll, n, format!("class {class}"), "0".into());
                self.ret(0);
            }
            // -------- build 81: file walk, strings, memory helpers, privileges, enumeration --------
            (_, "FindFirstFileA") | (_, "FindFirstFileW") | (_, "FindFirstFileExA") | (_, "FindFirstFileExW") => {
                let p = self.arg_str(0, wide);
                self.report.files.push(FakeFsEvent { op: "enumerate".into(), path: p.clone(), detail: "fake FS: no entries -> INVALID_HANDLE (ERROR_FILE_NOT_FOUND)".into() });
                self.cpu.last_error = 2;
                self.log_api(dll, n, p, "INVALID_HANDLE_VALUE (fake: empty directory)".into());
                self.ret(u64::MAX);
            }
            (_, "FindNextFileA") | (_, "FindNextFileW") => { self.cpu.last_error = 18; self.ret(0); }
            (_, "FindClose") => { self.ret(1); }
            (_, "SetFilePointer") | (_, "SetFilePointerEx") | (_, "FlushFileBuffers") | (_, "SetEndOfFile") | (_, "LockFile") | (_, "UnlockFile") => { self.ret(1); }
            (_, "GetFileAttributesExA") | (_, "GetFileAttributesExW") => {
                let p = self.arg_str(0, wide);
                self.report.files.push(FakeFsEvent { op: "attrs".into(), path: p.clone(), detail: "fake: not found".into() });
                self.cpu.last_error = 2;
                self.log_api(dll, n, p, "0 (fake)".into());
                self.ret(0);
            }
            (_, "SetFileAttributesA") | (_, "SetFileAttributesW") | (_, "RemoveDirectoryA") | (_, "RemoveDirectoryW") => {
                let p = self.arg_str(0, wide);
                self.report.files.push(FakeFsEvent { op: if n.starts_with("Remove") { "rmdir".into() } else { "set-attrs".into() }, path: p.clone(), detail: "fake - nothing changed".into() });
                self.log_api(dll, n, p, "1 (fake)".into());
                self.ret(1);
            }
            (_, "GetTempFileNameA") | (_, "GetTempFileNameW") => {
                let out = self.arg(3);
                let name = "C:\\Users\\analyst\\AppData\\Local\\Temp\\tmp1A2B.tmp";
                if wide {
                    let b: Vec<u8> = format!("{name}\0").encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
                    let _ = self.mem.write(out, &b);
                } else {
                    let _ = self.mem.write(out, format!("{name}\0").as_bytes());
                }
                self.log_api(dll, n, "".into(), name.to_string());
                self.ret(0x1A2B);
            }
            (_, "GetLogicalDrives") => { self.log_api(dll, n, "".into(), "C: D:".into()); self.ret(0b1100); }
            (_, "GetDriveTypeA") | (_, "GetDriveTypeW") => { self.ret(3); }
            (_, "GetVolumeInformationA") | (_, "GetVolumeInformationW") => {
                let root = self.arg_str(0, wide);
                let label = if self.anti_analysis { "Samsung SSD 870" } else { "VBOX HARDDISK" };
                let fs = "NTFS";
                for (buf, cap, text) in [
                    (self.arg(1), self.arg(2), label),
                    (self.arg(6), self.arg(7), fs),
                ] {
                    if buf == 0 || cap == 0 {
                        continue;
                    }
                    let bytes: Vec<u8> = if wide {
                        text.encode_utf16().flat_map(|c| c.to_le_bytes()).chain([0u8, 0]).collect()
                    } else {
                        format!("{text}\0").into_bytes()
                    };
                    let cap = (cap as usize).min(bytes.len());
                    let _ = self.mem.write(buf, &bytes[..cap]);
                }
                if self.arg(3) != 0 {
                    let _ = self.mem.write_int(self.arg(3), 0x1A2B_3C4D, 4);
                }
                self.aa_hit(
                    "vm.disk_string",
                    format!("GetVolumeInformation(\"{root}\")"),
                    format!("\"{label}\", filesystem {fs}"),
                );
                self.log_api(dll, n, format!("\"{root}\""), format!("1, label \"{label}\", fs {fs}"));
                self.ret(1);
            }
            (_, "GetDiskFreeSpaceExA") | (_, "GetDiskFreeSpaceExW") | (_, "GetDiskFreeSpaceA") | (_, "GetDiskFreeSpaceW") => {
                self.log_api(dll, n, self.arg_str(0, wide), "1 (fake)".into());
                self.ret(1);
            }
            (_, "lstrlenA") | (_, "lstrlenW") => {
                let va = self.arg(0);
                let l = self.mem.read_cstr(va, wide, 4096).chars().count();
                self.ret(l as u64);
            }
            (_, "lstrcpyA") | (_, "lstrcpyW") | (_, "lstrcatA") | (_, "lstrcatW") => {
                let (dst, src) = (self.arg(0), self.arg(1));
                let sstr = self.mem.read_cstr(src, wide, 4096);
                let at = if n.starts_with("lstrcat") { dst + (self.mem.read_cstr(dst, wide, 4096).chars().count() as u64) * if wide { 2 } else { 1 } } else { dst };
                let b: Vec<u8> = if wide { format!("{sstr}\0").encode_utf16().flat_map(|u| u.to_le_bytes()).collect() } else { let mut v = sstr.clone().into_bytes(); v.push(0); v };
                let _ = self.mem.write(at, &b);
                self.ret(dst);
            }
            (_, "lstrcmpA") | (_, "lstrcmpW") | (_, "lstrcmpiA") | (_, "lstrcmpiW") => {
                let (a, b) = (self.mem.read_cstr(self.arg(0), wide, 4096), self.mem.read_cstr(self.arg(1), wide, 4096));
                let ci = n.starts_with("lstrcmpi");
                let ord = if ci { a.to_lowercase().cmp(&b.to_lowercase()) } else { a.cmp(&b) };
                self.ret(match ord { std::cmp::Ordering::Less => u64::MAX, std::cmp::Ordering::Equal => 0, _ => 1 });
            }
            (_, "RtlZeroMemory") | (_, "RtlSecureZeroMemory") | (_, "RtlFillMemory") => {
                let (d, len) = (self.arg(0), (self.arg(1) as usize).min(1 << 20));
                let fill = if n == "RtlFillMemory" { self.arg(2) as u8 } else { 0 };
                let _ = self.mem.write(d, &vec![fill; len]);
                self.ret(0);
            }
            (_, "RtlMoveMemory") | (_, "RtlCopyMemory") => {
                let (d, sr, len) = (self.arg(0), self.arg(1), (self.arg(2) as usize).min(1 << 20));
                if let Ok(b) = self.mem.read(sr, len) { let _ = self.mem.write(d, &b); }
                self.ret(0);
            }
            (_, "OpenProcessToken") | (_, "OpenThreadToken") => {
                let out = self.arg(2);
                let h = self.handle();
                let _ = self.mem.write_int(out, h, 8);
                self.log_api(dll, n, "".into(), "1 (fake token)".into());
                self.ret(1);
            }
            (_, "LookupPrivilegeValueA") | (_, "LookupPrivilegeValueW") => {
                let nm = self.arg_str(1, wide);
                self.log_api(dll, n, nm, "1 (fake LUID)".into());
                let out = self.arg(2);
                self.write_out(out, 20, OutWidth::Qword);
                self.ret(1);
            }
            (_, "AdjustTokenPrivileges") => { self.log_api(dll, n, "enable privilege (fake)".into(), "1".into()); self.ret(1); }
            (_, "CreateToolhelp32Snapshot") => {
                self.log_api(dll, n, "process/module snapshot".into(), "fake handle".into());
                let h = self.handle(); self.ret(h);
            }
            (_, "Process32FirstA") | (_, "Process32FirstW") | (_, "Process32First") | (_, "Process32NextA") | (_, "Process32NextW") | (_, "Process32Next") | (_, "Module32FirstA") | (_, "Module32FirstW") | (_, "Module32NextA") | (_, "Module32NextW") | (_, "Thread32First") | (_, "Thread32Next") => {
                self.cpu.last_error = 18;
                self.ret(0);
            }
            (_, "GetForegroundWindow") => { let h = self.handle(); self.ret(h); }
            (_, "GetWindowTextA") | (_, "GetWindowTextW") | (_, "GetKeyboardLayout") | (_, "GetClipboardData") => { self.ret(0); }
            (_, "OpenClipboard") | (_, "CloseClipboard") => { self.log_api(dll, n, "".into(), "1 (fake)".into()); self.ret(1); }
            (_, "GetSystemMetrics") => { self.ret(1024); }
            (_, "GetCursorPos") => { let p = self.arg(0); let _ = self.mem.write_int(p, 640, 4); let _ = self.mem.write_int(p + 4, 360, 4); self.ret(1); }
            (_, "CryptGenRandom") => {
                let (buf, len) = (self.arg(2), (self.arg(1) as usize).min(1 << 16));
                let b: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(37).wrapping_add(11)).collect();
                let _ = self.mem.write(buf, &b);
                self.log_api(dll, n, format!("{len} bytes"), "1 (deterministic fake bytes)".into());
                self.ret(1);
            }
            (_, "CreateFileMappingA") | (_, "CreateFileMappingW") => { let h = self.handle(); self.ret(h); }
            (_, "SHGetFolderPathA") | (_, "SHGetFolderPathW") | (_, "SHGetSpecialFolderPathA") | (_, "SHGetSpecialFolderPathW") => {
                let out = if n.starts_with("SHGetFolderPath") { self.arg(4) } else { self.arg(1) };
                let name = "C:\\Users\\analyst\\AppData\\Roaming";
                if wide {
                    let b: Vec<u8> = format!("{name}\0").encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
                    let _ = self.mem.write(out, &b);
                } else {
                    let _ = self.mem.write(out, format!("{name}\0").as_bytes());
                }
                self.log_api(dll, n, "".into(), name.to_string());
                self.ret(0);
            }
            (_, "CreateDirectoryA") | (_, "CreateDirectoryW") => {
                let p = self.arg_str(0, wide);
                self.report.files.push(FakeFsEvent { op: "mkdir".into(), path: p.clone(), detail: "fake - not created".into() });
                self.log_api(dll, n, p, "1 (fake)".into());
                self.ret(1);
            }
            (_, "_except_handler4_common") => {
                let cookie_ptr = self.arg(0);
                let filter = self.arg(1);
                let rec = self.arg(2);
                let reg = self.arg(3);
                let scope = self.arg(4);
                let mut words: Vec<String> = Vec::new();
                for (label, va, n) in [("record", rec, 8usize), ("registration", reg, 8), ("scope", scope, 16)] {
                    if va == 0 {
                        continue;
                    }
                    if let Ok(b) = self.mem.read(va, n * 4) {
                        let w: Vec<String> = b
                            .chunks(4)
                            .filter(|c| c.len() == 4)
                            .map(|c| format!("{:#x}", u32::from_le_bytes([c[0], c[1], c[2], c[3]])))
                            .collect();
                        words.push(format!("{label}@{va:#x}=[{}]", w.join(" ")));
                    }
                }
                let cookie = if cookie_ptr == 0 { 0 } else { self.mem.read_int(cookie_ptr, 4).unwrap_or(0) };
                let table = if reg != 0 { self.mem.read_int(reg + 8, 4).unwrap_or(0) ^ cookie } else { 0 };
                if reg != 0 {
                    let stored = self.mem.read_int(reg + 8, 4).unwrap_or(0);
                    let table = stored ^ cookie;
                    let hdr: Vec<String> = (0..4u64)
                        .map(|i| format!("{:#x}", self.mem.read_int(table + i * 4, 4).unwrap_or(0xFFFF_FFFF)))
                        .collect();
                    let mut recs: Vec<String> = Vec::new();
                    for i in 0..4u64 {
                        let base = table + 16 + i * 12;
                        let level = self.mem.read_int(base, 4).unwrap_or(0) as u32 as i32;
                        let filt = self.mem.read_int(base + 4, 4).unwrap_or(0);
                        let hand = self.mem.read_int(base + 8, 4).unwrap_or(0);
                        if level == 0 && filt == 0 && hand == 0 {
                            break;
                        }
                        let home = |v: u64| {
                            if v >= self.img_base && v < self.img_base + self.img_size {
                                format!("{v:#x} (rva {:#x})", v - self.img_base)
                            } else {
                                format!("{v:#x}")
                            }
                        };
                        recs.push(format!("record {i}: level {level}, filter {}, handler {}", home(filt), home(hand)));
                        if level == -1 || level == -2 {
                            break;
                        }
                    }
                    self.report.chains.push(format!(
                        "SEH4 scope table: registration[8] {stored:#x} xor cookie {cookie:#x} = {table:#x}; header [{}]; {}",
                        hdr.join(" "),
                        if recs.is_empty() { "no records".to_string() } else { recs.join("; ") }
                    ));
                }
                let roles: Vec<String> = (0..6usize)
                    .map(|i| {
                        let va = self.arg(i);
                        format!("arg{i}={va:#x} {}", self.seh4_role(va))
                    })
                    .collect();
                self.report.chains.push(format!(
                    "SEH4: _except_handler4_common(cookie@{cookie_ptr:#x}={cookie:#x}, filter={filter:#x}, record={rec:#x}, registration={reg:#x}, scope={scope:#x}) {}",
                    words.join(" ")
                ));
                self.report.chains.push(format!("SEH4 args by shape: {}", roles.join("; ")));
                self.log_api(
                    dll,
                    n,
                    format!("cookie@{cookie_ptr:#x} filter={filter:#x} record={rec:#x} registration={reg:#x} scope={scope:#x}"),
                    "walking the scope table".into(),
                );
                if self.call_guest_depth > 0 {
                    self.report.chains.push(format!(
                        "SEH4: the helper was entered again while guest code the emulator started was still running (a fault inside the filter or the handler); it declines instead of starting a second walk"
                    ));
                    self.ret(1);
                } else if table != 0 && rec != 0 && reg != 0 {
                    self.report.chains.push(format!("SEH4: walking the scope table at {table:#x} from record 0"));
                    self.seh4_start(table, rec, scope, self.arg(5), reg);
                    self.defer_return = true;
                } else {
                    self.ret(1);
                }
            }
            _ => {
                self.cpu.last_error = 127; // PROC_NOT_FOUND
                self.report.unsupported.push(format!("unstubbed API {dll}!{n} (returned failure; coverage limit)"));
                {
                    let key = format!("{dll}!{n}");
                    match self.report.not_implemented.iter_mut().find(|(k, _)| *k == key) {
                        Some((_, c)) => *c += 1,
                        None => self.report.not_implemented.push((key, 1)),
                    }
                }
                self.log_api(dll, n, "(unstubbed)".into(), "0 (failure - not implemented)".into());
                self.ret(0);
            }
        }
    }
}

fn crt_format(mem: &Memory, fmt: &str, va: u64, wide: bool) -> Result<String, char> {
    let mut out = String::new();
    let mut next = va;
    let mut take = |mem: &Memory| -> u64 {
        let v = mem.read_int(next, 4).unwrap_or(0);
        next += 4;
        v
    };
    let chars: Vec<char> = fmt.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        i += 1;
        if c != '%' {
            out.push(c);
            continue;
        }
        let (mut left, mut plus, mut space, mut zero) = (false, false, false, false);
        while i < chars.len() {
            match chars[i] {
                '-' => left = true,
                '+' => plus = true,
                ' ' => space = true,
                '0' => zero = true,
                _ => break,
            }
            i += 1;
        }
        let mut width = 0usize;
        while i < chars.len() && chars[i].is_ascii_digit() {
            width = width * 10 + chars[i] as usize - '0' as usize;
            i += 1;
        }
        let mut prec: Option<usize> = None;
        if i < chars.len() && chars[i] == '.' {
            i += 1;
            let mut p = 0usize;
            while i < chars.len() && chars[i].is_ascii_digit() {
                p = p * 10 + chars[i] as usize - '0' as usize;
                i += 1;
            }
            prec = Some(p);
        }
        let mut narrow = false;
        while i < chars.len() && matches!(chars[i], 'h' | 'l' | 'w') {
            if chars[i] == 'h' {
                narrow = true;
            } else {
                narrow = false;
            }
            i += 1;
        }
        let Some(&conv) = chars.get(i) else { return Err('%') };
        i += 1;
        let body = match conv {
            '%' => "%".to_string(),
            'd' | 'i' => {
                let v = take(mem) as u32 as i32;
                let mut t = v.unsigned_abs().to_string();
                if let Some(p) = prec {
                    while t.len() < p {
                        t.insert(0, '0');
                    }
                }
                if v < 0 {
                    format!("-{t}")
                } else if plus {
                    format!("+{t}")
                } else if space {
                    format!(" {t}")
                } else {
                    t
                }
            }
            'u' | 'x' | 'X' => {
                let v = take(mem) as u32;
                let mut t = match conv {
                    'u' => v.to_string(),
                    'x' => format!("{v:x}"),
                    _ => format!("{v:X}"),
                };
                if let Some(p) = prec {
                    while t.len() < p {
                        t.insert(0, '0');
                    }
                }
                t
            }
            'c' => {
                let v = take(mem) as u32;
                let v = if narrow { v & 0xFF } else { v & 0xFFFF };
                char::from_u32(v).unwrap_or('\u{fffd}').to_string()
            }
            's' => {
                let ptr = take(mem);
                if ptr == 0 {
                    "(null)".to_string()
                } else {
                    let max = prec.unwrap_or(0x10000);
                    mem.read_cstr(ptr, wide && !narrow, max)
                }
            }
            other => return Err(other),
        };
        let pad = width.saturating_sub(body.chars().count());
        let numeric = matches!(conv, 'd' | 'i' | 'u' | 'x' | 'X');
        if left {
            out.push_str(&body);
            out.extend(std::iter::repeat(' ').take(pad));
        } else if zero && numeric && prec.is_none() {
            let (sign, digits) = match body.chars().next() {
                Some(s @ ('-' | '+' | ' ')) => (s.to_string(), body[1..].to_string()),
                _ => (String::new(), body.clone()),
            };
            out.push_str(&sign);
            out.extend(std::iter::repeat('0').take(pad));
            out.push_str(&digits);
        } else {
            out.extend(std::iter::repeat(' ').take(pad));
            out.push_str(&body);
        }
    }
    Ok(out)
}

fn hive_name(root: u64) -> String {
    match root {
        0x80000000 => "HKCR".into(),
        0x80000001 => "HKCU".into(),
        0x80000002 => "HKLM".into(),
        0x80000003 => "HKU".into(),
        _ => format!("{root:#x}"),
    }
}

fn crc32(data: &[u8]) -> u32 {
    let mut c: u32 = 0xFFFF_FFFF;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
        }
    }
    !c
}

fn printable(data: &[u8]) -> String {
    let s: String = data.iter().take(48).map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '.' }).collect();
    format!("\"{s}\"{}", if data.len() > 48 { "..." } else { "" })
}

/// Scan the API trace for multi-step behavior chains: cross-process injection,
/// process hollowing, and service persistence. All steps were fake and logged;
/// this only groups what the program TRIED to do, in order.
pub fn detect_chains(r: &mut EmuReport) {
    let names: Vec<&str> = r.api_calls.iter().map(|c| c.name.as_str()).collect();
    let has = |pred: &dyn Fn(&str) -> bool| names.iter().any(|n| pred(n));
    let first = |pred: &dyn Fn(&str) -> bool| names.iter().position(|n| pred(n));

    // classic remote injection: open/alloc -> write -> execute
    let alloc = first(&|n: &str| n == "VirtualAllocEx" || n == "OpenProcess");
    let write = first(&|n: &str| n == "WriteProcessMemory");
    let exec = first(&|n: &str| matches!(n, "CreateRemoteThread" | "QueueUserAPC" | "SetThreadContext" | "ResumeThread" | "NtCreateThreadEx"));
    if let (Some(a), Some(w), Some(x)) = (alloc, write, exec) {
        if a < w && w < x {
            let seq: Vec<String> = r.api_calls[a..=x].iter().filter(|c| {
                matches!(c.name.as_str(), "OpenProcess" | "VirtualAllocEx" | "WriteProcessMemory" | "WriteProcessMemoryEx" | "CreateRemoteThread" | "QueueUserAPC" | "SetThreadContext" | "ResumeThread" | "NtCreateThreadEx" | "VirtualProtectEx")
            }).map(|c| format!("{}@{}", c.name, c.step)).collect();
            r.chains.push(format!("INJECTION CHAIN ({} steps): {} - allocate/open, write, then execute in another process; classic shellcode injection order (all fake, logged only)", seq.len(), seq.join(" -> ")));
        }
    }
    // process hollowing: create suspended + unmap + write (+ resume)
    let created = has(&|n: &str| n.starts_with("CreateProcess"));
    let unmap = has(&|n: &str| n == "NtUnmapViewOfSection" || n == "ZwUnmapViewOfSection");
    if created && unmap && write.is_some() {
        r.chains.push("PROCESS HOLLOWING pattern: process created, its image unmapped (NtUnmapViewOfSection), then memory written - the new process runs the attacker's code under its own name (all fake, logged only)".into());
    }
    // service persistence: open manager + create/start
    if has(&|n: &str| n.starts_with("OpenSCManager")) && (has(&|n: &str| n.starts_with("CreateService")) || has(&|n: &str| n.starts_with("StartService"))) {
        r.chains.push("SERVICE PERSISTENCE chain: Service Control Manager opened and a service created/started - a classic way to survive reboots (all fake, logged only)".into());
    }
    // download-and-execute: download + any process launch afterwards
    let dl = first(&|n: &str| n.starts_with("URLDownloadToFile") || n.starts_with("InternetOpenUrl") || n == "InternetReadFile");
    let run_after = exec.or_else(|| first(&|n: &str| n.starts_with("CreateProcess") || n.starts_with("WinExec") || n.starts_with("ShellExecute")));
    if let (Some(d), Some(x)) = (dl, run_after) {
        if d < x {
            r.chains.push(format!("DOWNLOAD-AND-RUN chain: {} at step {} followed by {} at step {} - fetch a payload, then start it (all fake, nothing downloaded or started)", r.api_calls[d].name, r.api_calls[d].step, r.api_calls[x].name, r.api_calls[x].step));
        }
    }
}

pub fn print_human(r: &EmuReport) {
    println!("emulation stopped: {}", r.stop_reason);
    println!("{}\n", r.summary.join("\n"));
    if !r.anti_analysis.is_empty() {
        println!(
            "anti-analysis: {} check(s) fired, answered as {}",
            r.anti_analysis.len(),
            if r.anti_analysis_patched { "a clean machine (patches on)" } else { "an analysed process (patches off)" }
        );
        for h in &r.anti_analysis {
            println!("  [{}] {}: {} -> {} [{}]", h.step, h.id, h.check, h.returned, h.modelled.label());
        }
        if r.anti_analysis.iter().any(|h| h.modelled == antianalysis::Modelled::NotMeasured) {
            println!("  a check marked not measured is one the emulator cannot answer: it is a gap, not a pass");
        }
        println!();
    }
    if !r.mz_hits.is_empty() {
        println!("PE images written during the run ({}):", r.mz_hits.len());
        for (step, rip, va, page) in &r.mz_hits {
            let head: Vec<String> = page.iter().take(16).map(|b| format!("{b:02x}")).collect();
            println!(
                "  step {step}: 0x{va:x} got an MZ header from 0x{rip:x} (page entropy {:.2}, first bytes {})",
                shannon(page),
                head.join(" ")
            );
        }
    }
    if !r.mz_scan.is_empty() {
        let appeared = r.mz_scan.iter().filter(|(_, _, k)| *k == 0).count();
        let own = r.mz_scan.iter().filter(|(_, _, k)| *k == 1).count();
        let mapped = r.mz_scan.iter().filter(|(_, _, k)| *k == 2).count();
        println!(
            "pages starting with an MZ header when the run stopped: {appeared} that appeared during the run, {own} own image, {mapped} a module mapped during the run"
        );
        for (va, e, _) in r.mz_scan.iter().filter(|(_, _, k)| *k == 0).take(20) {
            println!("  appeared during the run: 0x{va:x} (entropy {e:.2})");
        }
        for (va, e, _) in r.mz_scan.iter().filter(|(_, _, k)| *k == 1).take(4) {
            println!("  own image: 0x{va:x} (entropy {e:.2})");
        }
        for (va, e, _) in r.mz_scan.iter().filter(|(_, _, k)| *k == 2).take(8) {
            println!("  module mapped during the run: 0x{va:x} (entropy {e:.2})");
        }
    }
    if !r.syscalls.is_empty() {
        println!("direct syscalls the interpreter cannot follow ({}):", r.syscalls.len());
        for c in &r.syscalls {
            println!("  {c}");
        }
        println!();
    }
    if !r.chains.is_empty() {
        println!("behavior chains (multi-step patterns in the API trace):");
        for c in &r.chains {
            println!("  !! {c}");
        }
        println!();
    }
    if !r.api_calls.is_empty() {
        println!("API trace ({}):", r.api_calls.len());
        for c in &r.api_calls {
            println!("  [{}] {}!{}({}) -> {}", c.step, c.dll, c.name, c.args, c.ret);
        }
        if r.trace_capped {
            println!("  ... trace capped at 5000 entries");
        }
    }
    if !r.watchdog.is_empty() {
        println!("\nwatchdog - everything the program asked the OS for, in the order it asked:");
        let lines = crate::watchdog::Watchdog::render(&r.watchdog);
        for line in lines.iter().take(1000) {
            println!("  {line}");
        }
        if lines.len() > 1000 {
            println!("  ... {} more (run with --json for the full list)", lines.len() - 1000);
        }
        if r.watchdog_dropped > 0 {
            println!("  ... {} events dropped past the {} cap", r.watchdog_dropped, crate::watchdog::MAX_EVENTS);
        }
    }
    if !r.files.is_empty() {
        println!("\nfile operations (all fake, in-memory):");
        for f in &r.files {
            println!("  {} {} {}", f.op, f.path, f.detail);
        }
    }
    if !r.registry.is_empty() {
        println!("\nregistry operations (all fake):");
        for e in &r.registry {
            println!("  {} {} {}", e.op, e.key, e.detail);
        }
    }
    if !r.network.is_empty() {
        println!("\nnetwork attempts (fake - nothing left the machine):");
        for e in &r.network {
            println!("  {} {} {}", e.op, e.target, e.detail);
        }
    }
    if !r.unpack_events.is_empty() {
        println!("\nunpacking/decoding:");
        for e in &r.unpack_events {
            println!("  {e}");
        }
    }
    if !r.unsupported.is_empty() {
        println!("\ncoverage limits hit:");
        for u in r.unsupported.iter().take(8) {
            println!("  {u}");
        }
    }
}

// ---------------------------------------------------------------- tests
// Isolation property: the whole module is in-memory. These tests assert the
// BEHAVIORAL side: guest file/registry/network actions only ever touch the
// fake stores. The structural side is enforced by tests/emu_isolation.rs,
// which greps this file for any host-side fs/net/process/registry facility.
#[cfg(test)]
mod tests {

    #[test]
    fn an_out_parameter_write_stops_at_its_declared_width_so_the_next_slot_survives() {
        let mut e = blob_emu32(&[0xC3]);
        let at = 0x0040_5000u64;
        e.mem.map(at, 0x1000);
        let fill = [0xAAu8; 16];
        e.mem.write_at_load(at, &fill).unwrap();
        e.write_out(at, 0x1122_3344_5566_7788, OutWidth::Dword);
        let b = e.mem.read(at, 8).unwrap();
        assert_eq!(&b[0..4], &[0x88, 0x77, 0x66, 0x55], "the low dword lands");
        assert_eq!(&b[4..8], &[0xAA; 4], "nothing after the declared width moves");
        e.write_out(at, 0x1122_3344_5566_7788, OutWidth::Word);
        let b = e.mem.read(at, 8).unwrap();
        assert_eq!(&b[0..4], &[0x88, 0x77, 0x66, 0x55], "a handle is one word on 32-bit");
        assert_eq!(&b[4..8], &[0xAA; 4], "and still nothing after it");
        e.mem.write_at_load(at, &fill).unwrap();
        e.write_out(at, 0x1122_3344_5566_7788, OutWidth::Qword);
        let b = e.mem.read(at, 12).unwrap();
        assert_eq!(&b[0..8], &[0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11], "a LARGE_INTEGER or a LUID is eight bytes");
        assert_eq!(&b[8..12], &[0xAA; 4], "and the slot after it survives");
    }

    #[test]
    fn every_api_these_samples_call_has_a_declared_argument_count() {
        let names = [
            ("kernel32.dll", "GetCurrentProcessId"),
            ("kernel32.dll", "GetCurrentThreadId"),
            ("kernel32.dll", "GetModuleHandleA"),
            ("kernel32.dll", "GetModuleHandleW"),
            ("kernel32.dll", "GetProcAddress"),
            ("kernel32.dll", "GetSystemTimeAsFileTime"),
            ("kernel32.dll", "GetTickCount"),
            ("kernel32.dll", "InterlockedCompareExchange"),
            ("kernel32.dll", "InterlockedExchange"),
            ("kernel32.dll", "LoadLibraryA"),
            ("kernel32.dll", "OpenThread"),
            ("kernel32.dll", "QueryPerformanceCounter"),
            ("kernel32.dll", "SetThreadUILanguage"),
            ("kernel32.dll", "SetUnhandledExceptionFilter"),
            ("kernel32.dll", "VirtualAlloc"),
            ("kernel32.dll", "VirtualFree"),
            ("kernel32.dll", "VirtualProtect"),
            ("kernel32.dll", "DecodePointer"),
            ("kernel32.dll", "EncodePointer"),
            ("kernel32.dll", "EnterCriticalSection"),
            ("kernel32.dll", "LeaveCriticalSection"),
            ("kernel32.dll", "FlsAlloc"),
            ("kernel32.dll", "FlsGetValue"),
            ("kernel32.dll", "FlsSetValue"),
            ("kernel32.dll", "FreeEnvironmentStringsW"),
            ("kernel32.dll", "GetACP"),
            ("kernel32.dll", "GetCPInfo"),
            ("kernel32.dll", "GetCommandLineW"),
            ("kernel32.dll", "GetEnvironmentStringsW"),
            ("kernel32.dll", "GetFileType"),
            ("kernel32.dll", "GetLastError"),
            ("kernel32.dll", "SetLastError"),
            ("kernel32.dll", "GetModuleFileNameW"),
            ("kernel32.dll", "GetProcessHeap"),
            ("kernel32.dll", "GetStartupInfoW"),
            ("kernel32.dll", "GetStdHandle"),
            ("kernel32.dll", "GetStringTypeW"),
            ("kernel32.dll", "HeapAlloc"),
            ("kernel32.dll", "HeapFree"),
            ("kernel32.dll", "HeapSize"),
            ("kernel32.dll", "InitializeCriticalSectionEx"),
            ("kernel32.dll", "IsProcessorFeaturePresent"),
            ("kernel32.dll", "IsValidCodePage"),
            ("kernel32.dll", "LCMapStringEx"),
            ("kernel32.dll", "MultiByteToWideChar"),
            ("kernel32.dll", "VirtualQuery"),
            ("kernel32.dll", "GetConsoleOutputCP"),
            ("kernel32.dll", "SetConsoleCtrlHandler"),
            ("advapi32.dll", "RegCloseKey"),
            ("advapi32.dll", "RegOpenKeyExW"),
            ("advapi32.dll", "RegQueryValueExW"),
            ("msvcrt.dll", "_XcptFilter"),
            ("msvcrt.dll", "__getmainargs"),
            ("msvcrt.dll", "__p__commode"),
            ("msvcrt.dll", "__p__fmode"),
            ("msvcrt.dll", "__set_app_type"),
            ("msvcrt.dll", "_controlfp"),
            ("msvcrt.dll", "_except_handler4_common"),
            ("msvcrt.dll", "_initterm"),
        ];
        let missing: Vec<String> = names
            .iter()
            .filter(|(dll, name)| declared_args(dll, name).is_none())
            .map(|(dll, name)| format!("{dll}!{name}"))
            .collect();
        assert!(missing.is_empty(), "no declared argument count for: {missing:?}");
    }

    #[test]
    fn the_provenance_ring_keeps_the_depth_it_is_given() {
        let mut m = Memory::default();
        m.map(0x1000, 0x1000);
        m.cur_rip = 0x401000;
        m.watch = Some(0x1000);
        m.prov_cap = 4;
        for i in 0..10u64 {
            m.write(0x1000, &(i as u32).to_le_bytes()).unwrap();
        }
        assert_eq!(m.prov.len(), 4, "the ring keeps exactly the depth it was given");
        assert_eq!(m.prov_wraps, 6, "and counts every write it dropped");
        assert_eq!(m.prov.back().map(|e| e.3), Some(9), "the newest write survives");
    }

    #[test]
    fn a_short_chain_never_reports_lost_history() {
        let mut m = Memory::default();
        m.map(0x1000, 0x1000);
        m.cur_rip = 0x401000;
        m.watch = Some(0x1000);
        for i in 0..100u64 {
            m.write(0x1000, &(i as u32).to_le_bytes()).unwrap();
        }
        assert_eq!(m.prov.len(), 100);
        assert_eq!(m.prov_wraps, 0, "a chain under the default depth loses nothing");
    }

    use super::*;

    /// `adc` must add the carry flag, including the wrap case that a bit-stream
    /// decoder depends on (UPX's decompressor uses `adc ecx,ecx` as a shift).
    #[test]
    fn adc_adds_the_carry_flag() {
        // mov ecx,1 ; adc ecx,ecx ; adc ecx,ecx
        let code = [0xB9, 1, 0, 0, 0, 0x11, 0xC9, 0x11, 0xC9];
        let mut e = blob_emu(&code);
        e.step(); // mov ecx,1
        e.cpu.cf = false;
        e.step(); // adc ecx,ecx -> 2
        assert_eq!(e.cpu.regs[RCX], 2, "adc without carry");
        e.cpu.cf = true;
        e.step(); // adc ecx,ecx -> 5
        assert_eq!(e.cpu.regs[RCX], 5, "adc with carry");
        // the wrap case: 0x80000000 + 0x80000000 + 1 sets carry out of bit 31
        e.cpu.regs[RCX] = 0x8000_0000;
        e.cpu.cf = true;
        e.cpu.rip = 0x140001007;
        e.step();
        assert_eq!(e.cpu.regs[RCX], 1, "0x80000000+0x80000000+1 = 1 in 32 bits");
        assert!(e.cpu.cf, "carry out of the top bit");
    }

    /// hand-built code blob runner: bytes at 0x140001000, one stub at STUB_BASE


    #[test]
    fn a_direct_call_writes_its_return_address_at_the_new_stack_top() {
        // call +5 (target at 0x140001005) ; nop
        let code = [0xE8, 0x00, 0x00, 0x00, 0x00, 0x90];
        let mut e = blob_emu(&code);
        let sp = STACK_TOP - 0x100;
        e.cpu.regs[RSP] = sp;
        e.step();
        assert_eq!(e.cpu.regs[RSP], sp - 8, "a 64-bit call pushes an 8-byte return address");
        assert_eq!(e.mem.read_int(sp - 8, 8).unwrap(), 0x140001005, "the pushed value is the address after the call");
        assert_eq!(e.cpu.rip, 0x140001005, "control reaches the target");
    }

    #[test]
    fn an_indirect_call_through_a_register_pushes_like_a_direct_one() {
        // mov rax,0x14000100C ; call rax ; nop
        let code = [0x48, 0xB8, 0x0C, 0x10, 0x00, 0x40, 0x01, 0x00, 0x00, 0x00, 0xFF, 0xD0, 0x90];
        let mut e = blob_emu(&code);
        let sp = STACK_TOP - 0x100;
        e.cpu.regs[RSP] = sp;
        e.step();
        e.step();
        assert_eq!(e.cpu.regs[RSP], sp - 8, "an indirect call pushes the same eight bytes");
        assert_eq!(e.mem.read_int(sp - 8, 8).unwrap(), 0x14000100C, "the return address is the instruction after the call");
        assert_eq!(e.cpu.rip, 0x14000100C, "control reaches the register's target");
    }

    #[test]
    fn a_self_referential_chain_is_not_reported_as_lost_history() {
        // The pivot hands a value back to the slot it came from. That ends the
        // chain, but it is not the ring losing history, and the two must not
        // share one flag: a chain that stops on a self-reference is complete.
        let mut m = Memory::default();
        m.map(0x1000, 0x1000);
        m.cur_rip = 0x401000;
        m.cur_step = 7;
        m.watch = Some(0x1000);
        m.prov_cap = 2;
        for i in 0..6u64 {
            m.last_read.set(Some(0x1000));
            m.last_read_rip.set(Some(0x401000 + i));
            m.write(0x1000, &(i as u32).to_le_bytes()).unwrap();
        }
        let (chain, origin, end) = m.chase();
        assert!(m.prov_wraps > 0, "the ring did drop earlier writes");
        assert_eq!(chain.len(), 1, "the chain ends at the first self-reference");
        assert_eq!(end, "a self-reference, the value handed back to the slot it came from");
        assert!(origin.is_some(), "and it still names the instruction that wrote it");
    }

    #[test]
    fn a_word_push_moves_the_stack_two_bytes_not_four() {
        // push word ptr [esi+12h]
        let code = [0x66, 0xFF, 0x76, 0x12];
        let mut e = blob_emu32(&code);
        let sp = STACK_BASE + 0x300;
        e.cpu.regs[RSP] = sp;
        e.cpu.regs[RSI] = STACK_BASE + 0x400;
        e.mem.write(STACK_BASE + 0x412, &0xBEEFu16.to_le_bytes()).unwrap();
        e.step();
        assert_eq!(e.cpu.regs[RSP], sp - 2, "a 16-bit operand moves the stack two bytes");
        assert_eq!(e.mem.read_int(sp - 2, 2).unwrap(), 0xBEEF, "and the value lands where the stack now points");
    }

    #[test]
    fn a_word_pop_moves_the_stack_two_bytes_not_four() {
        // pop cx
        let code = [0x66, 0x59];
        let mut e = blob_emu32(&code);
        let sp = STACK_BASE + 0x500;
        e.cpu.regs[RSP] = sp;
        e.mem.write(sp, &0x1234_5678u32.to_le_bytes()).unwrap();
        e.step();
        assert_eq!(e.cpu.regs[RSP], sp + 2, "a 16-bit pop moves the stack two bytes");
        assert_eq!(e.cpu.regs[RCX] & 0xFFFF, 0x5678, "and cx takes the low word");
    }

    #[test]
    fn pop_esp_loads_the_value_and_loses_the_increment() {
        let code = [0x5C];
        let mut e = blob_emu(&code);
        e.cpu.regs[RSP] = STACK_BASE + 0x100;
        e.mem.write(STACK_BASE + 0x100, &0x2000_0000u64.to_le_bytes()).unwrap();
        e.step();
        assert_eq!(e.cpu.regs[RSP], 0x2000_0000, "pop esp takes the loaded value, not the incremented pointer");
    }

    #[test]
    fn xchg_with_the_stack_slot_swaps_and_leaves_one_value() {
        // xchg [esp],eax ; then mov ebx,[esp]
        let code = [0x87, 0x04, 0x24, 0x8B, 0x1C, 0x24];
        let mut e = blob_emu32(&code);
        e.cpu.regs[RSP] = STACK_BASE + 0x200;
        e.cpu.regs[RAX] = 0x1111_2222;
        e.mem.write(STACK_BASE + 0x200, &0x3333_4444u32.to_le_bytes()).unwrap();
        e.step();
        assert_eq!(e.cpu.regs[RAX], 0x3333_4444, "eax takes the old memory value");
        assert_eq!(e.mem.read_int(STACK_BASE + 0x200, 4).unwrap(), 0x1111_2222, "the slot holds the register value");
        assert_eq!(e.cpu.regs[RSP], STACK_BASE + 0x200, "xchg does not move the stack pointer");
        e.step();
        assert_eq!(e.cpu.regs[RBX], 0x1111_2222, "the next read of the slot sees what was stored");
    }

    #[test]
    fn ring_snapshot_keeps_the_register_file_order() {
        let mut r = [0u64; 16];
        for (i, v) in r.iter_mut().enumerate() {
            *v = 0x100 + i as u64;
        }
        let s = snapshot(&r);
        assert_eq!(s[RSI], r[RSI]);
        assert_eq!(s[RSP], r[RSP]);
        assert_eq!(s[RSP], 0x104);
        assert_eq!(s[RSI], 0x106);
        for i in 0..16 {
            assert_eq!(s[i], r[i]);
        }
        let line = regs_line(&s);
        assert!(line.contains("rsp=0x104"), "{line}");
        assert!(line.contains("rsi=0x106"), "{line}");
    }

    #[test]
    fn a_stub_with_the_two_shapes_reports_them() {
        let mut code = vec![0x90u8; 64];
        code[0..12].copy_from_slice(&[0xb3, 0x00, 0x80, 0xfb, 0x00, 0x75, 0x10, 0x68, 0x00, 0x10, 0x40, 0x00]);
        code[12] = 0xc3;
        let e = blob_emu32(&code);
        let (report, _, _, _) = e.run_and_dump(&[(0x140001000, 0x140001000 + code.len() as u64)]);
        assert!(!report.packer_shapes.is_empty(), "shapes: {:?} stop: {}", report.packer_shapes, report.stop_reason);
    }

    #[test]
    fn register_names_follow_the_register_file() {
        assert_eq!(reg_index("rax"), Some(RAX));
        assert_eq!(reg_index("rcx"), Some(RCX));
        assert_eq!(reg_index("rdx"), Some(RDX));
        assert_eq!(reg_index("rbx"), Some(RBX));
        assert_eq!(reg_index("rsp"), Some(RSP));
        assert_eq!(reg_index("rbp"), Some(RBP));
        assert_eq!(reg_index("rsi"), Some(RSI));
        assert_eq!(reg_index("rdi"), Some(RDI));
        assert_eq!(reg_index("esi"), Some(RSI));
        assert_eq!(reg_index("esp"), Some(RSP));
        assert_eq!(reg_index(" R15 "), Some(15));
        assert_eq!(reg_index("nope"), None);
        let mut r = [0u64; 16];
        for (i, v) in r.iter_mut().enumerate() {
            *v = i as u64 + 1;
        }
        let line = regs_line(&r);
        assert!(line.starts_with("rax=0x1 rcx=0x2 rdx=0x3 rbx=0x4 rsp=0x5 rbp=0x6 rsi=0x7 rdi=0x8 "), "{line}");
        assert!(line.ends_with("r15=0x10"), "{line}");
    }

    #[test]
    fn the_teb_has_the_layout_of_the_process_width() {
        for (bits, w, base_at, limit_at, peb_at) in [(32u8, 4usize, 0x04u64, 0x08u64, 0x30u64), (64, 8, 0x08, 0x10, 0x60)] {
            let mut mem = Memory::default();
            mem.map(TEB_VA, PAGE * 4);
            mem.map(PEB_VA, PAGE);
            build_teb(&mut mem, bits).unwrap();
            assert_eq!(mem.read_int(TEB_VA + base_at, w).unwrap(), STACK_TOP, "StackBase at {bits} bits");
            assert_eq!(mem.read_int(TEB_VA + limit_at, w).unwrap(), STACK_BASE, "StackLimit at {bits} bits");
            assert_eq!(mem.read_int(TEB_VA + 0x18, w).unwrap(), TEB_VA, "Self at {bits} bits");
            let tls_at = if bits == 32 { 0x2C } else { 0x58 };
            assert_eq!(mem.read_int(TEB_VA + tls_at, w).unwrap(), TEB_VA + 0x2000, "ThreadLocalStoragePointer at {bits} bits");
            assert_eq!(mem.read_int(TEB_VA + peb_at, w).unwrap(), PEB_VA, "PEB at {bits} bits");
        }
    }

    #[test]
    fn the_interlocked_family_returns_the_value_a_real_cpu_would() {
        let mut e = blob_emu32(&[0xc3]);
        let cell = 0x7000_0000u64;
        e.mem.map(cell, PAGE);
        let call = |e: &mut Emu, name: &str, cell_val: u64, a1: u64, a2: u64| -> (u64, u64) {
            e.mem.write_int(cell, cell_val, 4).unwrap();
            let sp = e.cpu.regs[RSP];
            for (i, v) in [0x0040_1000u64, cell, a1, a2].iter().enumerate() {
                e.mem.write_int(sp + 4 * i as u64, *v, 4).unwrap();
            }
            e.dispatch_api("kernel32.dll", name);
            (e.cpu.regs[RAX] & 0xFFFF_FFFF, e.mem.read_int(cell, 4).unwrap())
        };
        assert_eq!(call(&mut e, "InterlockedIncrement", 0, 0, 0), (1, 1), "increment returns the NEW value");
        assert_eq!(call(&mut e, "InterlockedDecrement", 5, 0, 0), (4, 4), "decrement returns the NEW value");
        assert_eq!(call(&mut e, "InterlockedIncrement", 0xFFFF_FFFF, 0, 0), (0, 0), "increment wraps at 32 bits");
        assert_eq!(call(&mut e, "InterlockedExchange", 7, 9, 0), (7, 9), "exchange returns the OLD value");
        assert_eq!(call(&mut e, "InterlockedExchangeAdd", 7, 3, 0), (7, 10), "exchange-add returns the OLD value");
        assert_eq!(call(&mut e, "InterlockedCompareExchange", 7, 9, 7), (7, 9), "equal comparand stores the exchange value");
        assert_eq!(call(&mut e, "InterlockedCompareExchange", 7, 9, 8), (7, 7), "unequal comparand leaves the cell alone");
    }

    #[test]
    fn a_loaded_module_handle_is_the_base_of_a_readable_image() {
        let mut e = blob_emu32(&[0xc3]);
        e.bits = 32;
        let name = 0x7000_0000u64;
        e.mem.map(name, PAGE);
        let mut load = |e: &mut Emu, lib: &str| -> u64 {
            e.mem.write_at_load(name, lib.as_bytes()).unwrap();
            e.mem.write_at_load(name + lib.len() as u64, &[0]).unwrap();
            let sp = e.cpu.regs[RSP];
            e.mem.write_int(sp, 0x0040_1000, 4).unwrap();
            e.mem.write_int(sp + 4, name, 4).unwrap();
            e.dispatch_api("kernel32.dll", "LoadLibraryA");
            e.cpu.regs[RAX] & 0xFFFF_FFFF
        };
        let a = load(&mut e, "gdi32.dll");
        let b = load(&mut e, "ole32.dll");
        let a2 = load(&mut e, "GDI32.DLL");
        assert_ne!(a, b, "two modules get two bases");
        assert_eq!(a, a2, "a second load of the same module returns the same handle");
        assert_eq!(a % 0x1000, 0, "a handle is a page-aligned base");
        assert_eq!(e.mem.read(a, 2).unwrap(), b"MZ", "the handle points at a DOS header");
        let nt = a + e.mem.read_int(a + 0x3c, 4).unwrap();
        assert_eq!(e.mem.read(nt, 4).unwrap(), b"PE\0\0", "and the header leads to an NT header");
    }

    #[test]
    fn a_module_image_publishes_a_walkable_export_table() {
        let mut e = blob_emu(&[0x90]);
        let base = e.module_base_for("gdi32.dll");
        assert!(base != 0, "the module has a base");
        let nt = base + e.mem.read_int(base + 0x3c, 4).unwrap();
        assert_eq!(e.mem.read(nt, 4).unwrap(), b"PE\0\0", "the handle leads to an NT header");
        let opt = nt + 24;
        assert_eq!(e.mem.read_int(opt + 0x70, 4).unwrap(), EXPORT_RVA, "the export data directory points at the table");
        assert!(e.mem.read_int(opt + 0x74, 4).unwrap() > 40, "and carries a size");
        let dir = base + EXPORT_RVA;
        let funcs = e.mem.read_int(dir + 20, 4).unwrap();
        let names = e.mem.read_int(dir + 24, 4).unwrap();
        assert!(names > 0, "a module the catalogue knows publishes its exports");
        assert_eq!(names, funcs, "every published name has its own function slot");
        let addr_rva = e.mem.read_int(dir + 28, 4).unwrap();
        let name_rva = e.mem.read_int(dir + 32, 4).unwrap();
        let ord_rva = e.mem.read_int(dir + 36, 4).unwrap();
        let dll_name = e.mem.read_cstr(base + e.mem.read_int(dir + 12, 4).unwrap(), false, 64);
        assert_eq!(dll_name, "gdi32.dll", "the directory names its own module");
        let mut prev = String::new();
        for i in 0..names {
            let n = e.mem.read_cstr(base + e.mem.read_int(base + name_rva + i * 4, 4).unwrap(), false, 256);
            assert!(prev < n, "the name table is sorted for a loader's binary search: {prev:?} then {n:?}");
            let ord = e.mem.read_int(base + ord_rva + i * 2, 2).unwrap();
            assert!(ord < funcs, "the ordinal index stays inside the function table");
            let va = base + e.mem.read_int(base + addr_rva + ord * 4, 4).unwrap();
            assert_eq!(va, e.stub_for("gdi32.dll", &n), "the address the table gives is the stub GetProcAddress returns for {n}");
            assert_eq!(e.apis.get(&va), Some(&("gdi32.dll".to_string(), n.clone())), "and that stub is logged under the module and the name");
            prev = n;
        }
    }

    #[test]
    fn a_step_limit_stop_says_whether_coverage_was_still_growing() {
        let mut e = blob_emu(&[0x90]);
        let reason = "step limit reached (70000000 instructions) - possible loop or just incomplete coverage";
        assert!(e.coverage_note().is_none(), "one sample cannot say anything");
        e.cov_samples = vec![(10_000_000, 1_000), (20_000_000, 4_000), (30_000_000, 9_500)];
        let grew = e.coverage_note().unwrap();
        assert!(grew.contains("still growing"), "{grew}");
        assert!(grew.contains("8500 new instruction addresses in the last 20000000 steps"), "{grew}");
        let note = e.step_budget_note(reason).unwrap();
        assert!(note.contains("still growing"), "the judgement reaches the stop line: {note}");
        e.cov_samples = vec![(10_000_000, 9_500), (20_000_000, 9_500), (30_000_000, 9_500)];
        let stuck = e.coverage_note().unwrap();
        assert!(stuck.contains("stopped growing"), "{stuck}");
        assert!(stuck.contains("going round the 9500"), "{stuck}");
        assert!(e.step_budget_note("every handler in the chain was tried").is_none(), "only a step-limit stop carries the note");
    }

    #[test]
    fn a_run_that_ends_at_the_budget_samples_its_coverage() {
        let code = [0xFF, 0xC0, 0xEB, 0xFC];
        let mut e = blob_emu(&code);
        e.cov_every = 1_000;
        e.max_steps = 2_500;
        let r = e.run();
        assert!(r.stop_reason.contains("step limit reached"), "{}", r.stop_reason);
        assert!(r.stop_reason.contains("coverage stopped growing"), "a two-byte self-jump adds nothing: {}", r.stop_reason);
    }

    fn blob_emu(code: &[u8]) -> Emu {
        let mut mem = Memory::default();
        mem.map(0x140000000, 0x10000);
        mem.write_at_load(0x140001000, code).unwrap();
        mem.map(STACK_BASE, STACK_SIZE);
        mem.map(EXIT_SENTINEL, PAGE);
        let mut e = Emu {
            img_trace: Vec::new(),
            img_pages: Default::default(),
            mem,
            cpu: Cpu { rip: 0x140001000, fs_base: TEB_VA, ..Default::default() },
            img_base: 0x140000000,
            img_size: 0x10000000,
            apis: HashMap::new(),
            bits: 64,
            arg_seen: std::cell::Cell::new(0),
            extra_exports: Default::default(),
            next_stub: STUB_BASE,
            heap_next: HEAP_BASE,
            next_handle: 0x1000,
            no_entry: Vec::new(),
            entry_in_image_only: false,
            tls_slots: HashMap::new(),
            fls_slots: HashMap::new(),
            next_tls_index: 0,
            next_fls_index: 0,
            crit_counts: HashMap::new(),
            files: HashMap::new(),
            watchdog: crate::watchdog::Watchdog::new(),
            shape: Default::default(),
            watch_reg: None,
            call_stack: Vec::new(),
            call_leaks: Vec::new(),
            calls_tracked: 0,
            rets_compared: 0,
            returns_matched: 0,
            cleanups_above: 0,
            returns_elsewhere: 0,
            watch_stop: None,
            reg_src: [None; 16],
            reg_rip: [0; 16],
            prov_regs: [0; 16],
            watch_log: Vec::new(),
            steps: 0,
            max_steps: 100_000,
            oep_window: 0,
            last_heap_write: 0,
            step_ceiling: 500_000,
            exec_count_order: std::collections::VecDeque::new(),
            exec_counts_seen: 0,
            exec_cap: EXEC_CAP,
            exec_counts: HashMap::new(),
            cov_samples: Vec::new(),
            cov_every: COVERAGE_SAMPLE_STEPS,
            esp_lo: u64::MAX,
            esp_hi: 0,
            esp_out: None,
            same_rip_max: 0,
            same_rip_run: 0,
            report: EmuReport {
                anti_analysis: Vec::new(),
                anti_analysis_patched: true,
                stack_leaks: Vec::new(),
                stack_audit: String::new(),
                img_trace: Vec::new(),
                writes: 0,
                perm_faults: 0,
                perm_sites: Vec::new(),
                packer_shapes: Vec::new(),
                watch_hits: Vec::new(),
                watch_reads: Vec::new(),
                mz_hits: Vec::new(),
                mz_scan: Vec::new(),
                probe_hits: Vec::new(),
                watch_count: 0,
                reg_watch: Vec::new(),
                prov_chain: Vec::new(),
                                prov_origin: None,
                prov_truncated: false,
                prov_dropped: 0,
                prov_end: String::new(),
                watchdog: Vec::new(), watchdog_dropped: 0,
                stop_reason: String::new(), steps: 0, api_calls: vec![], files: vec![],
                registry: vec![], network: vec![], mutexes: vec![], processes: vec![],
                unpack_events: vec![], mem_events: vec![], unsupported: vec![], chains: vec![], summary: vec![], trace_capped: false, vector_skipped: 0, syscalls: vec![],
                seh: vec![], synthetic: vec![],
                fault_rip: None, fault_bytes: None, stop_slot: None, stop_stack: None, stack_write_high: None, stop_transfer: None, stop_stack_write: None, stop_stack_write_capped: false, write_log_capped: false, write_log_dropped: 0, exec_ring: None, exec_ring_dropped: 0, seh_dispatches: 0, returned_to_loader: false, initial_sp: 0, thread_frame: Vec::new(), frame_slots: Vec::new(), stop_class: None, exit_code: None, not_implemented: Vec::new(), transfers: Vec::new(), transfers_dropped: 0, wx_events: None, wx_dropped: 0, code_at: Vec::new(), exec_growth: Vec::new(), watched: None, data_refs: None, data_refs_dropped: 0, data_refs_became_code: 0, imports: Vec::new(),
                oep_own_section: None,
                handoff_return: None,
                api_stubs: Vec::new(),
                returned_after_oep: false,
                sec_exec: Vec::new(),
                distinct_exec: 0,
                esp_range: None,
                esp_off_stack: None,
                recent: Vec::new(),
                map_events: Vec::new(),
                ea_log: Vec::new(),
                write_log: Vec::new(),
                reg_last: Vec::new(),
                dump: None,
                alloc_dump: None,
                step_states: Vec::new(),
                disasm: Vec::new(),
            },
            executed_dirty: HashSet::new(),
            written_pages_seen: HashSet::new(),
            transfers_head: Vec::new(),
            transfers_tail: std::collections::VecDeque::new(),
            transfers_dropped: 0,
            wx_seen: HashSet::new(),
            wx_events: Vec::new(),
            wx_dropped: 0,
            watch_set: HashSet::new(),
            watch_counts: HashMap::new(),
            handles: HashMap::new(),
            crt_vars: HashMap::new(),
            fake_fs: fake_bait(),
            fake_env: fake_env(),
            stop: None,
            cancel: None,
            unpack_armed: false,
            oep_step: None,
            oep_va: None,
            handoff_return: None,
            last_write_step: 0,
            oep_precise: false,
            trace: false,
            trace_from: None,
            trace_identity: None,
            trace_at: None,
            trace_step: 0,
            trace_copy: false,
            trace_max: 256,
            step_log: false,
            step_states: Vec::new(),
            dump_spec: None,
            asm_spec: None,
            ring: Vec::new(),
            entry_span: None,
            oep_outside_entry: false,
            returned_after_oep: false,
            sec_ranges: Vec::new(),
            sec_code: Vec::new(),
            sec_steps: Vec::new(),
            sec_first: Vec::new(),
            exec_rips: HashSet::new(),
            exec_order: std::collections::VecDeque::new(),
            exec_rips_seen: 0,
            last_rip: 0,
            last_regs: [0; 8],
            spin_streak: 0,
            spin_max: 0,
            zero_api: None,
            synthetic_used: 0,
            seh_used: 0,
            veh_handlers: Vec::new(),
            veh_used: 0,
            veh_pending: false,
            defer_return: false,
            in_api: false,
            call_guest_depth: 0,
            guest_calls: Vec::new(),
            seh_last: None,
            seh_context: 0,
            seh_frame: 0,
            seh_fault_rip: 0,
            seh_tried: Vec::new(),
            oep_own_section: None,
            seh_handlers: Vec::new(),
            in_handler: false,
            seh_step: 0,
            handler_faults: 0,
            exec_ring: std::collections::VecDeque::new(),
            exec_ring_dropped: 0,
            exec_ring_cap: EXEC_RING_CAP,
            recent: std::collections::VecDeque::new(),
            ea_log: std::cell::RefCell::new(std::collections::VecDeque::new()),
            watch_reads: std::cell::RefCell::new(Vec::new()),
            probe: None,
            probe_hits: std::cell::RefCell::new(Vec::new()),
            reg_last: std::array::from_fn(|_| std::collections::VecDeque::new()),
            prev_regs: [0; 16],
            initterm_queue: Vec::new(),
            initterm_ret: 0,
            anti_analysis: true,
            aa_seen: HashSet::new(),
            aa_last_tsc: None,
            aa_last_qpc: None,
            aa_last_tick: None,
            reg_artifact: HashMap::new(),
        };
        e.report.anti_analysis_patched = true;
        e.write_aa_flags();
        e.cpu.regs[RSP] = STACK_TOP - 0x100;
        e.mem.write_at_load(e.cpu.regs[RSP], &EXIT_SENTINEL.to_le_bytes()).unwrap();
        e
    }

    #[test]
    #[test]
    fn a_self_jump_stops_instead_of_burning_the_budget() {
        let code = [0xEB, 0xFE];
        let mut e = blob_emu(&code);
        let r = e.run();
        assert!(r.stop_reason.contains("repeated"), "{}", r.stop_reason);
        assert!(r.steps < 1000, "{}", r.steps);
    }

    #[test]
    fn a_rotate_by_zero_still_advances() {
        let code = [0xB1, 0x00, 0xD2, 0xD0, 0xD2, 0xC0, 0xC3];
        let mut e = blob_emu(&code);
        let r = e.run();
        assert!(r.stop_reason.contains("returned from entry point"), "{}", r.stop_reason);
    }

    #[test]
    fn a_shift_by_zero_still_advances() {
        let code = [0xB1, 0x00, 0x0F, 0xA4, 0xC8, 0x00, 0xC3];
        let mut e = blob_emu(&code);
        let r = e.run();
        assert!(r.stop_reason.contains("returned from entry point"), "{}", r.stop_reason);
    }

    #[test]
    fn a_32_bit_multiply_keeps_the_high_half() {
        let code = [
            0xB8, 0x00, 0x00, 0x01, 0x00, 0xB9, 0x00, 0x00, 0x02, 0x00, 0xF7, 0xE1, 0x83, 0xFA, 0x02,
            0x75, 0x01, 0xC3, 0x0F, 0x0B,
        ];
        let mut e = blob_emu(&code);
        let r = e.run();
        assert!(r.stop_reason.contains("returned from entry point"), "{}", r.stop_reason);
    }

    #[test]
    fn a_direct_syscall_stops_with_an_honest_reason() {
        let code = [0x48, 0xC7, 0xC0, 0x3A, 0x00, 0x00, 0x00, 0x0F, 0x05, 0xC3];
        let mut e = blob_emu(&code);
        let r = e.run();
        assert!(r.stop_reason.contains("direct syscall"), "{}", r.stop_reason);
        assert!(r.stop_reason.contains("kernel-level tracing"), "{}", r.stop_reason);
        assert_eq!(r.syscalls.len(), 1, "{:?}", r.syscalls);
    }

    #[test]
    fn string_moves_follow_the_direction_flag() {
        // std; rep movsb with rcx=2 copies downward from rsi to rdi
        let code: &[u8] = &[
            0xFD, // std
            0xF3, 0xA4, // rep movsb
            0xFC, // cld
            0xC3, // ret
        ];
        let mut e = blob_emu(code);
        e.mem.map(0x140002000, 0x2000);
        e.mem.write_at_load(0x140002000, &[0xAA, 0xBB]).unwrap();
        e.mem.write_at_load(0x140003000, &[0, 0]).unwrap();
        e.cpu.regs[RSI] = 0x140002001;
        e.cpu.regs[RDI] = 0x140003001;
        e.cpu.regs[RCX] = 2;
        e.step();
        e.step();
        let d = e.mem.read(0x140003000, 2).unwrap();
        assert_eq!(d, vec![0xAA, 0xBB], "downward copy must fill 0x140003000 with AA BB");
        assert_eq!(e.cpu.regs[RSI], 0x140001FFF, "rsi must move down");
        assert_eq!(e.cpu.regs[RDI], 0x140002FFF, "rdi must move down");
    }

    fn run32(code: &[u8], steps: usize) -> Emu {
        let mut e = blob_emu32(code);
        for _ in 0..steps {
            if e.stop.is_some() || e.cpu.rip == EXIT_SENTINEL {
                break;
            }
            e.step();
        }
        e
    }

    #[test]
    fn a_handler_that_declines_unlinks_its_frame_from_the_chain() {
        // A 32-bit handler returns 1 (CONTINUE_SEARCH): the frame it was called for
        // is unwound, so fs:[0] must become that frame's prev. Leaving the chain
        // pointing at a frame that has already been unwound is the second way to
        // reach a null, which is what the petite stub hit.
        let mut e = blob_emu32(&[0xC7, 0x05, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00]); // mov dword [0],1
        e.mem.map(TEB_VA, PAGE * 4);
        e.cpu.fs_base = TEB_VA;
        let frame = 0x1400_3000u64;
        let handler = 0x1400_4000u64;
        e.mem.map(frame, PAGE);
        e.mem.map(handler, PAGE);
        e.mem.write_at_load(frame, &0xFFFF_FFFFu32.to_le_bytes()).unwrap(); // prev: end of chain
        e.mem.write_at_load(frame + 4, &(handler as u32).to_le_bytes()).unwrap();
        e.mem.write_at_load(handler, &[0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3]).unwrap(); // mov eax,1; ret -> CONTINUE_SEARCH
        e.mem.write_at_load(TEB_VA, &(frame as u32).to_le_bytes()).unwrap();
        for _ in 0..60 {
            if e.stop.is_some() || e.cpu.rip == EXIT_SENTINEL {
                break;
            }
            e.step();
        }
        let head = e.mem.read_int(TEB_VA, 4).unwrap();
        assert_eq!(head, 0xFFFF_FFFF, "a handler that declines must leave fs:[0] at the frame's prev");
    }

    #[test]
    fn a_vectored_handler_can_resume_after_an_unmapped_write() {
        let mut e = blob_emu(&[0x48, 0xC7, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x48, 0x89, 0x30, 0xC3]);
        e.mem.map(VEH_RETURN, PAGE);
        e.cpu.regs[RSP] = STACK_TOP - 0x100;
        e.mem.write_at_load(e.cpu.regs[RSP], &EXIT_SENTINEL.to_le_bytes()).unwrap();
        e.veh_handlers.push(0x140002000);
        let handler: &[u8] = &[
            0x48, 0x8B, 0x49, 0x08, 0x48, 0xB8, 0x00, 0x30, 0x00, 0x40, 0x01, 0x00, 0x00, 0x00, 0x48, 0x89, 0x81,
            0xF8, 0x00, 0x00, 0x00, 0xB8, 0xFF, 0xFF, 0xFF, 0xFF, 0xC3,
        ];
        e.mem.map(0x140002000, PAGE);
        e.mem.write_at_load(0x140002000, handler).unwrap();
        e.mem.map(0x140003000, PAGE);
        e.mem.write_at_load(0x140003000, &[0xC3]).unwrap();
        let r = e.run();
        assert!(
            r.seh.iter().any(|s| s.contains("vectored exception handler")),
            "{:?}",
            r.seh
        );
        assert_eq!(r.stop_reason, "returned from entry point (clean exit)", "{:?}", r.seh);
    }

    #[test]
    fn a_vectored_handler_can_resume_after_execution_reaches_unmapped_memory() {
        let mut e = blob_emu(&[0x31, 0xC0, 0xFF, 0xE0]);
        e.mem.map(VEH_RETURN, PAGE);
        e.cpu.regs[RSP] = STACK_TOP - 0x100;
        e.mem.write_at_load(e.cpu.regs[RSP], &EXIT_SENTINEL.to_le_bytes()).unwrap();
        e.veh_handlers.push(0x140002000);
        let handler: &[u8] = &[
            0x48, 0x8B, 0x49, 0x08, 0x48, 0xB8, 0x00, 0x30, 0x00, 0x40, 0x01, 0x00, 0x00, 0x00, 0x48, 0x89, 0x81,
            0xF8, 0x00, 0x00, 0x00, 0xB8, 0xFF, 0xFF, 0xFF, 0xFF, 0xC3,
        ];
        e.mem.map(0x140002000, PAGE);
        e.mem.write_at_load(0x140002000, handler).unwrap();
        e.mem.map(0x140003000, PAGE);
        e.mem.write_at_load(0x140003000, &[0xC3]).unwrap();
        let r = e.run();
        assert!(
            r.seh.iter().any(|s| s.contains("vectored exception handler")),
            "{:?}",
            r.seh
        );
        assert_eq!(r.stop_reason, "returned from entry point (clean exit)", "{:?}", r.seh);
    }

    #[test]
    fn div_and_idiv_split_a_sixteen_bit_dividend_into_ah_and_al() {
        let e = run32(&[0xB8, 0x07, 0x00, 0x00, 0x00, 0xBB, 0x03, 0x00, 0x00, 0x00, 0xF6, 0xF3, 0xC3], 3);
        assert_eq!(e.cpu.regs[RAX] & 0xFFFF, 0x0102, "7 / 3 leaves quotient 2 in al and remainder 1 in ah");
        let e = run32(&[0xB8, 0xF9, 0xFF, 0x00, 0x00, 0xBB, 0x03, 0x00, 0x00, 0x00, 0xF6, 0xFB, 0xC3], 3);
        assert_eq!(e.cpu.regs[RAX] & 0xFFFF, 0xFFFE, "-7 idiv 3 leaves quotient -2 in al and remainder -1 in ah");
    }

    #[test]
    fn trace_at_keeps_the_most_recent_executions_of_one_address() {
        let mut e = blob_emu32(&[0x90, 0xEB, 0xFD]);
        e = e.with_trace(true, None).with_trace_at(Some(0x0040_1000));
        for _ in 0..600 {
            e.step();
            e.steps += 1;
        }
        assert_eq!(e.ring.len(), 256, "the ring keeps its window, not the first hits");
        assert!(e.ring.iter().all(|(rip, _, _, _)| *rip == 0x0040_1000), "only the requested address is recorded");
    }

    #[test]
    fn adc_and_sbb_carry_across_the_operand_width() {
        let e = run32(&[0xB8, 0xFF, 0xFF, 0xFF, 0xFF, 0x83, 0xC0, 0x01, 0x83, 0xD0, 0x00, 0xC3], 3);
        assert_eq!(e.cpu.regs[RAX] & 0xFFFF_FFFF, 1, "adc eax,0 after a carry adds one");
        assert!(!e.cpu.cf, "the carry must not survive a result that fits");
        let e = run32(&[0x66, 0xB8, 0xFF, 0xFF, 0x66, 0x83, 0xC0, 0x01, 0x66, 0x83, 0xD0, 0x00, 0xC3], 3);
        assert_eq!(e.cpu.regs[RAX] & 0xFFFF, 1, "adc ax,0 after a carry adds one");
        let e = run32(&[0x31, 0xC0, 0x83, 0xE8, 0x01, 0x83, 0xD8, 0x00, 0xC3], 3);
        assert_eq!(e.cpu.regs[RAX] & 0xFFFF_FFFF, 0xFFFF_FFFE, "sbb eax,0 after a borrow subtracts one");
        assert!(!e.cpu.cf, "the borrow must not survive a result that fits");
    }

    #[test]
    fn a_shift_count_past_the_operand_width_empties_the_operand() {
        let e = run32(&[0x66, 0xB8, 0x7F, 0x8A, 0x66, 0xC1, 0xE0, 0x14, 0xC3], 2);
        assert_eq!(e.cpu.regs[RAX] & 0xFFFF, 0, "shl ax by 20 shifts every bit out");
        let e = run32(&[0x66, 0xB8, 0x7F, 0x8A, 0x66, 0xC1, 0xE0, 0x2F, 0xC3], 2);
        assert_eq!(e.cpu.regs[RAX] & 0xFFFF, 0x8000, "a count of 0x2f is masked to 0x0f for a 16-bit operand");
        let e = run32(&[0x66, 0xB8, 0xFF, 0xFF, 0x66, 0xC1, 0xE8, 0x10, 0xC3], 2);
        assert_eq!(e.cpu.regs[RAX] & 0xFFFF, 0, "shr ax by 16 empties the operand");
        let e = run32(&[0x66, 0xB8, 0x00, 0x80, 0x66, 0xC1, 0xF8, 0x14, 0xC3], 2);
        assert_eq!(e.cpu.regs[RAX] & 0xFFFF, 0xFFFF, "sar ax by 20 fills with the sign");
        let e = run32(&[0xB0, 0x81, 0xC0, 0xC0, 0x09, 0xC3], 2);
        assert_eq!(e.cpu.regs[RAX] & 0xFF, 0x03, "rol al by 9 rotates by one bit");
    }

    #[test]
    fn a_64_bit_rotate_through_carry_does_not_overflow_and_takes_the_top_bit_into_cf() {
        // rcl rax,1 with CF clear. A 64-bit operand spans 65 positions through CF,
        // which does not fit a u64: this used to panic in debug and would have
        // produced a wrong value in release.
        let mut e = blob_emu(&[0x48, 0xD1, 0xD0]);
        e.cpu.regs[RAX] = 0x8000_0000_0000_0001;
        e.cpu.cf = false;
        e.step();
        assert_eq!(e.cpu.regs[RAX], 0x0000_0000_0000_0002, "the carry must come in at the bottom");
        assert!(e.cpu.cf, "the bit rotated out of the top must land in CF");
    }

    #[test]
    fn a_64_bit_rotate_right_through_carry_puts_cf_in_the_top_bit() {
        // rcr rax,1 with CF set: CF becomes bit 63 and bit 0 leaves into CF.
        let mut e = blob_emu(&[0x48, 0xD1, 0xD8]);
        e.cpu.regs[RAX] = 1;
        e.cpu.cf = true;
        e.step();
        assert_eq!(e.cpu.regs[RAX], 0x8000_0000_0000_0000, "CF must come in at the top");
        assert!(e.cpu.cf, "bit 0 must rotate out into CF");
    }

    #[test]
    fn a_rotate_count_is_masked_before_it_is_reduced_mod_width_plus_one() {
        // rcl eax,32 is a count of zero on a 32-bit operand, because the count is
        // masked to five bits first; reducing before masking made it rotate by 32.
        let mut e = blob_emu(&[0xC1, 0xD0, 0x20]);
        e.cpu.regs[RAX] = 0x1234_5678;
        e.cpu.cf = false;
        e.step();
        assert_eq!(e.cpu.regs[RAX], 0x1234_5678, "a count of 32 must be a count of 0 here");
        // rcl eax,33 is a count of one.
        let mut e = blob_emu(&[0xC1, 0xD0, 0x21]);
        e.cpu.regs[RAX] = 0x8000_0001;
        e.cpu.cf = false;
        e.step();
        assert_eq!(e.cpu.regs[RAX], 0x0000_0002, "a count of 33 must rotate by one: the top bit goes into CF and the rest shifts up");
        assert!(e.cpu.cf, "the top bit must rotate into CF");
    }

    #[test]
    fn a_rotate_through_carry_leaves_szp_alone() {
        let mut e = blob_emu(&[0x48, 0xD1, 0xD0]);
        e.cpu.regs[RAX] = 0x8000_0000_0000_0000;
        e.cpu.cf = false;
        e.cpu.zf = true;
        e.cpu.sf = true;
        e.cpu.pf = true;
        e.step();
        assert_eq!(e.cpu.regs[RAX], 0, "the top bit rotates into CF and leaves zero behind");
        assert!(e.cpu.zf && e.cpu.sf && e.cpu.pf, "RCL writes CF and OF only; SF, ZF and PF keep their values");
    }

    #[test]
    fn a_rotate_leaves_the_sign_zero_and_parity_flags_alone() {
        let e = run32(&[0xB8, 0x00, 0x00, 0x00, 0x80, 0x09, 0xC0, 0xD1, 0xC0, 0xC3], 3);
        assert_eq!(e.cpu.regs[RAX] & 0xFFFF_FFFF, 1, "rol eax by one turns the top bit into the low bit");
        assert!(e.cpu.sf, "rol must not clear a sign flag it did not set");
        assert!(!e.cpu.zf, "rol must not set a zero flag it did not earn");
        assert!(e.cpu.pf, "rol must leave the parity flag the way the or left it");
        assert!(e.cpu.cf, "rol puts the bit it rotated out into the carry");
    }

    #[test]
    fn a_bit_index_on_a_narrow_operand_is_taken_modulo_that_operand() {
        let e = run32(&[0x66, 0xB8, 0x22, 0x14, 0xBE, 0x0F, 0x00, 0x00, 0x00, 0x66, 0x0F, 0xAB, 0xF0, 0xC3], 3);
        assert_eq!(e.cpu.regs[RAX] & 0xFFFF, 0x9422, "bts ax,si with si=15 sets bit 15 of the 16-bit operand");
    }

    #[test]
    fn arithmetic_flags_match_real_x86() {
        let e = run32(&[0xB8, 0, 0, 0, 0x80, 0xD1, 0xE0, 0xC3], 2);
        assert_eq!(e.cpu.regs[RAX] & 0xFFFF_FFFF, 0, "shl by 1 must shift the high bit out");
        assert!(e.cpu.cf, "shl by 1 must set cf from the bit shifted out");

        let e = run32(&[0xF9, 0xB8, 0, 0, 0, 0, 0x83, 0xD0, 0x00, 0xC3], 3);
        assert_eq!(e.cpu.regs[RAX] & 0xFFFF_FFFF, 1, "adc must add the carry in");
        assert!(!e.cpu.cf, "adc 0+0+1 must clear cf");

        let e = run32(&[0xF9, 0xB8, 0, 0, 0, 0, 0x83, 0xD8, 0x00, 0xC3], 3);
        assert_eq!(e.cpu.regs[RAX] & 0xFFFF_FFFF, 0xFFFF_FFFF, "sbb must subtract the borrow");
        assert!(e.cpu.cf, "sbb 0-0-1 must set cf");

        let e = run32(&[0xB0, 0x7F, 0x04, 0x01, 0xC3], 2);
        assert_eq!(e.cpu.regs[RAX] & 0xFF, 0x80, "add al,1 must wrap to 0x80");
        assert!(e.cpu.of, "add 0x7f+1 must set of");
        assert!(e.cpu.sf, "add 0x7f+1 must set sf");
    }

    #[test]
    fn carry_users_agree_with_real_x86_at_the_boundaries() {
        let e = run32(&[0xB8, 0x00, 0x01, 0x00, 0x00, 0xF6, 0xD8, 0xC3], 2);
        assert_eq!(e.cpu.regs[RAX] & 0xFF, 0x00, "neg al must work on the 8-bit operand");
        assert!(!e.cpu.cf, "neg on a zero byte must clear cf even when the upper bytes of eax are set");

        let e = run32(&[0xB0, 0x01, 0xF6, 0xD8, 0xC3], 2);
        assert_eq!(e.cpu.regs[RAX] & 0xFF, 0xFF, "neg al of 1 must give 0xff");
        assert!(e.cpu.cf, "neg of a non-zero operand must set cf");

        let e = run32(&[0xB0, 0x80, 0xF6, 0xD8, 0xC3], 2);
        assert!(e.cpu.of, "neg of 0x80 must set of");

        let e = run32(&[0xF9, 0xB0, 0x80, 0xD0, 0xD0, 0xC3], 3);
        assert_eq!(e.cpu.regs[RAX] & 0xFF, 0x01, "rcl al,1 through the carry must bring the old carry in");
        assert!(e.cpu.cf, "rcl al,1 must move bit 7 into cf");

        let e = run32(&[0xF9, 0xB8, 0x00, 0x00, 0x00, 0x80, 0xD1, 0xD0, 0xC3], 3);
        assert_eq!(e.cpu.regs[RAX] & 0xFFFF_FFFF, 1, "rcl eax,1 must rotate through the carry");
        assert!(e.cpu.cf, "rcl eax,1 must move bit 31 into cf");

        let e = run32(&[0xB8, 0x00, 0x00, 0x00, 0x80, 0xBA, 0x00, 0x00, 0x00, 0x80, 0x0F, 0xA4, 0xD0, 0x01, 0xC3], 3);
        assert_eq!(e.cpu.regs[RAX] & 0xFFFF_FFFF, 1, "shld eax,edx,1 must shift the top bit of edx in");
        assert!(e.cpu.cf, "shld must set cf from the last bit shifted out");

        let e = run32(&[0xB0, 0x7F, 0x3C, 0x80, 0xC3], 2);
        assert!(e.cpu.cf, "cmp 0x7f,0x80 must borrow");
        assert!(e.cpu.sf, "cmp 0x7f,0x80 must be negative");
        let e = run32(&[0xB0, 0xFF, 0x3C, 0x01, 0xC3], 2);
        assert!(!e.cpu.cf, "cmp 0xff,1 must not borrow");
        assert!(e.cpu.sf, "cmp 0xff,1 must be negative");
        let e = run32(&[0xB8, 0x00, 0x00, 0x00, 0x80, 0x3D, 0x01, 0x00, 0x00, 0x00, 0xC3], 2);
        assert!(!e.cpu.cf, "cmp 0x80000000,1 must not borrow");
        assert!(!e.cpu.sf, "cmp 0x80000000,1 leaves 0x7fffffff, sf clear");
        assert!(e.cpu.of, "cmp 0x80000000,1 must set of");

        let e = run32(&[0x66, 0xB8, 0xFF, 0x7F, 0x66, 0x3D, 0x00, 0x80, 0xC3], 2);
        assert!(e.cpu.cf, "cmp 0x7fff,0x8000 must borrow");
        assert!(e.cpu.of, "cmp 0x7fff,0x8000 must set of");
        assert!(e.cpu.sf, "cmp 0x7fff,0x8000 leaves 0xffff, sf set");

        let e = run32(&[0xF9, 0xB8, 0x01, 0x00, 0x00, 0x00, 0xD1, 0xD8, 0xC3], 3);
        assert_eq!(e.cpu.regs[RAX] & 0xFFFF_FFFF, 0x8000_0000, "rcr eax,1 must bring the carry into bit 31");
        assert!(e.cpu.cf, "rcr eax,1 must move bit 0 into cf");

        let e = run32(&[0xB8, 0x01, 0x00, 0x00, 0x00, 0xBA, 0x01, 0x00, 0x00, 0x00, 0x0F, 0xAC, 0xD0, 0x01, 0xC3], 3);
        assert_eq!(e.cpu.regs[RAX] & 0xFFFF_FFFF, 0x8000_0000, "shrd eax,edx,1 must shift the low bit of edx in at the top");
        assert!(e.cpu.cf, "shrd must set cf from the last bit shifted out");
    }

    #[test]
    fn narrow_and_multi_bit_rotates_and_double_shifts_match_x86() {
        let e = run32(&[0xF9, 0xB0, 0x81, 0xC0, 0xD0, 0x03, 0xC3], 3);
        assert_eq!(e.cpu.regs[RAX] & 0xFF, 0x0E, "rcl al,3 with cf set on 0x81 rotates nine bits");
        assert!(!e.cpu.cf, "rcl al,3 on 0x81 with cf set ends with cf clear");

        let e = run32(&[0xF9, 0xB0, 0x81, 0xC0, 0xD8, 0x03, 0xC3], 3);
        assert_eq!(e.cpu.regs[RAX] & 0xFF, 0x70, "rcr al,3 with cf set on 0x81 rotates nine bits");
        assert!(!e.cpu.cf, "rcr al,3 on 0x81 with cf set ends with cf clear");

        let e = run32(&[0x66, 0xB8, 0x00, 0x80, 0xF8, 0x66, 0xD1, 0xD0, 0xC3], 3);
        assert_eq!(e.cpu.regs[RAX] & 0xFFFF, 0, "rcl ax,1 on 0x8000 with cf clear gives zero");
        assert!(e.cpu.cf, "rcl ax,1 moves bit 15 into cf");

        let e = run32(&[0x66, 0xB8, 0x34, 0x12, 0x66, 0xBA, 0xCD, 0xAB, 0x66, 0x0F, 0xA4, 0xD0, 0x04, 0xC3], 3);
        assert_eq!(e.cpu.regs[RAX] & 0xFFFF, 0x234A, "shld ax,dx,4 brings the top nibble of dx in");
        assert!(e.cpu.cf, "shld ax,dx,4 leaves bit 12 of ax in cf");

        let e = run32(&[0xB8, 0x78, 0x56, 0x34, 0x12, 0xBA, 0x0F, 0x00, 0x00, 0x00, 0x0F, 0xAC, 0xD0, 0x04, 0xC3], 3);
        assert_eq!(e.cpu.regs[RAX] & 0xFFFF_FFFF, 0xF123_4567, "shrd eax,edx,4 brings the low nibble of edx in at the top");
        assert!(e.cpu.cf, "shrd eax,edx,4 leaves bit 3 of eax in cf");

        let e = run32(&[0xF9, 0xB8, 0x05, 0x00, 0x00, 0x00, 0xBA, 0x07, 0x00, 0x00, 0x00, 0x0F, 0xA4, 0xD0, 0x00, 0xC3], 4);
        assert_eq!(e.cpu.regs[RAX] & 0xFFFF_FFFF, 5, "shld by zero leaves the destination alone");
        assert!(e.cpu.cf, "shld by zero leaves cf alone");
    }

    #[test]
    fn adc_and_sbb_keep_the_carry_when_the_operand_wraps() {
        let e = run32(&[0xF9, 0xB2, 0xFF, 0x12, 0xD2, 0xC3], 3);
        assert_eq!(e.cpu.regs[RDX] & 0xFF, 0xFF, "adc dl,dl on 0xff with cf must leave 0xff");
        assert!(e.cpu.cf, "adc 0xff+0xff+1 must set cf: the carry in makes the sum overflow");

        let e = run32(&[0xF9, 0xB2, 0x00, 0x1A, 0xFF, 0xC3], 3);
        assert_eq!(e.cpu.regs[RDX] & 0xFF, 0x00, "sbb dl,0xff with cf must leave 0x00");
        assert!(e.cpu.cf, "sbb 0-0xff-1 must set cf: the borrow in makes the difference negative");
    }

    #[test]
    fn eight_bit_flags_ignore_the_upper_bytes() {
        let e = run32(&[0xBA, 0x80, 0x00, 0x34, 0x12, 0x02, 0xD2, 0xC3], 2);
        assert_eq!(e.cpu.regs[RDX] & 0xFF, 0, "add dl,dl must drop the high bit of dl");
        assert_eq!(e.cpu.regs[RDX] & 0xFFFF_FF00, 0x1234_0000, "add dl,dl must leave the upper bytes of edx alone");
        assert!(e.cpu.cf, "add dl,dl must set cf from bit 7");
        assert!(e.cpu.zf, "add dl,dl on 0x80 must set zf from the 8-bit result, not from edx");

        let e = run32(&[0xBA, 0xFF, 0x00, 0x34, 0x12, 0xB2, 0x40, 0xF9, 0x12, 0xD2, 0xC3], 4);
        assert_eq!(e.cpu.regs[RDX] & 0xFF, 0x81, "adc dl,dl must shift the carry in");
        assert!(!e.cpu.cf, "adc dl,dl on 0x40 with cf must not carry out");
        assert!(!e.cpu.zf, "adc dl,dl on 0x40 with cf must leave a non-zero dl");

        let e = run32(&[0xF9, 0xB9, 0x05, 0, 0, 0, 0x41, 0xC3], 3);
        assert_eq!(e.cpu.regs[RCX] & 0xFFFF_FFFF, 6, "inc ecx must add one");
        assert!(e.cpu.cf, "inc must not touch cf");
    }

    #[test]
    fn string_and_stack_calls_match_real_x86() {
        let mut code = vec![
            0xB8, 0x20, 0x10, 0x40, 0x00, 0x50, 0xFF, 0x14, 0x24, 0xC3,
        ];
        code.resize(0x20, 0x90);
        code.extend_from_slice(&[0xBB, 0x07, 0x00, 0x00, 0x00, 0xC3]);
        let e = run32(&code, 6);
        assert_eq!(e.cpu.regs[RBX] & 0xFFFF_FFFF, 7, "call [esp] must read the target before pushing the return address");

        let mut code = vec![
            0xBE, 0x30, 0x10, 0x40, 0x00, 0xB8, 0x78, 0x56, 0x34, 0x12, 0xAC, 0xC3,
        ];
        code.resize(0x30, 0x90);
        code.extend_from_slice(&[0x9C]);
        let e = run32(&code, 3);
        assert_eq!(e.cpu.regs[RAX] & 0xFFFF_FFFF, 0x1234_569C, "lodsb must replace al and keep the upper bytes of eax");
        assert_eq!(e.cpu.regs[RSI] & 0xFFFF_FFFF, 0x0040_1031, "lodsb must advance esi by one");
    }

    #[test]
    fn a_pointer_codec_round_trips_in_the_width_the_process_has() {
        for p in [0u64, 0x401000, 0xFFFF_FFFF] {
            let e = encode_pointer(p, 32);
            assert!(e <= 0xFFFF_FFFF, "a 32-bit process cannot hold {e:#x}");
            assert_eq!(decode_pointer(e, 32), p, "32-bit decode must undo encode for {p:#x}");
            assert_eq!(encode_pointer(decode_pointer(p, 32), 32), p, "32-bit encode must undo decode for {p:#x}");
        }
        for p in [0u64, 1, 0x401000, 0xFFFF_FFFF, 0x1400_102e8, 0x5afa_1668_0000, u64::MAX] {
            assert_eq!(decode_pointer(encode_pointer(p, 64), 64), p, "64-bit decode must undo encode for {p:#x}");
            assert_eq!(encode_pointer(decode_pointer(p, 64), 64), p, "64-bit encode must undo decode for {p:#x}");
        }
        for bits in [32, 64] {
            assert_eq!(encode_pointer(0, bits), 0, "null encodes to null at {bits} bits");
            assert_eq!(decode_pointer(0, bits), 0, "null decodes to null at {bits} bits");
        }
    }

    #[test]
    fn decoding_a_pointer_the_program_encoded_gives_back_a_real_address() {
        // 0x5afa16680000 is what t64.exe had in memory at 0x1400170f0; the CRT
        // encoded a real pointer, stored it, and decoded it later. Decoding must
        // land back in the image or the fake heap, never in a fabricated range:
        // the shared transform returned 0xb5f189700000000 here and the program
        // used it as a buffer end.
        let decoded = decode_pointer(0x5afa_1668_0000, 64);
        let in_image = (0x1400_0000..0x1400_20000).contains(&decoded);
        let in_heap = (0x500_0000..0x600_0000).contains(&decoded);
        assert!(in_image || in_heap, "decoded pointer {decoded:#x} is not an address the program could have encoded");
        assert_ne!(decoded, encode_pointer(0x5afa_1668_0000, 64), "decode must not be the encode transform again");
    }

    #[test]
    fn loop_and_salc_follow_the_real_rules() {
        // mov ecx,3; loop_target: inc eax; loop loop_target; salc; ret
        let code: &[u8] = &[
            0xB9, 0x03, 0x00, 0x00, 0x00, // mov ecx, 3
            0x40, // inc eax
            0xE2, 0xFD, // loop -3 (back to inc eax)
            0x6A, 0x01, // push 1
            0x58, // pop eax -> al = 1
            0x3C, 0x02, // cmp al, 2 -> cf = 1
            0xD6, // salc -> al = 0xFF
            0xC3, // ret
        ];
        let mut e = blob_emu32(code);
        for _ in 0..12 {
            e.step();
            if e.cpu.rip == EXIT_SENTINEL {
                break;
            }
        }
        assert_eq!(e.cpu.regs[RCX] & 0xFFFF_FFFF, 0, "loop must count ecx down to zero");
        assert_eq!(e.cpu.regs[RAX] & 0xFF, 0xFF, "salc must set al from the carry flag");
    }

    fn blob_emu32(code: &[u8]) -> Emu {
        let mut mem = Memory::default();
        mem.map(0x0040_0000, 0x1_0000);
        mem.write_at_load(0x0040_1000, code).unwrap();
        mem.map(STACK_BASE, STACK_SIZE);
        mem.map(TEB_VA, PAGE * 4);
        mem.map(EXIT_SENTINEL, PAGE);
        let mut e = blob_emu(code);
        e.bits = 32;
        e.mem = mem;
        e.cpu.rip = 0x0040_1000;
        e.cpu.fs_base = TEB_VA;
        e.cpu.regs[RSP] = STACK_TOP - 0x1000;
        e
    }


    #[test]
    fn an_execution_target_outside_the_image_sections_is_not_an_entry_candidate() {
        let mut e = blob_emu32(&[0xC3]);
        e.sec_ranges = vec![(".text".to_string(), 0x0040_1000, 0x0040_2000)];
        assert!(e.rip_in_image(0x0040_1500), "code inside the image's own section is a candidate");
        assert!(!e.rip_in_image(0x0500_0980), "code the stub allocated is not, however it got there");
    }

    #[test]
    fn a_32_bit_fault_is_dispatched_to_the_stub_handler_and_resumes_at_the_patched_eip() {
        let mut code: Vec<u8> = vec![
            0x68, 0x00, 0x11, 0x40, 0x00, // push 0x401100
            0x64, 0xFF, 0x35, 0x00, 0x00, 0x00, 0x00, // push dword [fs:0]
            0x64, 0x89, 0x25, 0x00, 0x00, 0x00, 0x00, // mov [fs:0], esp
            0x33, 0xC0, // xor eax, eax
            0x89, 0x08, // mov [eax], ecx
        ];
        code.resize(0x100, 0x90);
        code.extend_from_slice(&[
            0x8B, 0x44, 0x24, 0x0C, // mov eax, [esp+0xc] (context)
            0xC7, 0x80, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x12, 0x40, 0x00, // mov dword [eax+0xb8], 0x401200
            0xB8, 0xFF, 0xFF, 0xFF, 0xFF, // mov eax, -1 (CONTINUE_EXECUTION)
            0xC3, // ret
        ]);
        code.resize(0x200, 0x90);
        code.extend_from_slice(&[
            0xB8, 0x34, 0x12, 0x00, 0x00, // mov eax, 0x1234
            0x68, 0x00, 0x00, 0xAD, 0xDE, // push EXIT_SENTINEL
            0xC3, // ret
        ]);
        let mut e = blob_emu32(&code);
        let r = e.run();
        assert!(r.seh.iter().any(|l| l.contains("the SEH chain at the stop")), "{:?}", r.seh);
        assert!(r.seh.iter().any(|l| l.contains("handed to the handler at 0x401100")), "{:?}", r.seh);
        assert!(r.seh.iter().any(|l| l.contains("CONTINUE_EXECUTION")), "{:?}", r.seh);
        assert!(r.stop_reason.contains("returned from entry point"), "{}", r.stop_reason);
    }

    #[test]
    fn a_write_to_a_read_only_page_faults_into_the_handler_and_the_run_continues() {
        let mut code: Vec<u8> = vec![
            0x68, 0x00, 0x11, 0x40, 0x00, // push 0x401100
            0x64, 0xFF, 0x35, 0x00, 0x00, 0x00, 0x00, // push dword [fs:0]
            0x64, 0x89, 0x25, 0x00, 0x00, 0x00, 0x00, // mov [fs:0], esp
            0xC7, 0x05, 0x00, 0x20, 0x40, 0x00, 0x01, 0x00, 0x00, 0x00, // mov dword [0x402000], 1
        ];
        code.resize(0x100, 0x90);
        code.extend_from_slice(&[
            0x8B, 0x44, 0x24, 0x0C, // mov eax, [esp+0xc] (context)
            0xC7, 0x80, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x12, 0x40, 0x00, // mov dword [eax+0xb8], 0x401200
            0xB8, 0xFF, 0xFF, 0xFF, 0xFF, // mov eax, -1 (CONTINUE_EXECUTION)
            0xC3, // ret
        ]);
        code.resize(0x200, 0x90);
        code.extend_from_slice(&[
            0xC7, 0x05, 0x00, 0x30, 0x40, 0x00, 0x34, 0x12, 0x00, 0x00, // mov dword [0x403000], 0x1234
            0x68, 0x00, 0x00, 0xAD, 0xDE, // push EXIT_SENTINEL
            0xC3, // ret
        ]);
        let mut e = blob_emu32(&code);
        e.mem.set_prot(0x0040_2000, PAGE, P_READ);
        let r = e.run();
        assert_eq!(r.perm_faults, 1, "one write the page flags forbid: {:?}", r.perm_sites);
        assert!(r.seh.iter().any(|l| l.contains("the SEH chain at the stop")), "{:?}", r.seh);
        assert!(r.seh.iter().any(|l| l.contains("handed to the handler at 0x401100")), "{:?}", r.seh);
        assert!(r.stop_reason.contains("returned from entry point"), "{}", r.stop_reason);
        assert!(r.write_log.iter().any(|(rip, va, v, _)| *rip == 0x0040_1200 && *va == 0x0040_3000 && *v == 0x1234), "the handler's continuation must run: {:?}", r.write_log.iter().take(4).collect::<Vec<_>>());
    }

    #[test]
    fn a_write_to_a_writable_page_does_not_fault() {
        let code: &[u8] = &[
            0xC7, 0x05, 0x00, 0x30, 0x40, 0x00, 0x34, 0x12, 0x00, 0x00,
            0x68, 0x00, 0x00, 0xAD, 0xDE,
            0xC3,
        ];
        let mut e = blob_emu32(code);
        e.mem.set_prot(0x0040_3000, PAGE, P_READ | P_WRITE);
        let r = e.run();
        assert_eq!(r.perm_faults, 0, "{:?}", r.perm_sites);
        assert!(r.stop_reason.contains("returned from entry point"), "{}", r.stop_reason);
    }

    #[test]
    fn soft_mode_counts_a_write_that_would_fault_and_keeps_going() {
        let code: &[u8] = &[
            0xC7, 0x05, 0x00, 0x20, 0x40, 0x00, 0x01, 0x00, 0x00, 0x00,
            0x68, 0x00, 0x00, 0xAD, 0xDE,
            0xC3,
        ];
        let mut e = blob_emu32(code);
        e.mem.enforce = false;
        e.mem.set_prot(0x0040_2000, PAGE, P_READ);
        let r = e.run();
        assert_eq!(r.perm_faults, 1, "the write is counted, not refused");
        assert!(r.perm_sites[0].2.contains("read-only"), "{:?}", r.perm_sites);
        assert!(r.stop_reason.contains("returned from entry point"), "{}", r.stop_reason);
    }

    #[test]
    fn windows_protections_map_onto_the_three_flags() {
        assert_eq!(prot_from_win(0x02), P_READ);
        assert_eq!(prot_from_win(0x04), P_READ | P_WRITE);
        assert_eq!(prot_from_win(0x20), P_READ | P_EXEC);
        assert_eq!(prot_from_win(0x40), P_READ | P_WRITE | P_EXEC);
        assert_eq!(prot_from_win(0x01), 0);
        let mut m = Memory::default();
        m.map_with(0x1000, 0x2000, P_READ);
        assert_eq!(m.prot_of(0x1000), P_READ);
        assert_eq!(m.prot_of(0x2fff), P_READ);
        m.set_prot(0x2000, PAGE, P_READ | P_WRITE);
        assert_eq!(m.prot_of(0x2000), P_READ | P_WRITE);
        assert_eq!(m.prot_of(0x1000), P_READ);
        assert!(m.write(0x1000, &[1]).is_err(), "a read-only page must refuse a write");
        assert!(m.write(0x2000, &[1]).is_ok());
    }

    #[test]
    fn a_zero_from_an_api_is_replaced_by_a_marked_synthetic_page_instead_of_stopping() {
        let code: &[u8] = &[
            0x33, 0xC0, // xor eax, eax
            0x89, 0x08, // mov [eax], ecx
            0x68, 0x00, 0x00, 0xAD, 0xDE, // push EXIT_SENTINEL
            0xC3, // ret
        ];
        let mut e = blob_emu32(code);
        e.zero_api = Some((0, "kernel32!GetProcAddress".into()));
        let r = e.run();
        assert_eq!(r.synthetic.len(), 1, "{:?}", r.stop_reason);
        assert!(r.synthetic[0].contains("GetProcAddress returned 0"), "{:?}", r.synthetic);
        assert!(r.synthetic[0].contains("synthetic"), "{:?}", r.synthetic);
    }

    fn run_and_dump_captures_written_code() {
        // a tiny "packing stub": write two decoded bytes to a fresh page, then jump there
        let code = [
            0x48, 0xB8, 0x00, 0x30, 0x00, 0x40, 0x01, 0x00, 0x00, 0x00, // mov rax, 0x140003000
            0xC6, 0x00, 0x90, // mov byte [rax], 0x90 (nop)
            0xC6, 0x40, 0x01, 0xC3, // mov byte [rax+1], 0xC3 (ret)
            0xFF, 0xE0, // jmp rax
        ];
        let e = blob_emu(&code);
        let (r, dump, oep, _extra) = e.run_and_dump(&[(0x140000000, 0x10000)]);
        assert!(!r.unpack_events.is_empty(), "{:?}", r.stop_reason);
        assert_eq!(oep, Some(0x140003000));
        let d = dump.expect("dump");
        assert_eq!((d[0x3000], d[0x3001]), (0x90, 0xC3));
        // and the plain run() path still works unchanged
        let r2 = blob_emu(&code).run();
        assert!(!r2.unpack_events.is_empty());
    }


    #[test]
    fn atomics_and_bitops() {
        // mov ecx,1; mov edx,5; xadd ecx,edx -> ecx=6, edx=1
        // mov eax,6; cmpxchg ecx,edx -> equal? acc(6)==ecx(6): ecx=edx(1)
        // bts ecx,3 -> ecx=9, cf=0; bt ecx,3 -> cf=1
        let code: &[u8] = &[
            0xB9, 1, 0, 0, 0,       // mov ecx, 1
            0xBA, 5, 0, 0, 0,       // mov edx, 5
            0x0F, 0xC1, 0xD1,       // xadd ecx, edx
            0xB8, 6, 0, 0, 0,       // mov eax, 6
            0x0F, 0xB1, 0xD1,       // cmpxchg ecx, edx
            0x0F, 0xAB, 0xD9,       // bts ecx, 3 (ecx,ebx form) -> bts ecx,ebx? no: /r = 0xD9 = bts ecx, ebx
            0xC3,
        ];
        let mut e = blob_emu(code);
        for _ in 0..6 {
            e.step();
        }
        assert_eq!(e.cpu.regs[RCX] & 0xFFFF_FFFF, 1, "cmpxchg stored src into dst on equal");
        assert_eq!(e.cpu.regs[RDX] & 0xFFFF_FFFF, 1, "xadd put old dst into src");
    }

    #[test]
    fn xadd_takes_the_memory_address_before_it_writes_the_source_byte() {
        let mut code = vec![0x48, 0xB9];
        code.extend_from_slice(&0x140003000u64.to_le_bytes());
        code.extend_from_slice(&[0x0F, 0xC0, 0x29, 0xC3]);
        let mut e = blob_emu(&code);
        e.mem.write_int(0x140003000, 0x01, 1).unwrap();
        e.step();
        e.step();
        assert_eq!(e.mem.read_int(0x140003000, 1).unwrap(), 0x31, "the sum landed at the address the original rcx gave");
        assert_eq!(e.cpu.regs[RCX], 0x140000100, "ch holds the old destination byte, so rcx moved by one byte");
    }

    #[test]
    fn xchg_takes_the_memory_address_before_it_writes_the_register() {
        let mut code = vec![0x48, 0xB9];
        code.extend_from_slice(&0x140003000u64.to_le_bytes());
        code.extend_from_slice(&[0x87, 0x09, 0xC3]);
        let mut e = blob_emu(&code);
        e.mem.write_int(0x140003000, 0x11223344, 4).unwrap();
        e.step();
        e.step();
        assert_eq!(e.mem.read_int(0x140003000, 4).unwrap(), 0x40003000, "the register went to the address the original rcx gave");
        assert_eq!(e.cpu.regs[RCX] & 0xFFFF_FFFF, 0x11223344, "the memory value came back in ecx");
    }

    #[test]
    fn sse_instructions_are_skipped_not_fatal() {
        let code: &[u8] = &[0x66, 0x0F, 0x74, 0xC0, 0x66, 0x0F, 0x74, 0xC9, 0xBB, 7, 0, 0, 0, 0xC3];
        let mut e = blob_emu(code);
        for _ in 0..3 {
            e.step();
        }
        assert_eq!(e.cpu.regs[RBX], 7);
        assert_eq!(e.report.vector_skipped, 2);
        assert!(e.stop.is_none() || !e.stop.clone().unwrap_or_default().contains("unsupported instruction"));
    }

    #[test]
    fn arithmetic_and_branch() {
        // mov eax,5; add eax,3; cmp eax,8; jne fail; mov ebx,42; fail: ret
        let code: &[u8] = &[
            0xB8, 5, 0, 0, 0,             // mov eax, 5
            0x83, 0xC0, 3,                // add eax, 3
            0x83, 0xF8, 8,                // cmp eax, 8
            0x75, 3,                      // jne +3
            0xBB, 42, 0, 0, 0,            // mov ebx, 42
            0xC3,                         // ret
        ];
        let mut e = blob_emu(code);
        for _ in 0..5 {
            e.step();
        }
        assert_eq!(e.cpu.regs[RBX], 42);
        assert!(e.cpu.zf);
    }

    #[test]
    fn xor_decode_loop_and_unpack_detection() {
        // write a byte into a code page, then jump there -> unpack event fires
        // mov byte [rip+data], 0x90 ; jmp data
        let code: &[u8] = &[
            0xC6, 0x05, 0x02, 0x00, 0x00, 0x00, 0x90, // mov byte [rip+2], 0x90
            0xEB, 0x00,                               // jmp +0 (into written byte)
            0xC3,
        ];
        let mut e = blob_emu(code);
        for _ in 0..3 {
            e.step();
        }
        assert!(!e.report.unpack_events.is_empty(), "write-then-execute must be flagged");
    }

    #[test]
    fn api_stub_call_logged() {
        let mut e = blob_emu(&[0xC3]);
        let va = e.stub_for("kernel32.dll", "IsDebuggerPresent");
        e.cpu.regs[RSP] -= 8;
        e.mem.write_int(e.cpu.regs[RSP], EXIT_SENTINEL, 8).unwrap();
        e.cpu.rip = va;
        e.step();
        assert_eq!(e.cpu.regs[RAX], 0);
        assert_eq!(e.report.api_calls.len(), 1);
        assert_eq!(e.cpu.rip, EXIT_SENTINEL);
    }

    #[test]
    fn stealer_bait_read_is_logged_and_fake() {
        let mut e = blob_emu(&[0xC3]);
        // simulate: sample opens the fake Chrome Login Data via the API layer
        let path = "C:\\Users\\Sandbox\\AppData\\Roaming\\Google\\Chrome\\User Data\\Default\\Login Data";
        e.mem.map(0x200000, PAGE);
        e.mem.write_at_load(0x200000, path.as_bytes()).unwrap();
        e.cpu.regs[RCX] = 0x200000; // lpFileName
        e.cpu.regs[RDX] = 0x8000_0000; // GENERIC_READ
        e.dispatch_api("kernel32.dll", "CreateFileA");
        let h = e.cpu.regs[RAX];
        assert_ne!(h, u64::MAX, "fake bait file must open");
        assert!(e.report.files.iter().any(|f| f.detail.contains("BAIT")), "bait access must be flagged");
        // read it back - content must be the decoy, never real data
        e.mem.map(0x300000, PAGE);
        e.cpu.regs[RCX] = h;
        e.cpu.regs[RDX] = 0x300000;
        e.cpu.regs[8] = 64;
        e.mem.map(0x400000, PAGE);
        e.cpu.regs[9] = 0x400000;
        e.dispatch_api("kernel32.dll", "ReadFile");
        let got = e.mem.read_cstr(0x300000, false, 64);
        assert!(got.starts_with("DON-FAKE-"), "served content must be the decoy, got: {got}");
    }

    #[test]
    fn network_is_fake_by_construction() {
        let mut e = blob_emu(&[0xC3]);
        e.mem.map(0x200000, PAGE);
        e.mem.write_at_load(0x200000, b"evil.example.com").unwrap();
        e.cpu.regs[RCX] = 0x1000;
        e.cpu.regs[RDX] = 0x200000;
        e.cpu.regs[8] = 443;
        e.dispatch_api("wininet.dll", "InternetConnectA");
        assert!(e.report.network.iter().any(|ev| ev.target.contains("evil.example.com:443") && ev.detail.contains("FAKE")));
    }

    #[test]
    fn div_and_idiv_take_a_sixteen_bit_operand_with_dx_ax_as_the_dividend() {
        // div bx
        let mut e = blob_emu(&[0x66, 0xF7, 0xF3]);
        e.cpu.regs[RBX] = 2;
        e.cpu.regs[RDX] = 1;
        e.cpu.regs[RAX] = 0;
        e.step();
        assert_eq!(e.cpu.regs[RAX] & 0xFFFF, 0x8000, "quotient in ax");
        assert_eq!(e.cpu.regs[RDX] & 0xFFFF, 0, "remainder in dx");

        // idiv bx, -7 / 2
        let mut e = blob_emu(&[0x66, 0xF7, 0xFB]);
        e.cpu.regs[RBX] = 2;
        e.cpu.regs[RDX] = 0xFFFF;
        e.cpu.regs[RAX] = 0xFFF9;
        e.step();
        assert_eq!(e.cpu.regs[RAX] & 0xFFFF, 0xFFFD, "quotient -3 in ax");
        assert_eq!(e.cpu.regs[RDX] & 0xFFFF, 0xFFFF, "remainder -1 in dx");
    }

    #[test]
    fn a_sixteen_bit_division_whose_quotient_does_not_fit_raises_divide_overflow() {
        let mut e = blob_emu(&[0x66, 0xF7, 0xF3]);
        e.cpu.regs[RBX] = 1;
        e.cpu.regs[RDX] = 0xFFFF;
        e.cpu.regs[RAX] = 0xFFFF;
        e.step();
        assert!(e.stop.as_deref().unwrap_or("").contains("divide overflow"), "{:?}", e.stop);
    }

    #[test]
    fn unsupported_instruction_stops_cleanly() {
        let mut e = blob_emu(&[0xD9, 0x00]);
        e.step();
        assert!(e.stop.as_deref().unwrap_or("").contains("unsupported instruction"), "{:?}", e.stop);
        assert!(!e.report.unsupported.is_empty());
    }

    #[test]
    fn build81_file_walk_strings_and_memory_stubs() {
        let mut e = blob_emu(&[0xC3]);
        e.mem.map(0x400000, PAGE * 8);
        e.mem.write_at_load(0x400000, b"C:\\Users\\*\0").unwrap();
        e.cpu.regs[RCX] = 0x400000;
        e.dispatch_api("kernel32.dll", "FindFirstFileA");
        assert_eq!(e.cpu.regs[RAX], u64::MAX);
        assert!(e.report.files.iter().any(|f| f.op == "enumerate" && f.path.contains("Users")), "{:?}", e.report.files);
        e.mem.write_at_load(0x401000, b"hello\0").unwrap();
        e.cpu.regs[RCX] = 0x401000;
        e.dispatch_api("kernel32.dll", "lstrlenA");
        assert_eq!(e.cpu.regs[RAX], 5);
        e.cpu.regs[RCX] = 0x402000;
        e.cpu.regs[RDX] = 0x401000;
        e.dispatch_api("kernel32.dll", "lstrcpyA");
        e.cpu.regs[RCX] = 0x402000;
        e.cpu.regs[RDX] = 0x401000;
        e.dispatch_api("kernel32.dll", "lstrcatA");
        assert_eq!(e.mem.read_cstr(0x402000, false, 64), "hellohello");
        e.cpu.regs[RCX] = 0x402000;
        e.cpu.regs[RDX] = 16;
        e.dispatch_api("kernel32.dll", "RtlZeroMemory");
        assert_eq!(e.mem.read(0x402000, 4).unwrap(), vec![0, 0, 0, 0]);
    }

    #[test]
    fn vector_moves_and_integer_adds() {
        let mut e = blob_emu(&[
            0xF3, 0x0F, 0x6F, 0x00, 0x66, 0x0F, 0xEF, 0xC9, 0x66, 0x0F, 0xFE, 0xC8, 0x66, 0x0F, 0xFE, 0xC8, 0xF3, 0x0F, 0x7F, 0x48, 0x10,
        ]);
        e.cpu.regs[RAX] = 0x140002000;
        let src: Vec<u8> = [1u32, 2, 3, 4].iter().flat_map(|v| v.to_le_bytes()).collect();
        e.mem.write_at_load(0x140002000, &src).unwrap();
        for _ in 0..5 {
            e.step();
        }
        let out: Vec<u8> = [2u32, 4, 6, 8].iter().flat_map(|v| v.to_le_bytes()).collect();
        assert_eq!(e.mem.read(0x140002010, 16).unwrap(), out);
        assert_eq!(e.report.vector_skipped, 0);
    }

    #[test]
    fn ntdll_virtual_memory_apis_use_stack_args_at_entry_offsets() {
        let mut e = blob_emu(&[0xC3]);
        e.mem.map(0x300000, PAGE * 8);
        e.cpu.regs[RSP] = 0x301000;
        e.mem.write_int(0x302000, 0, 8).unwrap();
        e.mem.write_int(0x302008, 0x2000, 8).unwrap();
        e.mem.write_int(0x301028, 0x04, 8).unwrap();
        e.mem.write_int(0x301030, 0x04, 8).unwrap();
        e.cpu.regs[RCX] = u64::MAX;
        e.cpu.regs[RDX] = 0x302000;
        e.cpu.regs[8] = 0;
        e.cpu.regs[9] = 0x302008;
        e.mem.write_int(0x301028, 0x3000, 8).unwrap();
        e.mem.write_int(0x301030, 0x04, 8).unwrap();
        e.dispatch_api("ntdll.dll", "ZwAllocateVirtualMemory");
        assert_eq!(e.cpu.regs[RAX], 0);
        let base = e.mem.read_int(0x302000, 8).unwrap();
        assert_ne!(base, 0);
        assert!(e.mem.read(base, 16).is_ok());
        assert_eq!(e.arg(4), 0x3000);
        assert_eq!(e.arg(5), 0x04);
    }

    #[test]
    fn ntdll_allocation_at_occupied_base_reports_conflict() {
        let mut e = blob_emu(&[0xC3]);
        e.mem.map(0x300000, PAGE * 8);
        e.cpu.regs[RSP] = 0x301000;
        e.mem.write_int(0x302000, 0x140000000, 8).unwrap();
        e.mem.write_int(0x302008, 0x2000, 8).unwrap();
        e.cpu.regs[RDX] = 0x302000;
        e.cpu.regs[9] = 0x302008;
        e.dispatch_api("ntdll.dll", "ZwAllocateVirtualMemory");
        assert_eq!(e.cpu.regs[RAX], 0xC000_0018);
        assert_eq!(e.mem.read_int(0x302000, 8).unwrap(), 0x140000000);
    }

    #[test]
    fn extra_import_names_are_published_in_fake_exports() {
        let mut e = blob_emu(&[0xC3]);
        e.mem.map(TEB_VA, PAGE * 4);
        e.mem.map(PEB_VA, PAGE * 4);
        build_peb_ldr(&mut e.mem, 64, 0x140000000, 0x1000).unwrap();
        e.extra_exports.insert("IsBadStringPtrA".into());
        e.extra_exports.insert("AaaNotInAnyTable".into());
        e.publish_exports().unwrap();
        let (_, k32) = fake_module_bases(true);
        let nt = k32 + e.mem.read_int(k32 + 0x3C, 4).unwrap();
        let dir = k32 + e.mem.read_int(nt + 0x88, 4).unwrap();
        let count = e.mem.read_int(dir + 24, 4).unwrap();
        let names = k32 + e.mem.read_int(dir + 32, 4).unwrap();
        let listed: Vec<String> = (0..count).map(|i| e.mem.read_cstr(k32 + e.mem.read_int(names + i * 4, 4).unwrap(), false, 128)).collect();
        assert!(listed.iter().any(|n| n == "IsBadStringPtrA"));
        assert!(listed.iter().any(|n| n == "AaaNotInAnyTable"));
        assert!(listed.windows(2).all(|w| w[0] < w[1]));
        e.extra_exports.insert("NtAaaLateName".into());
        e.publish_exports().unwrap();
        let (nt_base, _) = fake_module_bases(true);
        let nth = nt_base + e.mem.read_int(nt_base + 0x3C, 4).unwrap();
        let ndir = nt_base + e.mem.read_int(nth + 0x88, 4).unwrap();
        let ncount = e.mem.read_int(ndir + 24, 4).unwrap();
        let nnames = nt_base + e.mem.read_int(ndir + 32, 4).unwrap();
        let nlisted: Vec<String> = (0..ncount).map(|i| e.mem.read_cstr(nt_base + e.mem.read_int(nnames + i * 4, 4).unwrap(), false, 128)).collect();
        assert!(nlisted.iter().any(|n| n == "LdrLoadDll"));
        assert!(nlisted.iter().any(|n| n == "RtlInitUnicodeString"));
    }

    #[test]
    fn gui_registration_apis_return_nonzero_fake_values() {
        let mut e = blob_emu(&[0xC3]);
        for n in ["RegisterClassW", "GetSysColorBrush", "CreateBitmap", "FillRect", "AddVectoredExceptionHandler", "SelectObject"] {
            e.cpu.regs[RAX] = 0;
            e.dispatch_api("user32.dll", n);
            assert_ne!(e.cpu.regs[RAX], 0, "{n}");
        }
    }

    #[test]
    fn repnz_scasb_stops_at_the_matching_byte_with_a_pointer_sized_count() {
        let mut e = blob_emu(&[0xF2, 0xAE]);
        e.mem.write_at_load(0x140002000, b"ExitProcess\0Get").unwrap();
        e.cpu.regs[RAX] = 0;
        e.cpu.regs[7] = 0x140002000;
        e.cpu.regs[RCX] = 0x140002000;
        e.step();
        assert_eq!(e.cpu.regs[7], 0x140002000 + 12);
        assert_eq!(e.cpu.regs[RCX], 0x140002000 - 12);
        assert!(e.cpu.zf);
    }

    #[test]
    fn rtl_add_function_table_reports_success() {
        let mut e = blob_emu(&[0xC3]);
        e.dispatch_api("ntdll.dll", "RtlAddFunctionTable");
        assert_eq!(e.cpu.regs[RAX], 1);
    }

    #[test]
    fn hardcoded_ntdll_offset_resolves_to_inverted_table_stub() {
        let mut e = blob_emu(&[0xC3]);
        e.mem.map(0x7FEF_F000_0000, FAKE_MODULE_SIZE);
        e.apis.insert(0x7FEF_F000_0000 + INVERTED_TABLE_RVA, ("ntdll.dll".into(), "RtlInsertInvertedFunctionTable".into()));
        e.cpu.regs[RCX] = 0x506c010;
        e.cpu.regs[RDX] = 0x73000;
        e.dispatch_api("ntdll.dll", "RtlInsertInvertedFunctionTable");
        assert_eq!(e.cpu.regs[RAX], 0);
        assert_eq!(e.apis[&(0x7FEF_F000_0000 + INVERTED_TABLE_RVA)].1, "RtlInsertInvertedFunctionTable");
    }

    #[test]
    fn scalar_movsd_is_not_the_string_move() {
        let mut e = blob_emu(&[0xF2, 0x0F, 0x10, 0x30, 0xF2, 0x0F, 0x11, 0x70, 0x10, 0xA5]);
        e.cpu.regs[RAX] = 0x140002000;
        e.cpu.regs[RSI] = 0x140002100;
        e.cpu.regs[7] = 0x140002200;
        e.mem.write_at_load(0x140002000, &0x1122334455667788u64.to_le_bytes()).unwrap();
        e.mem.write_at_load(0x140002100, &0xAABBCCDDu32.to_le_bytes()).unwrap();
        e.step();
        e.step();
        assert_eq!(e.mem.read_int(0x140002010, 8).unwrap(), 0x1122334455667788);
        e.step();
        assert_eq!(e.mem.read_int(0x140002200, 4).unwrap(), 0xAABBCCDD);
        assert_eq!(e.report.vector_skipped, 0);
    }

    #[test]
    fn peb_ldr_walk_finds_ntdll_exports_matching_stubs() {
        let mut e = blob_emu(&[0xC3]);
        e.mem.map(TEB_VA, PAGE * 4);
        e.mem.map(PEB_VA, PAGE * 4);
        build_peb_ldr(&mut e.mem, 64, 0x140000000, 0x1000).unwrap();
        e.publish_exports().unwrap();
        let rd = |e: &Emu, va: u64, n: usize| e.mem.read_int(va, n).unwrap();
        let peb = rd(&e, TEB_VA + 0x60, 8);
        let ldr = rd(&e, peb + 0x18, 8);
        let head = ldr + 0x20;
        let mut link = rd(&e, head, 8);
        let mut found = None;
        let mut seen = 0;
        while link != head && seen < 8 {
            let entry = link - 0x10;
            let buf = rd(&e, entry + 0x58 + 8, 8);
            if e.mem.read_cstr(buf, true, 64).eq_ignore_ascii_case("ntdll.dll") {
                found = Some(rd(&e, entry + 0x30, 8));
            }
            link = rd(&e, link, 8);
            seen += 1;
        }
        assert_eq!(seen, 3);
        let base = found.expect("ntdll in InMemoryOrder list");
        let nt = base + rd(&e, base + 0x3C, 4);
        assert_eq!(rd(&e, nt, 4), 0x4550);
        let dir = base + rd(&e, nt + 0x88, 4);
        let count = rd(&e, dir + 24, 4);
        let funcs = base + rd(&e, dir + 28, 4);
        let names = base + rd(&e, dir + 32, 4);
        let ords = base + rd(&e, dir + 36, 4);
        let mut prev = String::new();
        let mut hit = false;
        for i in 0..count {
            let name = e.mem.read_cstr(base + rd(&e, names + i * 4, 4), false, 128);
            assert!(name > prev);
            if name == "ZwProtectVirtualMemory" {
                let ord = rd(&e, ords + i * 2, 2);
                let va = base + rd(&e, funcs + ord * 4, 4);
                assert_eq!(va, e.stub_for("ntdll.dll", &name));
                hit = true;
            }
            prev = name;
        }
        assert!(hit);
    }

    #[test]
    fn a_console_handle_reports_a_mode_and_a_non_console_handle_does_not() {
        let mut e = blob_emu32(&[0xC3]);
        e.mem.map(0x1000, PAGE);
        let sp = e.cpu.regs[RSP];
        e.mem.write_int(sp + 4, 0xB, 4).unwrap();
        e.mem.write_int(sp + 8, 0x1000, 4).unwrap();
        e.dispatch_api("kernel32.dll", "GetConsoleMode");
        assert_eq!(e.cpu.regs[RAX], 1);
        assert_eq!(e.mem.read_int(0x1000, 4).unwrap(), 3);
        e.mem.write_int(sp + 4, 0x1234, 4).unwrap();
        e.dispatch_api("kernel32.dll", "GetConsoleMode");
        assert_eq!(e.cpu.regs[RAX], 0);
    }

    #[test]
    fn a_longjmp_resumes_at_its_setjmp_and_a_zero_value_comes_back_as_one() {
        let mut e = blob_emu32(&[0xC3]);
        e.mem.map(0x1000, PAGE);
        let sp = e.cpu.regs[RSP];
        e.mem.write_int(sp, 0x4444, 4).unwrap();
        e.mem.write_int(sp + 4, 0x1000, 4).unwrap();
        e.cpu.regs[RBX] = 0xB0B;
        e.dispatch_api("msvcrt.dll", "_setjmp3");
        assert_eq!(e.cpu.regs[RAX], 0);
        assert_eq!(e.mem.read_int(0x1000 + 20, 4).unwrap(), 0x4444);
        e.cpu.regs[RSP] = sp - 0x40;
        e.cpu.regs[RBX] = 0;
        for (v, want) in [(2u64, 2u64), (0, 1)] {
            let s2 = e.cpu.regs[RSP];
            e.mem.write_int(s2 + 4, 0x1000, 4).unwrap();
            e.mem.write_int(s2 + 8, v, 4).unwrap();
            e.dispatch_api("msvcrt.dll", "longjmp");
            assert_eq!(e.cpu.regs[RAX], want);
            assert_eq!(e.cpu.rip, 0x4444);
            assert_eq!(e.cpu.regs[RSP], sp + 4);
            assert_eq!(e.cpu.regs[RBX], 0xB0B);
            e.cpu.regs[RSP] = sp - 0x40;
        }
    }

    #[test]
    fn the_handler_returns_the_count_and_minus_one_when_the_buffer_is_too_small() {
        let mut e = blob_emu32(&[0xC3]);
        e.mem.map(0x4000, PAGE);
        e.mem.map(0x5000, PAGE);
        for (i, u) in "ab%d\0".encode_utf16().enumerate() {
            e.mem.write_int(0x4000 + 2 * i as u64, u as u64, 2).unwrap();
        }
        e.mem.write_int(0x5100, 42, 4).unwrap();
        let sp = e.cpu.regs[RSP];
        for (n, count, want) in [(0u64, 8u64, 4u64), (1, 4, 4), (2, 3, 0xFFFF_FFFF)] {
            let _ = n;
            e.mem.write_int(sp + 4, 0x5000, 4).unwrap();
            e.mem.write_int(sp + 8, count, 4).unwrap();
            e.mem.write_int(sp + 12, 0x4000, 4).unwrap();
            e.mem.write_int(sp + 16, 0x5100, 4).unwrap();
            e.dispatch_api("msvcrt.dll", "_vsnwprintf");
            assert_eq!(e.cpu.regs[RAX], want, "count {count}");
        }
        e.mem.write_int(sp + 8, 8, 4).unwrap();
        e.dispatch_api("msvcrt.dll", "_vsnwprintf");
        assert_eq!(e.mem.read_cstr(0x5000, true, 16), "ab42");
    }

    #[test]
    fn get_version_decodes_as_windows_10_build_10240_the_way_a_caller_reads_it() {
        let mut e = blob_emu32(&[0xC3]);
        e.dispatch_api("kernel32.dll", "GetVersion");
        let v = e.cpu.regs[RAX] as u32;
        let major = v & 0xFF;
        let minor = (v >> 8) & 0xFF;
        let build = if v < 0x8000_0000 { v >> 16 } else { 0 };
        assert_eq!((major, minor, build), (10, 0, 10240));
    }

    #[test]
    fn set_console_text_attribute_removes_both_its_arguments_and_succeeds_on_an_output_handle() {
        assert_eq!(declared_args("kernel32.dll", "SetConsoleTextAttribute"), Some(2));
        let mut e = blob_emu32(&[0xC3]);
        let sp = e.cpu.regs[RSP];
        for (h, want) in [(0xBu64, 1u64), (0xF, 1), (0x7, 0), (0x1234, 0)] {
            e.mem.write_int(sp + 4, h, 4).unwrap();
            e.mem.write_int(sp + 8, 0x0F, 4).unwrap();
            e.dispatch_api("kernel32.dll", "SetConsoleTextAttribute");
            assert_eq!(e.cpu.regs[RAX], want, "handle {h:#x}");
        }
    }

    #[test]
    fn a_console_output_handle_gets_an_80_by_25_buffer_and_an_input_handle_does_not() {
        let mut e = blob_emu32(&[0xC3]);
        e.mem.map(0x1000, PAGE);
        let sp = e.cpu.regs[RSP];
        e.mem.write_int(sp + 4, 0xB, 4).unwrap();
        e.mem.write_int(sp + 8, 0x1000, 4).unwrap();
        e.dispatch_api("kernel32.dll", "GetConsoleScreenBufferInfo");
        assert_eq!(e.cpu.regs[RAX], 1);
        let rd = |e: &Emu, o: u64, w: usize| e.mem.read_int(0x1000 + o, w).unwrap();
        assert_eq!((rd(&e, 0, 2), rd(&e, 2, 2)), (80, 25));
        assert_eq!((rd(&e, 4, 2), rd(&e, 6, 2)), (0, 0));
        assert_eq!(rd(&e, 8, 2), 0x07);
        assert_eq!((rd(&e, 14, 2), rd(&e, 16, 2)), (79, 24));
        assert_eq!((rd(&e, 18, 2), rd(&e, 20, 2)), (80, 25));
        e.mem.write_int(sp + 4, 0x7, 4).unwrap();
        e.dispatch_api("kernel32.dll", "GetConsoleScreenBufferInfo");
        assert_eq!(e.cpu.regs[RAX], 0);
    }

    #[test]
    fn a_console_read_stops_the_run_and_names_the_handle_and_the_caller() {
        let mut e = blob_emu32(&[0xC3]);
        let sp = e.cpu.regs[RSP];
        e.mem.write_int(sp, 0x4444, 4).unwrap();
        e.mem.write_int(sp + 4, 0x7, 4).unwrap();
        e.dispatch_api("kernel32.dll", "ReadConsoleW");
        let why = e.stop.clone().unwrap();
        assert!(why.contains("waiting for console input"), "{why}");
        assert!(why.contains("0x7") && why.contains("0x4444"), "{why}");
    }

    #[test]
    fn the_console_code_page_and_ctrl_handler_succeed() {
        let mut e = blob_emu32(&[0xC3]);
        e.dispatch_api("kernel32.dll", "GetConsoleOutputCP");
        assert_eq!(e.cpu.regs[RAX], 437);
        e.dispatch_api("kernel32.dll", "SetConsoleCtrlHandler");
        assert_eq!(e.cpu.regs[RAX], 1);
    }

    #[test]
    fn a_console_fill_reports_the_cells_it_filled() {
        let mut e = blob_emu32(&[0xC3]);
        e.mem.map(0x1000, PAGE);
        let sp = e.cpu.regs[RSP];
        for (i, v) in [(4, 0xB), (8, 0x7), (12, 2000), (16, 0), (20, 0x1000)] {
            e.mem.write_int(sp + i, v, 4).unwrap();
        }
        e.dispatch_api("kernel32.dll", "FillConsoleOutputAttribute");
        assert_eq!(e.cpu.regs[RAX], 1);
        assert_eq!(e.mem.read_int(0x1000, 4).unwrap(), 2000);
    }

    #[test]
    fn a_jump_that_crosses_a_section_is_recorded_with_its_operand_class() {
        let mut e = blob_emu32(&[0xC3]);
        e.sec_ranges = vec![
            (".text".to_string(), 0x0040_0000, 0x0040_1000),
            (".data".to_string(), 0x0050_0000, 0x0050_1000),
        ];
        e.sec_steps = vec![0; 2];
        e.sec_first = vec![None; 2];
        e.mem.map(0x0050_0000, PAGE);
        // jmp 0x500000 from 0x400f00
        e.mem.write_at_load(0x0040_0F00, &[0xE9, 0xFB, 0xF0, 0x0F, 0x00]).unwrap();
        e.cpu.rip = 0x0040_0F00;
        e.step();
        assert_eq!(e.cpu.rip, 0x0050_0000);
        assert_eq!(e.transfers_head.len(), 1, "a section crossing is recorded");
        let t = &e.transfers_head[0];
        assert_eq!((t.from, t.to), (0x0040_0F00, 0x0050_0000));
        assert_eq!(t.kind, "jmp");
        assert_eq!(t.via, "rel32");
        assert_eq!((t.from_sec, t.to_sec), (Some(0), Some(1)));
        assert!(!t.to_written, "nothing has written the target page");
        // the target is watched from the moment it is recorded, so a reader can
        // count how often control comes back to it
        e.mem.write_at_load(0x0050_0000, &[0x90, 0x90]).unwrap();
        e.step();
        e.step();
        let (hits, first, last) = *e.watch_counts.get(&0x0050_0000).expect("the target is watched");
        assert_eq!(hits, 1, "the execution at the target was counted, and the byte after it is a different address");
        assert!(first.is_some() && last.is_some() && first <= last);
    }

    #[test]
    fn an_image_read_the_run_never_executed_is_a_data_reference() {
        let mut e = blob_emu32(&[0xC3]);
        e.mem.img_lo = 0x0040_0000;
        e.mem.img_hi = 0x0041_0000;
        e.mem.write_at_load(0x0040_0800, &[1, 2, 3, 4]).unwrap();
        let _ = e.mem.read(0x0040_0800, 4).unwrap();
        assert_eq!(e.mem.data_refs.borrow().len(), 1, "a read of image data is recorded");
        assert_eq!(e.mem.data_refs.borrow()[0].1, 0x0040_0800);
        assert_eq!(e.mem.data_refs.borrow()[0].2, vec![1, 2, 3, 4]);
        let _ = e.mem.read(0x0040_0800, 4).unwrap();
        assert_eq!(e.mem.data_refs.borrow().len(), 1, "the same address is recorded once");
        // the rule is the byte: this one ran, so it is code, while the byte next
        // to it on the same page did not run and is still data
        e.mem.write_at_load(0x0040_0A00, &[9, 9, 9, 9]).unwrap();
        e.mem.mark_exec(0x0040_0A00, 1);
        let _ = e.mem.read(0x0040_0A00, 4).unwrap();
        assert_eq!(e.mem.data_refs.borrow().len(), 1, "a byte the run executed is code, not data");
        let _ = e.mem.read(0x0040_0A01, 1).unwrap();
        assert_eq!(e.mem.data_refs.borrow().len(), 2, "the byte beside it never ran, so it is data");
    }

    #[test]
    fn a_read_on_a_page_the_run_executes_from_is_still_data() {
        // mov eax, 1; ret -- then the run reads a table on the same page
        let mut e = blob_emu32(&[0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3]);
        e.mem.img_lo = 0x0040_0000;
        e.mem.img_hi = 0x0041_0000;
        e.mem.write_at_load(0x0040_1800, &[0xDE, 0xAD, 0xBE, 0xEF]).unwrap();
        e.step();
        e.step();
        assert!(e.mem.was_executed(0x0040_1000), "the code ran");
        let _ = e.mem.read(0x0040_1800, 4).unwrap();
        let refs = e.mem.data_refs.borrow();
        assert_eq!(refs.len(), 1, "the table is data even though code shares its page: {:?}", *refs);
        assert_eq!(refs[0].1, 0x0040_1800);
        assert_eq!(refs[0].2, vec![0xDE, 0xAD, 0xBE, 0xEF]);
    }

    #[test]
    fn the_instruction_fetch_is_not_a_data_reference() {
        let mut e = blob_emu32(&[0x90, 0x90, 0xC3]);
        e.mem.img_lo = 0x0040_0000;
        e.mem.img_hi = 0x0041_0000;
        e.step();
        e.step();
        e.step();
        assert!(e.mem.data_refs.borrow().is_empty(), "nops read nothing: the 16 bytes the decoder fetched are code");
    }

    #[test]
    fn the_bytes_after_a_short_instruction_are_data() {
        let mut e = blob_emu32(&[0x90, 0x00, 0x00, 0x00, 0x00, 0xC3]);
        e.mem.img_lo = 0x0040_0000;
        e.mem.img_hi = 0x0041_0000;
        e.step();
        assert!(e.mem.was_executed(0x0040_1000), "the one-byte instruction ran");
        assert!(!e.mem.was_executed(0x0040_1001), "the byte after it did not, so the fetch window is not the instruction");
        let _ = e.mem.read(0x0040_1001, 1).unwrap();
        assert_eq!(e.mem.data_refs.borrow().len(), 1, "the byte after a one-byte instruction is data, not fetch padding");
    }

    #[test]
    fn a_byte_read_as_data_and_then_executed_is_counted_once() {
        let mut e = blob_emu32(&[0xC3]);
        e.mem.img_lo = 0x0040_0000;
        e.mem.img_hi = 0x0041_0000;
        e.mem.write_at_load(0x0040_2000, &[0xC3]).unwrap();
        let _ = e.mem.read(0x0040_2000, 1).unwrap();
        assert_eq!(e.mem.data_refs.borrow().len(), 1, "the read is recorded");
        assert_eq!(e.mem.data_refs.borrow()[0].0, 0, "the entry keeps the step of the read");
        assert_eq!(e.mem.became_code(), 0, "nothing has executed it yet");
        e.cpu.rip = 0x0040_2000;
        e.step();
        assert_eq!(e.mem.became_code(), 1, "the run executed a byte it had read as data");
        let _ = e.mem.read(0x0040_2000, 1).unwrap();
        assert_eq!(e.mem.data_refs.borrow().len(), 1, "no second entry: the address is already listed");
        assert_eq!(e.mem.became_code(), 1, "counted once per address, not once per read");
    }

    #[test]
    fn both_export_paths_fill_the_same_report() {
        // One report, two exporters. A field that only one of them fills reads as
        // "not measured" in the other, so the two must agree on every field. No
        // exceptions: a field the dump changes is still a field both paths fill,
        // and an empty span list changes nothing.
        let code = [0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3];
        let a = serde_json::to_value(blob_emu32(&code).run()).unwrap();
        let (b, dump, oep, extra) = blob_emu32(&code).run_and_dump(&[]);
        assert!(dump.is_none(), "an empty span list dumps nothing");
        assert!(oep.is_none(), "no transfer out of the image, so no oep");
        assert!(extra.is_empty(), "nothing was written outside the image");
        let b = serde_json::to_value(&b).unwrap();
        let (ma, mb) = (a.as_object().expect("a report is an object"), b.as_object().expect("a report is an object"));
        let mut keys: Vec<&String> = ma.keys().chain(mb.keys()).collect();
        keys.sort();
        keys.dedup();
        let diffs: Vec<String> = keys
            .into_iter()
            .filter(|k| ma.get(*k) != mb.get(*k))
            .map(|k| format!("{k}: run={:?} run_and_dump={:?}", ma.get(k), mb.get(k)))
            .collect();
        assert!(diffs.is_empty(), "the two export paths disagree: {diffs:#?}");
    }

    #[test]
    fn addresses_past_the_data_refs_cap_are_counted_not_lost() {
        let mut e = blob_emu32(&[0xC3]);
        e.mem.img_lo = 0x0040_0000;
        e.mem.img_hi = 0x0042_0000;
        e.mem.write_at_load(0x0040_0000, &vec![7u8; 0x8000]).unwrap();
        let over = 3usize;
        for i in 0..DATA_REFS_CAP + over {
            let _ = e.mem.read(0x0040_0000 + i as u64, 1).unwrap();
        }
        assert_eq!(e.mem.data_refs.borrow().len(), DATA_REFS_CAP, "the list stops at the cap");
        assert_eq!(e.mem.data_refs_dropped.get(), over as u64, "every address past the cap is counted once");
        let _ = e.mem.read(0x0040_0000, 1).unwrap();
        let _ = e.mem.read(0x0040_0000 + DATA_REFS_CAP as u64, 1).unwrap();
        assert_eq!(e.mem.data_refs_dropped.get(), over as u64, "a repeat read of a dropped address is not counted again");
    }

    #[test]
    fn running_a_byte_the_run_wrote_is_one_write_then_execute_event() {
        let mut e = blob_emu32(&[0x90, 0xC3]);
        e.mem.mark_written(0x0040_1000);
        e.step();
        assert_eq!(e.wx_events.len(), 1, "executing a byte the run wrote is recorded");
        assert_eq!(e.wx_events[0].1, 0x0040_1000);
        assert_eq!(e.wx_events[0].2, 1, "the length is the instruction that ran, not a padded word");
        e.cpu.rip = 0x0040_1000;
        e.step();
        assert_eq!(e.wx_events.len(), 1, "a second execution of the same address adds nothing");
        e.cpu.rip = 0x0040_1001;
        e.step();
        assert_eq!(e.wx_events.len(), 1, "a byte the run did not write is not a write-then-execute event");
    }

    #[test]
    fn a_full_exec_window_drops_the_oldest_address_and_keeps_the_count() {
        let mut e = blob_emu32(&[0xC3]);
        e.exec_cap = 3;
        for a in [0x1000u64, 0x2000, 0x3000, 0x4000] {
            e.note_exec_count(a);
            e.note_exec_rip(a);
        }
        assert_eq!(e.exec_counts.len(), 3, "the window keeps the cap");
        assert!(!e.exec_counts.contains_key(&0x1000), "the oldest address is the one dropped");
        assert!(e.exec_counts.contains_key(&0x4000), "the newest address is kept");
        assert_eq!(e.exec_counts_seen, 4, "the distinct count is the run's coverage, not the window");
        assert_eq!(e.exec_rips.len(), 3);
        assert!(!e.exec_rips.contains(&0x1000));
        assert_eq!(e.exec_rips_seen, 4);
        e.note_exec_count(0x4000);
        assert_eq!(e.exec_counts[&0x4000], 2, "a repeat of a kept address counts instead of evicting");
        assert_eq!(e.exec_counts_seen, 4, "a repeat is not a new distinct address");
    }

    #[test]
    fn every_declared_import_is_recorded_with_its_slot_and_stub() {
        let bytes = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/t64.exe")).unwrap();
        let p = crate::pe_info::parse(bytes).unwrap();
        let declared = p.imports.len() + p.delay_imports.len();
        assert!(declared > 0, "the fixture declares imports");
        let e = Emu::load(&p, 1_000).unwrap();
        assert_eq!(e.report.imports.len(), declared, "one record per declared import");
        let first = &e.report.imports[0];
        let stub = e.apis.iter().find(|(_, v)| **v == (first.dll.to_ascii_lowercase(), first.name.clone())).unwrap().0;
        assert_eq!(first.bound_va, Some(*stub));
        let wide = p.headers.bits == 64;
        let in_slot = e.mem.read_int(first.iat_va, if wide { 8 } else { 4 }).unwrap();
        assert_eq!(Some(in_slot), first.bound_va, "the slot holds the stub the record names");
        assert_eq!(first.step, None, "filled at load, before the first instruction");
    }

    #[test]
    fn a_written_byte_is_known_byte_by_byte_not_by_page() {
        let mut mem = Memory::default();
        mem.map(0x1000, PAGE);
        mem.write(0x1010, &[1, 2, 3]).unwrap();
        assert!(mem.was_written(0x1010));
        assert!(mem.was_written(0x1012));
        assert!(!mem.was_written(0x1013), "the byte after the write is untouched");
        assert!(!mem.was_written(0x1000), "the same page does not make every byte written");
        assert!(!mem.was_written(0x9000), "an untouched page has nothing written");
    }

    #[test]
    fn a_two_operand_imul_sets_the_flags_at_the_destination_width() {
        // imul eax, ecx - 0x40000000 * 4 fits in 64 bits and overflows 32
        let mut e = blob_emu32(&[0x0F, 0xAF, 0xC1]);
        e.cpu.regs[RAX] = 0x4000_0000;
        e.cpu.regs[RCX] = 4;
        e.step();
        assert_eq!(e.cpu.regs[RAX] & 0xFFFF_FFFF, 0, "the low half is the product");
        assert!(e.cpu.cf && e.cpu.of, "a product that does not fit 32 bits sets CF and OF");
        // imul ax, cx - 0x1000 * 0x10 = 0x10000, one bit too wide
        let mut e = blob_emu32(&[0x66, 0x0F, 0xAF, 0xC1]);
        e.cpu.regs[RAX] = 0x1000;
        e.cpu.regs[RCX] = 0x10;
        e.step();
        assert!(e.cpu.cf && e.cpu.of, "16-bit overflow sets CF and OF");
        // imul eax, ecx - a product that fits
        let mut e = blob_emu32(&[0x0F, 0xAF, 0xC1]);
        e.cpu.regs[RAX] = 3;
        e.cpu.regs[RCX] = 4;
        e.step();
        assert!(!e.cpu.cf && !e.cpu.of, "a product that fits clears CF and OF");
    }

    #[test]
    fn the_budget_note_and_the_report_count_the_same_addresses() {
        // blob_emu32 has no sections, so every address this runs is outside all
        // of them: the field used to count only in-section addresses and read 0
        // while the sentence beside it said 2.
        let mut e = blob_emu32(&[0x90, 0x90, 0xC3]);
        e.max_steps = 2;
        let (r, _, _, _) = e.run_and_dump(&[]);
        let note = r.stop_reason.clone();
        let said: usize = note
            .split(" distinct instruction addresses over ")
            .next()
            .and_then(|head| head.rsplit(|c: char| !c.is_ascii_digit()).next())
            .and_then(|n| n.parse().ok())
            .unwrap_or_else(|| panic!("the stop reason states the count: {note}"));
        assert_eq!(said, r.distinct_exec, "the sentence and the field must be the same count: {note}");
        assert_eq!(said, 2, "two instructions ran, so the count is two: {note}");
    }

    #[test]
    fn the_execution_ring_keeps_the_newest_steps_and_counts_the_rest() {
        let mut e = blob_emu32(&[0x90, 0x90, 0xC3]);
        e.trace = true;
        e.exec_ring_cap = 2;
        e.step();
        e.step();
        assert_eq!(e.exec_ring.len(), 2, "the ring holds the cap");
        assert_eq!(e.exec_ring_dropped, 0, "nothing dropped yet");
        e.step();
        assert_eq!(e.exec_ring.len(), 2, "the ring stays at the cap");
        assert_eq!(e.exec_ring_dropped, 1, "the oldest step is counted as dropped");
        assert_eq!(e.exec_ring.back().map(|r| r.1), Some(0x0040_1002), "the newest step is kept");
        let (r, _, _, _) = e.run_and_dump(&[]);
        assert!(r.exec_ring.is_some(), "a traced run exports the ring");
        let mut quiet = blob_emu32(&[0xC3]);
        quiet.step();
        let (r, _, _, _) = quiet.run_and_dump(&[]);
        assert!(r.exec_ring.is_none(), "an untraced run keeps no step history");
    }

    #[test]
    fn a_full_write_log_keeps_the_newest_and_counts_what_it_dropped() {
        let mut e = blob_emu32(&[0xC3]);
        e.mem.write_log = std::collections::VecDeque::from(vec![(0x401000u64, 0x1000u64, 1u64, 4u64); WRITE_LOG_CAP]);
        let (r, _, _, _) = e.run_and_dump(&[]);
        assert_eq!(r.write_log.len(), WRITE_LOG_CAP, "the ring stays at its cap");
        assert!(!r.write_log_capped, "a ring that dropped nothing is not capped");
        assert_eq!(r.write_log_dropped, 0);
        let mut e = blob_emu32(&[0xC3]);
        e.mem.write_log = std::collections::VecDeque::from(vec![(0x401000u64, 0x1000u64, 1u64, 4u64); WRITE_LOG_CAP]);
        e.mem.write_log.pop_front();
        e.mem.write_log.push_back((0x401000, 0x2000, 2, 4));
        e.mem.write_log_dropped += 1;
        let (r, _, _, _) = e.run_and_dump(&[]);
        assert_eq!(r.write_log_dropped, 1, "one write past the cap is counted");
        assert!(r.write_log_capped, "a ring that dropped a write must say so");
        assert_eq!(r.write_log.last().map(|w| w.1), Some(0x2000), "the newest write is kept");
        assert_eq!(r.write_log.first().map(|w| w.1), Some(0x1000), "the oldest of the kept writes is second");
    }

    #[test]
    fn the_process_heap_is_a_readable_header_not_a_bare_number() {
        let mut e = blob_emu32(&[0xC3]);
        e.dispatch_api("kernel32.dll", "GetProcessHeap");
        let h = e.cpu.regs[RAX];
        assert_eq!(h, HEAP_VA);
        assert!(e.mem.is_mapped(h));
        assert_eq!(e.mem.read_int(h - 0x10, 8).unwrap(), 0x100);
        assert_eq!(e.mem.read_int(h + 0x0C, 4).unwrap(), 2);
        assert_eq!(e.mem.read_int(h + 0x10, 4).unwrap(), 0);
    }

    #[test]
    fn a_non_zero_exit_is_not_a_clean_exit() {
        let mut e = blob_emu32(&[0xC3]);
        let sp = e.cpu.regs[RSP];
        e.mem.write_int(sp + 4, 0, 4).unwrap();
        e.dispatch_api("kernel32.dll", "ExitProcess");
        assert_eq!(e.report.exit_code, Some(0));
        assert_eq!(e.report.stop_class, Some(StopClass::CleanExit));
        let mut e = blob_emu32(&[0xC3]);
        let sp = e.cpu.regs[RSP];
        e.mem.write_int(sp + 4, 1, 4).unwrap();
        e.dispatch_api("kernel32.dll", "ExitThread");
        assert_eq!(e.report.exit_code, Some(1));
        assert_eq!(e.report.stop_class, Some(StopClass::ExitedNonZero));
        let mut e = blob_emu32(&[0xC3]);
        let sp = e.cpu.regs[RSP];
        e.mem.write_int(sp + 4, 1, 4).unwrap();
        e.dispatch_api("msvcrt.dll", "exit");
        assert_eq!(e.report.exit_code, Some(1));
        assert_eq!(e.report.stop_class, Some(StopClass::ExitedNonZero));
        let mut e = blob_emu32(&[0xC3]);
        let sp = e.cpu.regs[RSP];
        e.mem.write_int(sp + 4, 0, 4).unwrap();
        e.dispatch_api("msvcrt.dll", "_cexit");
        assert_eq!(e.report.exit_code, Some(0));
        assert_eq!(e.report.stop_class, Some(StopClass::CleanExit));
    }

    #[test]
    fn virtual_query_and_ultoa_answer_a_caller_that_reads_the_result() {
        let mut e = blob_emu32(&[0xC3]);
        e.img_base = 0x0040_0000;
        e.img_size = 0x1_0000;
        e.mem.map(0x2000, PAGE);
        let sp = e.cpu.regs[RSP];
        e.mem.write_int(sp + 4, 0x0040_1010, 4).unwrap();
        e.mem.write_int(sp + 8, 0x2000, 4).unwrap();
        e.dispatch_api("kernel32.dll", "VirtualQuery");
        assert_eq!(e.cpu.regs[RAX], 28);
        assert_eq!(e.mem.read_int(0x2000 + 4, 4).unwrap(), 0x0040_1000);
        assert_eq!(e.mem.read_int(0x2000 + 16, 4).unwrap(), 0x1000);
        assert_eq!(e.mem.read_int(0x2000 + 24, 4).unwrap(), 0x1000000);
        let sp = e.cpu.regs[RSP];
        e.mem.write_int(sp + 4, 255, 4).unwrap();
        e.mem.write_int(sp + 8, 0x2000, 4).unwrap();
        e.mem.write_int(sp + 12, 16, 4).unwrap();
        e.dispatch_api("msvcrt.dll", "_ultoa");
        assert_eq!(&e.mem.read(0x2000, 3).unwrap(), b"ff\0");
    }

    #[test]
    fn the_thread_starts_on_the_frame_the_report_describes() {
        let mut mem = Memory::default();
        mem.map(STACK_BASE, STACK_SIZE);
        let f = build_thread_frame(&mut mem, 32, false, 0x0040_0000, 0x10_0000, 0x1000).unwrap();
        assert!(is_stack_region(f.sp));
        assert_eq!(f.sp, INITIAL_SP);
        assert_eq!((f.sp + 4) % 16, 0, "the caller leaves the stack 16-byte aligned before the call, so at the first instruction esp plus one word is aligned");
        let ret = f.slots.iter().find(|s| s.va == f.sp).unwrap();
        assert_eq!(ret.source, FrameSource::Loader, "the return address is the slot the loader fixes");
        assert_eq!(ret.value, LOADER_RETURN);
        assert_eq!(mem.read_int(f.sp, 4).unwrap(), LOADER_RETURN, "a modelled slot is written, not only described");
        let zero = f.slots.iter().find(|s| s.source == FrameSource::Zero).unwrap();
        assert_eq!(zero.va, f.sp + 4, "nothing above the return address is claimed");
        assert_eq!(zero.va + zero.len, STACK_TOP, "the region left zero runs to the top of the stack");
        for va in [f.sp + 4, f.sp + 8, STACK_TOP - 4] {
            assert_eq!(mem.read_int(va, 4).unwrap(), 0, "a slot the model leaves zero holds zero at {va:#x}");
        }
        let modelled = format!("modelled [{:#x}] = {:#x}", f.sp, LOADER_RETURN);
        assert!(f.lines.iter().any(|l| l.starts_with(&modelled)), "{:?}", f.lines);
        assert!(f.lines.iter().any(|l| l.contains("not modelled, left zero")), "{:?}", f.lines);
        assert!(f.lines.iter().any(|l| l.contains("SizeOfStackReserve 0x100000") && l.contains("SizeOfStackCommit 0x1000")), "{:?}", f.lines);
        assert!(f.registers.is_empty(), "an executable's entry point has no declared argument registers here");
    }

    #[test]
    fn a_dll_entry_point_gets_the_three_arguments_its_signature_declares() {
        let mut mem = Memory::default();
        mem.map(STACK_BASE, STACK_SIZE);
        let f = build_thread_frame(&mut mem, 32, true, 0x1000_0000, 0x10_0000, 0x1000).unwrap();
        assert_eq!(mem.read_int(f.sp + 4, 4).unwrap(), 0x1000_0000, "hinstDLL is the base the loader mapped the module at");
        assert_eq!(mem.read_int(f.sp + 8, 4).unwrap(), 1, "fdwReason is DLL_PROCESS_ATTACH");
        assert_eq!(mem.read_int(f.sp + 12, 4).unwrap(), 0, "lpvReserved is NULL for a static load");
        let zero = f.slots.iter().find(|s| s.source == FrameSource::Zero).unwrap();
        assert_eq!(zero.va, f.sp + 16, "the unmodelled region starts above the three arguments");
        assert!(f.lines.iter().any(|l| l.contains("hinstDLL")), "{:?}", f.lines);
    }

    #[test]
    fn a_64_bit_frame_keeps_the_home_space_and_leaves_the_argument_registers_alone() {
        let mut mem = Memory::default();
        mem.map(STACK_BASE, STACK_SIZE);
        let f = build_thread_frame(&mut mem, 64, false, 0x1_4000_0000, 0x10_0000, 0x1000).unwrap();
        assert_eq!(mem.read_int(f.sp, 8).unwrap(), LOADER_RETURN);
        assert_eq!((f.sp + 8) % 16, 0, "the same rule at 8 bytes: rsp plus one word is 16-byte aligned");
        let home = f.slots.iter().find(|s| s.name.contains("home space")).unwrap();
        assert_eq!((home.va, home.len), (f.sp + 8, 0x20));
        assert_eq!(home.source, FrameSource::Zero);
        assert!(f.registers.is_empty(), "an executable's entry point has no documented register arguments here");
        assert!(f.lines.iter().any(|l| l.contains("rcx, rdx, r8 and r9")), "{:?}", f.lines);
        let dll = build_thread_frame(&mut mem, 64, true, 0x1_4000_0000, 0x10_0000, 0x1000).unwrap();
        let rcx = dll.registers.iter().find(|r| r.reg == "rcx").unwrap();
        assert_eq!(rcx.value, 0x1_4000_0000, "on a 64-bit image DllMain's arguments travel in registers");
    }

    #[test]
    fn a_return_through_the_frames_slot_is_the_thread_finishing() {
        let mut e = blob_emu32(&[0xC3]);
        let f = build_thread_frame(&mut e.mem, 32, false, 0x0040_0000, 0x10_0000, 0x1000).unwrap();
        e.cpu.regs[RSP] = f.sp;
        let r = e.run();
        assert!(r.returned_to_loader, "{}", r.stop_reason);
        assert_eq!(r.stop_class, Some(StopClass::CleanExit), "a return through the frame's slot is the thread finishing: {}", r.stop_reason);
        assert!(r.stop_reason.contains("returned from entry point (clean exit)"), "{}", r.stop_reason);
        assert!(r.stop_reason.contains("the thread-start code ends the thread with the value it returned"), "{}", r.stop_reason);
    }

    #[test]
    fn a_fault_at_a_small_address_names_the_stack_slot_it_came_from() {
        let mut e = blob_emu32(&[0x90]);
        e.report.initial_sp = INITIAL_SP;
        e.ea_log.borrow_mut().push_back((0x0040_1000, INITIAL_SP - 0x40));
        let note = e.zero_slot_note(4).expect("a small fault address gets the note");
        assert!(note.contains(&format!("[{:#x}]", INITIAL_SP - 0x40)), "{note}");
        assert!(note.contains("below the initial stack pointer"), "a slot under the frame is the page's zero, not the model's: {note}");
        assert!(e.zero_slot_note(0x0040_1000).is_none(), "a fault at an ordinary address gets no such note");

        let mut f = blob_emu32(&[0x90]);
        f.report.initial_sp = INITIAL_SP;
        f.ea_log.borrow_mut().push_back((0x0040_1000, INITIAL_SP + 8));
        let note = f.zero_slot_note(4).expect("the note covers the frame as well");
        assert!(note.contains("inside the frame the loader leaves"), "{note}");

        let mut g = blob_emu32(&[0x90]);
        g.report.initial_sp = INITIAL_SP;
        g.ea_log.borrow_mut().push_back((0x0040_1000, INITIAL_SP - 0x40));
        g.report.write_log.push((0x0040_0900, INITIAL_SP - 0x40, 0x1234, 4));
        g.report.writes = 1;
        let note = g.zero_slot_note(4).expect("a written slot is named by its write");
        assert!(note.contains("the last write to it was 0x400900 storing 0x1234"), "{note}");
        assert!(!note.contains("Windows leaves the page zero"), "{note}");
    }

    #[test]
    fn a_stub_that_reads_the_first_frame_slot_does_not_fault_at_address_four() {
        // The chain the model gaps document records: the stub reads the slot at
        // esp, adds 4 to it and reads through the result. With an empty frame
        // that is address 4 and the read faults; with the loader's return
        // address there it is a mapped address, which is what a real system
        // gives a stub that saves and restores the register file.
        let code = [
            0x8B, 0x34, 0x24, // mov esi, [esp]
            0x83, 0xC6, 0x04, // add esi, 4
            0xAD, // lodsd
            0xC3, // ret
        ];
        let mut e = blob_emu32(&code);
        let f = build_thread_frame(&mut e.mem, 32, false, 0x0040_0000, 0x10_0000, 0x1000).unwrap();
        e.cpu.regs[RSP] = f.sp;
        let r = e.run();
        assert_eq!(r.stop_class, Some(StopClass::CleanExit), "{}", r.stop_reason);
        assert!(r.unsupported.is_empty(), "the chain read a mapped address, not a coverage limit: {:?}", r.unsupported);
        assert!(r.fault_rip.is_none(), "nothing faulted: {}", r.stop_reason);

        // The same code on the frame the emulator had before this model: the
        // slot holds zero, esi becomes 4, and the read faults there.
        let mut empty = blob_emu32(&code);
        let f = build_thread_frame(&mut empty.mem, 32, false, 0x0040_0000, 0x10_0000, 0x1000).unwrap();
        empty.cpu.regs[RSP] = f.sp;
        empty.mem.write_at_load(f.sp, &[0, 0, 0, 0]).unwrap();
        let r = empty.run();
        assert_ne!(r.stop_class, Some(StopClass::CleanExit), "{}", r.stop_reason);
        assert!(r.fault_rip.is_some() || !r.unsupported.is_empty(), "the read through 4 has to fail: {}", r.stop_reason);
    }

    #[test]
    fn a_return_whose_target_is_zero_is_a_stack_error_not_a_coverage_limit() {
        let e = blob_emu32(&[0xC3]);
        let r = e.run();
        assert_eq!(r.stop_class, Some(StopClass::StackError), "{}", r.stop_reason);
        assert!(r.stop_reason.contains("came from the stack"), "{}", r.stop_reason);
    }

    #[test]
    fn an_fd_maps_to_the_standard_handle_and_a_bad_one_to_invalid_handle_value() {
        let mut e = blob_emu32(&[0xC3]);
        let sp = e.cpu.regs[RSP];
        for (fd, want) in [(0u64, 0x7u64), (1, 0xB), (2, 0xF), (9, 0xFFFF_FFFF)] {
            e.mem.write_int(sp + 4, fd, 4).unwrap();
            e.dispatch_api("msvcrt.dll", "_get_osfhandle");
            assert_eq!(e.cpu.regs[RAX], want, "fd {fd}");
        }
    }

    #[test]
    fn an_invalid_handle_is_file_type_unknown_and_a_console_handle_is_char() {
        let mut e = blob_emu32(&[0xC3]);
        let sp = e.cpu.regs[RSP];
        for (h, want) in [(0xB as u64, 2u64), (0x7u64, 2), (0xFu64, 2), (0u64, 0), (0xFFFF_FFFFu64, 0), (0x40u64, 0)] {
            e.mem.write_int(sp + 4, h, 4).unwrap();
            e.dispatch_api("kernel32.dll", "GetFileType");
            assert_eq!(e.cpu.regs[RAX], want, "handle {h:#x}");
        }
        e.mem.write_int(sp + 4, 0, 4).unwrap();
        e.dispatch_api("kernel32.dll", "GetFileType");
        assert_eq!(e.cpu.last_error, 6);
    }

    #[test]
    fn beta72_crt_and_locale_stubs() {
        let mut e = blob_emu(&[0xC3]);
        e.mem.map(0x300000, PAGE * 8);
        e.cpu.regs[RCX] = 0xB;
        e.dispatch_api("kernel32.dll", "GetFileType");
        assert_eq!(e.cpu.regs[RAX], 2);
        e.dispatch_api("kernel32.dll", "IsValidCodePage");
        assert_eq!(e.cpu.regs[RAX], 1);
        e.mem.write_at_load(0x300000, b"hi\0").unwrap();
        e.cpu.regs[RSP] = 0x301000;
        e.mem.write_int(0x301028, 0x302000, 8).unwrap();
        e.mem.write_int(0x301030, 16, 8).unwrap();
        e.cpu.regs[RCX] = 0;
        e.cpu.regs[RDX] = 0;
        e.cpu.regs[8] = 0x300000;
        e.cpu.regs[9] = u64::MAX;
        e.dispatch_api("kernel32.dll", "MultiByteToWideChar");
        assert_eq!(e.cpu.regs[RAX], 3);
        assert_eq!(e.mem.read(0x302000, 6).unwrap(), vec![b'h', 0, b'i', 0, 0, 0]);
        // GetEnvironmentStringsW returns a readable block
        let hn = e.heap_next;
        e.mem.map(hn, PAGE * 2);
        e.dispatch_api("kernel32.dll", "GetEnvironmentStringsW");
        let a = e.cpu.regs[RAX];
        assert_eq!(e.mem.read_cstr(a, true, 64), "SystemRoot=C:\\Windows");
        // CorExitProcess stops the run like ExitProcess
        e.cpu.regs[RCX] = 3;
        e.dispatch_api("mscoree.dll", "CorExitProcess");
        assert!(e.stop.as_deref().unwrap_or("").contains("CorExitProcess"));
    }

    #[test]
    fn beta63_stubs_log_intent_and_stay_fake() {
        let mut e = blob_emu(&[0xC3]);
        e.mem.map(0x200000, PAGE * 8);
        // WinExec with a command line on the stack
        e.mem.write_at_load(0x200000, b"cmd.exe /c whoami\0").unwrap();
        e.cpu.regs[RCX] = 0x200000;
        e.dispatch_api("kernel32.dll", "WinExec");
        assert_eq!(e.cpu.regs[RAX], 33);
        assert!(e.report.processes.iter().any(|p| p.contains("cmd.exe /c whoami") && p.contains("fake")), "WinExec not logged: {:?}", e.report.processes);
        // URLDownloadToFile is a network event, nothing downloaded
        e.mem.write_at_load(0x201000, b"http://evil.example/x.exe\0").unwrap();
        e.mem.write_at_load(0x202000, b"C:\\Temp\\x.exe\0").unwrap();
        e.cpu.regs[RCX] = 0;
        e.cpu.regs[RDX] = 0x201000;
        e.cpu.regs[8] = 0x202000;
        e.dispatch_api("urlmon.dll", "URLDownloadToFileA");
        assert!(e.report.network.iter().any(|ev| ev.target.contains("evil.example") && ev.detail.contains("FAKE")), "download not faked: {:?}", e.report.network);
        // CreateService flags persistence
        e.mem.write_at_load(0x203000, b"svchostx\0").unwrap();
        e.mem.write_at_load(0x203100, b"UpdateSvc\0").unwrap();
        e.mem.write_at_load(0x203200, b"C:\\Temp\\x.exe\0").unwrap();
        e.cpu.regs[RCX] = 0x9999;
        e.cpu.regs[RDX] = 0x203000;
        e.cpu.regs[8] = 0x203100;
        e.cpu.regs[15] = 0x203200; // arg7 (lpBinaryPathName) spills to the emulated stack; dispatch reads arg(7)
        e.dispatch_api("advapi32.dll", "CreateServiceA");
        assert!(e.report.processes.iter().any(|p| p.contains("SERVICE PERSISTENCE")), "service not flagged: {:?}", e.report.processes);
        // recon: user/host/lang are fake
        e.mem.map(0x300000, PAGE);
        e.cpu.regs[RCX] = 0x300000;
        e.mem.map(0x310000, PAGE);
        e.cpu.regs[RDX] = 0x310000;
        e.dispatch_api("advapi32.dll", "GetUserNameA");
        assert_eq!(e.mem.read_cstr(0x300000, false, 32), "Sandbox");
        e.dispatch_api("kernel32.dll", "GetSystemDefaultLangID");
        assert_eq!(e.cpu.regs[RAX], 0x0409);
        // anti-debug probe answers not-debugged
        e.dispatch_api("ntdll.dll", "NtQueryInformationProcess");
        assert_eq!(e.cpu.regs[RAX], 0);
        assert!(e.report.unsupported.iter().all(|u| !u.contains("WinExec") && !u.contains("URLDownloadToFile") && !u.contains("CreateService") && !u.contains("GetUserName")), "new stubs must not fall through: {:?}", e.report.unsupported);
    }

    #[test]
    fn beta67_detects_injection_chain_and_stays_quiet_without_one() {
        // full chain: open -> alloc -> write -> execute in another process
        let mut e = blob_emu(&[0xC3]);
        e.mem.map(0x200000, PAGE);
        e.cpu.regs[RCX] = 0x200000;
        e.dispatch_api("kernel32.dll", "OpenProcess");
        e.dispatch_api("kernel32.dll", "VirtualAllocEx");
        e.dispatch_api("kernel32.dll", "WriteProcessMemory");
        e.dispatch_api("kernel32.dll", "CreateRemoteThread");
        let mut r = e.report;
        detect_chains(&mut r);
        assert!(r.chains.iter().any(|c| c.contains("INJECTION CHAIN")), "chain not detected: {:?}", r.chains);
        // a single write with no execute step is not a chain
        let mut e2 = blob_emu(&[0xC3]);
        e2.mem.map(0x200000, PAGE);
        e2.cpu.regs[RCX] = 0x200000;
        e2.dispatch_api("kernel32.dll", "WriteProcessMemory");
        let mut r2 = e2.report;
        detect_chains(&mut r2);
        assert!(r2.chains.is_empty(), "false chain: {:?}", r2.chains);
        // service persistence chain
        let mut e3 = blob_emu(&[0xC3]);
        e3.mem.map(0x200000, PAGE);
        e3.cpu.regs[RCX] = 0x200000;
        e3.dispatch_api("advapi32.dll", "OpenSCManagerA");
        e3.dispatch_api("advapi32.dll", "CreateServiceA");
        let mut r3 = e3.report;
        detect_chains(&mut r3);
        assert!(r3.chains.iter().any(|c| c.contains("SERVICE PERSISTENCE")), "{:?}", r3.chains);
    }

    #[test]
    fn fake_env_expansion() {
        let e = blob_emu(&[0xC3]);
        assert_eq!(e.expand_env("%APPDATA%\\x"), "C:\\Users\\Sandbox\\AppData\\Roaming\\x");
    }
    // -------- anti-debug and anti-VM patch set --------

    fn aa_emu() -> Emu {
        blob_emu(&[0xC3])
    }

    fn aa_ids(e: &Emu) -> Vec<String> {
        e.report.anti_analysis.iter().map(|h| h.id.clone()).collect()
    }

    fn aa_returned(e: &Emu, id: &str) -> Option<String> {
        e.report.anti_analysis.iter().find(|h| h.id == id).map(|h| h.returned.clone())
    }

    #[test]
    fn is_debugger_present_answers_both_ways_and_records_which() {
        let mut off = aa_emu().with_anti_analysis(false);
        off.dispatch_api("kernel32.dll", "IsDebuggerPresent");
        assert_eq!(off.cpu.regs[RAX], 1, "an analysed process reports the debugger");
        assert_eq!(aa_returned(&off, "debug.is_debugger_present").as_deref(), Some("1"));
        assert!(!off.report.anti_analysis_patched);
        let mut on = aa_emu().with_anti_analysis(true);
        on.dispatch_api("kernel32.dll", "IsDebuggerPresent");
        assert_eq!(on.cpu.regs[RAX], 0, "a clean machine reports none");
        assert_eq!(aa_returned(&on, "debug.is_debugger_present").as_deref(), Some("0"));
        assert!(on.report.anti_analysis_patched);
    }

    #[test]
    fn check_remote_debugger_writes_the_bool_at_the_callers_pointer() {
        for (patched, want) in [(false, 1u64), (true, 0u64)] {
            let mut e = aa_emu().with_anti_analysis(patched);
            e.mem.map(0x300000, PAGE);
            e.cpu.regs[RCX] = u64::MAX;
            e.cpu.regs[RDX] = 0x300000;
            e.dispatch_api("kernel32.dll", "CheckRemoteDebuggerPresent");
            assert_eq!(e.cpu.regs[RAX], 1, "the call itself succeeds either way");
            assert_eq!(e.mem.read_int(0x300000, 4).unwrap(), want, "patched {patched}");
            assert!(aa_ids(&e).contains(&"debug.check_remote_debugger".to_string()));
        }
    }

    #[test]
    fn nt_query_information_process_answers_all_three_debug_classes() {
        for (class, unpatched, patched, width) in [(7u64, u64::MAX, 0u64, 8usize), (30, 0x4, 0, 8), (31, 0, 1, 4)] {
            for (on, want) in [(false, unpatched), (true, patched)] {
                let mut e = aa_emu().with_anti_analysis(on);
                e.mem.map(0x300000, PAGE);
                e.cpu.regs[RCX] = u64::MAX;
                e.cpu.regs[RDX] = class;
                e.cpu.regs[R8] = 0x300000;
                e.dispatch_api("ntdll.dll", "NtQueryInformationProcess");
                assert_eq!(e.cpu.regs[RAX], 0, "the call succeeds");
                assert_eq!(e.mem.read_int(0x300000, width).unwrap(), want, "class {class} patched {on}");
            }
        }
        let mut e = aa_emu().with_anti_analysis(false);
        e.mem.map(0x300000, PAGE);
        e.cpu.regs[RCX] = u64::MAX;
        e.cpu.regs[RDX] = 7;
        e.cpu.regs[R8] = 0x300000;
        e.dispatch_api("ntdll.dll", "NtQueryInformationProcess");
        assert!(aa_ids(&e).contains(&"debug.nt_query_debug_port".to_string()));
    }

    #[test]
    fn a_query_class_the_emulator_does_not_model_is_not_recorded_as_a_check() {
        let mut e = aa_emu().with_anti_analysis(false);
        e.mem.map(0x300000, PAGE);
        e.cpu.regs[RCX] = u64::MAX;
        e.cpu.regs[RDX] = 0;
        e.cpu.regs[R8] = 0x300000;
        e.dispatch_api("ntdll.dll", "NtQueryInformationProcess");
        assert!(e.report.anti_analysis.is_empty(), "class 0 is not a debug check: {:?}", aa_ids(&e));
    }

    #[test]
    fn the_peb_carries_the_flag_before_the_first_instruction() {
        let mut off = aa_emu().with_anti_analysis(false);
        off.mem.map(PEB_VA, PAGE);
        off.write_aa_flags();
        assert_eq!(off.mem.read(PEB_VA + 2, 1).unwrap()[0], 1, "BeingDebugged");
        assert_eq!(off.mem.read_int(PEB_VA + 0xBC, 4).unwrap(), 0x70, "NtGlobalFlag");
        let mut on = aa_emu().with_anti_analysis(true);
        on.mem.map(PEB_VA, PAGE);
        on.write_aa_flags();
        assert_eq!(on.mem.read(PEB_VA + 2, 1).unwrap()[0], 0);
        assert_eq!(on.mem.read_int(PEB_VA + 0xBC, 4).unwrap(), 0);
    }

    #[test]
    fn a_direct_read_of_the_peb_flag_is_reported_as_a_check() {
        let mut e = aa_emu().with_anti_analysis(false);
        e.note_aa_read(PEB_VA + 2);
        assert_eq!(aa_returned(&e, "debug.peb_being_debugged").as_deref(), Some("1"));
        e.note_aa_read(PEB_VA + 0xBC);
        assert_eq!(aa_returned(&e, "debug.peb_nt_global_flag").as_deref(), Some("0x70"));
        let mut on = aa_emu().with_anti_analysis(true);
        on.note_aa_read(PEB_VA + 2);
        assert_eq!(aa_returned(&on, "debug.peb_being_debugged").as_deref(), Some("0"));
    }

    #[test]
    fn a_32_bit_process_reads_its_own_nt_global_flag_offset() {
        let mut e = blob_emu32(&[0xC3]).with_anti_analysis(false);
        e.mem.map(PEB_VA, PAGE);
        e.write_aa_flags();
        assert_eq!(e.mem.read_int(PEB_VA + 0x68, 4).unwrap(), 0x70, "32-bit NtGlobalFlag");
        assert_eq!(e.mem.read_int(PEB_VA + 0xBC, 4).unwrap(), 0, "the 64-bit offset is not this process's field");
    }

    #[test]
    fn the_heap_header_carries_the_debug_bits_only_when_the_patches_are_off() {
        let mut off = aa_emu().with_anti_analysis(false);
        off.mem.map(HEAP_VA - PAGE, PAGE * 2);
        off.write_aa_flags();
        assert_eq!(off.mem.read_int(HEAP_VA + 0x0C, 4).unwrap(), 0x5000_0062);
        assert_eq!(off.mem.read_int(HEAP_VA + 0x10, 4).unwrap(), 0x4000_0060);
        let mut on = aa_emu().with_anti_analysis(true);
        on.mem.map(HEAP_VA - PAGE, PAGE * 2);
        on.write_aa_flags();
        assert_eq!(on.mem.read_int(HEAP_VA + 0x0C, 4).unwrap(), 2);
        assert_eq!(on.mem.read_int(HEAP_VA + 0x10, 4).unwrap(), 0);
    }

    #[test]
    fn cpuid_sets_the_hypervisor_bit_and_the_vendor_only_without_the_patches() {
        let mut off = blob_emu(&[0x0F, 0xA2, 0x0F, 0xA2, 0xC3]).with_anti_analysis(false);
        off.cpu.regs[RAX] = 1;
        off.step();
        assert_ne!(off.cpu.regs[RCX] as u32 & antianalysis::CPUID_HYPERVISOR_BIT, 0, "bit 31 set");
        off.cpu.regs[RAX] = 0x4000_0000;
        off.step();
        let vendor: Vec<u8> = [off.cpu.regs[RBX] as u32, off.cpu.regs[RCX] as u32, off.cpu.regs[RDX] as u32]
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect();
        assert_eq!(String::from_utf8_lossy(&vendor), "VMwareVMware");
        assert_eq!(off.cpu.regs[RAX] as u32, antianalysis::VM_MAX_HYPERVISOR_LEAF);
        let mut on = blob_emu(&[0x0F, 0xA2, 0x0F, 0xA2, 0xC3]).with_anti_analysis(true);
        on.cpu.regs[RAX] = 1;
        on.step();
        assert_eq!(on.cpu.regs[RCX] as u32 & antianalysis::CPUID_HYPERVISOR_BIT, 0, "bit 31 clear");
        on.cpu.regs[RAX] = 0x4000_0000;
        on.step();
        assert_eq!(on.cpu.regs[RAX], 0, "the hypervisor leaf is not supported on a clean machine");
        assert!(aa_ids(&on).contains(&"vm.cpuid_hypervisor_vendor".to_string()));
    }

    #[test]
    fn rdtsc_measures_the_delta_it_returns() {
        let mut off = blob_emu(&[0x0F, 0x31, 0x0F, 0x31, 0xC3]).with_anti_analysis(false);
        off.steps = 1;
        off.step();
        let first = off.cpu.regs[RAX];
        off.steps = 2;
        off.step();
        let second = off.cpu.regs[RAX];
        assert!(second > first, "the counter advances");
        let line = aa_returned(&off, "timing.rdtsc").expect("rdtsc recorded");
        assert!(line.contains("delta"), "{line}");
        assert!(line.contains("first read"), "the first read has no delta: {line}");
        let mut on = blob_emu(&[0x0F, 0x31, 0x0F, 0x31, 0xC3]).with_anti_analysis(true);
        on.steps = 1;
        on.step();
        let clean_first = on.cpu.regs[RAX];
        on.steps = 2;
        on.step();
        let clean_delta = on.cpu.regs[RAX] - clean_first;
        let off_delta = second - first;
        assert!(off_delta > clean_delta, "the debugger rate is slower: {off_delta} vs {clean_delta}");
    }

    #[test]
    fn query_performance_counter_and_tick_count_advance_at_the_modelled_rate() {
        let mut on = aa_emu().with_anti_analysis(true);
        on.mem.map(0x300000, PAGE);
        on.cpu.regs[RCX] = 0x300000;
        on.steps = 10;
        on.dispatch_api("kernel32.dll", "QueryPerformanceCounter");
        assert_eq!(on.mem.read_int(0x300000, 8).unwrap(), 10 * antianalysis::ticks_per_step("qpc", true));
        let mut off = aa_emu().with_anti_analysis(false);
        off.mem.map(0x300000, PAGE);
        off.cpu.regs[RCX] = 0x300000;
        off.steps = 10;
        off.dispatch_api("kernel32.dll", "QueryPerformanceCounter");
        assert_eq!(off.mem.read_int(0x300000, 8).unwrap(), 10 * antianalysis::ticks_per_step("qpc", false));
        let mut t = aa_emu().with_anti_analysis(false);
        t.steps = 10;
        t.dispatch_api("kernel32.dll", "GetTickCount");
        assert_eq!(t.cpu.regs[RAX], 10 * antianalysis::ticks_per_step("tick", false));
    }

    fn open_key(e: &mut Emu, hive: u64, sub: &str) -> (u64, u64) {
        e.mem.map(0x300000, PAGE);
        e.mem.write(0x300000, &format!("{sub}\0").into_bytes()).unwrap();
        e.cpu.regs[RCX] = hive;
        e.cpu.regs[RDX] = 0x300000;
        e.cpu.regs[R8] = 0;
        e.cpu.regs[R9] = 0x2000_0019;
        e.cpu.regs[RSP] -= 0x48;
        e.mem.write_int(e.cpu.regs[RSP] + 0x28, 0x310000, 8).unwrap();
        e.mem.map(0x310000, PAGE);
        e.dispatch_api("advapi32.dll", "RegOpenKeyExA");
        (e.cpu.regs[RAX], e.mem.read_int(0x310000, 8).unwrap_or(u64::MAX))
    }

    #[test]
    fn a_vm_service_key_opens_only_without_the_patches() {
        let mut off = aa_emu().with_anti_analysis(false);
        let (status, _h) = open_key(&mut off, 0x8000_0002, "SYSTEM\\CurrentControlSet\\Services\\VBoxGuest");
        assert_eq!(status, 0, "the artifact key opens in an analysed process");
        assert_eq!(aa_returned(&off, "vm.registry_key").as_deref(), Some("opened (VirtualBox artifact)"));
        let mut on = aa_emu().with_anti_analysis(true);
        let (status, _h) = open_key(&mut on, 0x8000_0002, "SYSTEM\\CurrentControlSet\\Services\\VBoxGuest");
        assert_eq!(status, 2, "ERROR_FILE_NOT_FOUND on a clean machine");
        assert_eq!(on.cpu.last_error, 2);
        assert!(aa_returned(&on, "vm.registry_key").unwrap().contains("VirtualBox"));
    }

    #[test]
    fn an_ordinary_key_is_untouched_by_the_patch_set() {
        let mut e = aa_emu().with_anti_analysis(true);
        let (status, _h) = open_key(&mut e, 0x8000_0002, "SYSTEM\\CurrentControlSet\\Services\\Tcpip");
        assert_eq!(status, 0, "a normal key still opens");
        assert!(e.report.anti_analysis.is_empty(), "{:?}", aa_ids(&e));
    }

    #[test]
    fn the_bios_vendor_is_served_through_the_key_the_sample_opened() {
        for (on, want) in [(false, "innotek GmbH"), (true, "ASUSTeK COMPUTER INC.")] {
            let mut e = aa_emu().with_anti_analysis(on);
            let (status, h) = open_key(&mut e, 0x8000_0002, "HARDWARE\\DESCRIPTION\\System\\BIOS");
            assert_eq!(status, 0, "the BIOS key exists on both machines");
            e.mem.map(0x320000, PAGE);
            e.mem.write(0x320000, b"BIOSVendor\0").unwrap();
            e.mem.map(0x330000, PAGE);
            e.mem.map(0x340000, PAGE);
            e.cpu.regs[RCX] = h;
            e.cpu.regs[RDX] = 0x320000;
            e.cpu.regs[R8] = 0;
            e.cpu.regs[R9] = 0;
            e.cpu.regs[RSP] -= 0x48;
            e.mem.write_int(e.cpu.regs[RSP] + 0x28, 0x330000, 8).unwrap();
            e.mem.write_int(e.cpu.regs[RSP] + 0x30, 0x340000, 8).unwrap();
            e.dispatch_api("advapi32.dll", "RegQueryValueExA");
            assert_eq!(e.cpu.regs[RAX], 0, "the value is present");
            let got = e.mem.read_cstr(0x330000, false, 256);
            assert_eq!(got, want, "patched {on}");
            assert!(aa_ids(&e).contains(&"vm.bios_vendor".to_string()));
        }
    }

    #[test]
    fn a_guest_driver_file_exists_only_in_the_analysed_process() {
        let path = "C:\\Windows\\System32\\drivers\\VBoxMouse.sys";
        let mut off = aa_emu().with_anti_analysis(false);
        off.mem.map(0x300000, PAGE);
        off.mem.write(0x300000, &format!("{path}\0").into_bytes()).unwrap();
        off.cpu.regs[RCX] = 0x300000;
        off.cpu.regs[RDX] = 0x8000_0000;
        off.dispatch_api("kernel32.dll", "CreateFileA");
        assert_ne!(off.cpu.regs[RAX], u64::MAX, "the artifact file opens");
        assert!(aa_returned(&off, "vm.driver_file").unwrap().contains("VirtualBox"));
        let mut on = aa_emu().with_anti_analysis(true);
        on.mem.map(0x300000, PAGE);
        on.mem.write(0x300000, &format!("{path}\0").into_bytes()).unwrap();
        on.cpu.regs[RCX] = 0x300000;
        on.cpu.regs[RDX] = 0x8000_0000;
        on.dispatch_api("kernel32.dll", "CreateFileA");
        assert_eq!(on.cpu.regs[RAX], u64::MAX, "not on a clean machine");
        assert!(aa_returned(&on, "vm.driver_file").unwrap().contains("INVALID_HANDLE_VALUE"));
    }

    #[test]
    fn a_vm_service_name_does_not_open_on_a_clean_machine() {
        let mut on = aa_emu().with_anti_analysis(true);
        on.mem.map(0x300000, PAGE);
        on.mem.write(0x300000, b"SCM\0").unwrap();
        on.mem.write(0x300010, b"VBoxService\0").unwrap();
        on.cpu.regs[RCX] = 0x300000;
        on.cpu.regs[RDX] = 0x300010;
        on.cpu.regs[R8] = 0x2000_0019;
        on.dispatch_api("advapi32.dll", "OpenServiceA");
        assert_eq!(on.cpu.regs[RAX], 0, "no handle");
        assert_eq!(on.cpu.last_error, 1060);
        assert!(aa_returned(&on, "vm.service_name").unwrap().contains("VirtualBox"));
        let mut off = aa_emu().with_anti_analysis(false);
        off.mem.map(0x300000, PAGE);
        off.mem.write(0x300000, b"SCM\0").unwrap();
        off.mem.write(0x300010, b"VBoxService\0").unwrap();
        off.cpu.regs[RCX] = 0x300000;
        off.cpu.regs[RDX] = 0x300010;
        off.cpu.regs[R8] = 0x2000_0019;
        off.dispatch_api("advapi32.dll", "OpenServiceA");
        assert_ne!(off.cpu.regs[RAX], 0, "the service exists in the analysed process");
    }

    #[test]
    fn the_adapter_mac_prefix_is_the_vendors_oui_each_way() {
        for (on, want) in [(false, [0x08u8, 0x00, 0x27]), (true, [0x3c, 0x97, 0x0e])] {
            let mut e = aa_emu().with_anti_analysis(on);
            e.mem.map(0x300000, PAGE);
            e.mem.write_int(0x300000, 1024, 4).unwrap();
            e.cpu.regs[RCX] = 0x300100;
            e.cpu.regs[RDX] = 0x300000;
            e.mem.map(0x300100, PAGE);
            e.dispatch_api("iphlpapi.dll", "GetAdaptersInfo");
            assert_eq!(e.cpu.regs[RAX], 0, "one adapter returned");
            assert_eq!(e.mem.read_int(0x300100 + 404, 4).unwrap(), 6, "AddressLength");
            let mac = e.mem.read(0x300100 + 408, 3).unwrap();
            assert_eq!(mac, want, "patched {on}");
            assert!(aa_returned(&e, "vm.mac_prefix").is_some());
        }
    }

    #[test]
    fn the_volume_label_is_the_disk_string_a_vm_check_reads() {
        for (on, want) in [(false, "VBOX HARDDISK"), (true, "Samsung SSD 870")] {
            let mut e = aa_emu().with_anti_analysis(on);
            e.mem.map(0x300000, PAGE);
            e.mem.write(0x300000, b"C:\\\0").unwrap();
            e.mem.map(0x300100, PAGE);
            e.mem.map(0x300200, PAGE);
            e.cpu.regs[RCX] = 0x300000;
            e.cpu.regs[RDX] = 0x300100;
            e.cpu.regs[R8] = 64;
            e.cpu.regs[R9] = 0;
            e.cpu.regs[RSP] -= 0x48;
            e.mem.write_int(e.cpu.regs[RSP] + 0x28, 0, 8).unwrap();
            e.mem.write_int(e.cpu.regs[RSP] + 0x30, 0, 8).unwrap();
            e.mem.write_int(e.cpu.regs[RSP] + 0x38, 0x300200, 8).unwrap();
            e.mem.write_int(e.cpu.regs[RSP] + 0x40, 64, 8).unwrap();
            e.dispatch_api("kernel32.dll", "GetVolumeInformationW");
            assert_eq!(e.cpu.regs[RAX], 1);
            assert_eq!(e.mem.read_cstr(0x300100, true, 64), want, "patched {on}");
            assert!(aa_returned(&e, "vm.disk_string").unwrap().contains(want));
        }
    }

    #[test]
    fn the_smbios_table_reads_as_not_measured_not_as_a_clean_machine() {
        let mut e = aa_emu().with_anti_analysis(true);
        e.cpu.regs[RCX] = 0x5253_4D42;
        e.cpu.regs[RDX] = 0;
        e.cpu.regs[R8] = 0x300000;
        e.cpu.regs[R9] = 0;
        e.dispatch_api("kernel32.dll", "GetSystemFirmwareTable");
        assert_eq!(e.cpu.regs[RAX], 0, "the table is not produced");
        let h = e.report.anti_analysis.iter().find(|h| h.id == "vm.smbios_table").expect("recorded");
        assert_eq!(h.modelled, antianalysis::Modelled::NotMeasured);
        assert!(h.returned.contains("not modelled"));
    }

    #[test]
    fn one_check_recorded_once_however_often_the_sample_asks() {
        let mut e = aa_emu().with_anti_analysis(false);
        for _ in 0..5 {
            e.dispatch_api("kernel32.dll", "IsDebuggerPresent");
        }
        assert_eq!(e.report.anti_analysis.len(), 1, "{:?}", aa_ids(&e));
    }

    #[test]
    fn the_comparison_names_the_checks_that_fired_in_each_run() {
        let mut off = aa_emu().with_anti_analysis(false);
        off.dispatch_api("kernel32.dll", "IsDebuggerPresent");
        let mut on = aa_emu().with_anti_analysis(true);
        on.dispatch_api("kernel32.dll", "IsDebuggerPresent");
        let t = antianalysis::compare_text(&off.report, &on.report);
        assert!(t.contains("debug.is_debugger_present"), "{t}");
        assert!(t.contains("unpatched run"), "{t}");
        assert!(t.contains("patched run"), "{t}");
        assert!(t.contains("1"), "the unpatched answer is printed");
    }

    #[test]
    fn a_file_that_asks_nothing_says_so_instead_of_claiming_a_pass() {
        let off = aa_emu().with_anti_analysis(false);
        let on = aa_emu().with_anti_analysis(true);
        let t = antianalysis::compare_text(&off.report, &on.report);
        assert!(t.contains("no anti-debug or anti-VM check fired"), "{t}");
        assert!(t.contains("not a pass"), "{t}");
    }

}

#[cfg(test)]
mod crt_format_tests {
    use super::*;

    fn run(fmt: &str, args: &[u32], wide_str: &str, narrow_str: &str) -> Result<String, char> {
        let mut m = Memory::default();
        m.map(0x1000, 0x2000);
        for (i, a) in args.iter().enumerate() {
            m.write_int(0x1000 + 4 * i as u64, *a as u64, 4).unwrap();
        }
        for (i, u) in wide_str.encode_utf16().enumerate() {
            m.write_int(0x2000 + 2 * i as u64, u as u64, 2).unwrap();
        }
        for (i, b) in narrow_str.bytes().enumerate() {
            m.write_int(0x2800 + i as u64, b as u64, 1).unwrap();
        }
        crt_format(&m, fmt, 0x1000, true)
    }

    #[test]
    fn a_decimal_conversion_prints_a_signed_number() {
        assert_eq!(run("%d.%d", &[10, 0xFFFF_FFFF], "", ""), Ok("10.-1".to_string()));
    }

    #[test]
    fn a_zero_padded_width_pads_the_digits_and_keeps_the_sign_in_front() {
        assert_eq!(run("%04d", &[7], "", ""), Ok("0007".to_string()));
        assert_eq!(run("%04d", &[0xFFFF_FFFD], "", ""), Ok("-003".to_string()));
    }

    #[test]
    fn a_plain_s_in_the_wide_function_reads_a_wide_string() {
        assert_eq!(run("%s>", &[0x2000], "C:\\x", ""), Ok("C:\\x>".to_string()));
    }

    #[test]
    fn an_hs_conversion_reads_a_narrow_string() {
        assert_eq!(run("%hs", &[0x2800], "", "dir"), Ok("dir".to_string()));
    }

    #[test]
    fn a_null_string_pointer_prints_null_in_brackets() {
        assert_eq!(run("%s", &[0], "", ""), Ok("(null)".to_string()));
    }

    #[test]
    fn a_char_conversion_prints_one_character() {
        assert_eq!(run("%c%c", &[0x41, 0x42], "", ""), Ok("AB".to_string()));
    }

    #[test]
    fn unsigned_and_hex_conversions_print_the_value_as_unsigned() {
        assert_eq!(run("%u", &[0xFFFF_FFFF], "", ""), Ok("4294967295".to_string()));
        assert_eq!(run("%x %X", &[255, 255], "", ""), Ok("ff FF".to_string()));
    }

    #[test]
    fn a_percent_percent_prints_one_percent_and_takes_no_argument() {
        assert_eq!(run("100%% %d", &[5], "", ""), Ok("100% 5".to_string()));
    }

    #[test]
    fn a_left_aligned_width_pads_on_the_right() {
        assert_eq!(run("%-4d|", &[7], "", ""), Ok("7   |".to_string()));
    }

    #[test]
    fn a_conversion_that_is_not_implemented_is_reported_not_skipped() {
        assert_eq!(run("%f", &[0], "", ""), Err('f'));
    }
}

#[cfg(test)]
mod declared_arity_tests {
    use super::*;

    #[test]
    fn a_declared_count_is_pinned_to_its_prototype() {
        for (dll, name, args) in [
            ("kernel32.dll", "GetEnvironmentVariableW", 3),
            ("kernel32.dll", "GetCurrentDirectoryW", 2),
            ("kernel32.dll", "SetEnvironmentVariableW", 2),
            ("kernel32.dll", "GetModuleFileNameW", 3),
            ("advapi32.dll", "RegQueryValueExW", 6),
            ("kernel32.dll", "GetFullPathNameW", 4),
            ("kernel32.dll", "GetUserDefaultLCID", 0),
            ("kernel32.dll", "GetConsoleTitleW", 2),
        ] {
            assert_eq!(declared_args(dll, name), Some(args), "{name}");
        }
    }

    #[test]
    fn a_variadic_callee_is_never_cut_to_a_count() {
        assert_eq!(call_arg_count("msvcrt.dll", "printf"), None);
        assert_eq!(call_arg_count("kernel32.dll", "GetFileType"), Some(1));
        assert_eq!(call_arg_count("kernel32.dll", "NoSuchApiAnywhere"), None);
    }

    #[test]
    fn the_two_names_that_arrived_with_no_declaration_now_remove_their_arguments() {
        assert_eq!(declared_args("kernel32.dll", "GetConsoleScreenBufferInfo"), Some(2));
        assert_eq!(declared_args("winbrand.dll", "BrandingFormatString"), Some(1));
    }

    #[test]
    fn the_names_the_second_run_reached_carry_their_documented_counts() {        for (dll, name, args) in [
            ("kernel32.dll", "FormatMessageW", 7),
            ("kernel32.dll", "GetVersion", 0),
            ("ntdll.dll", "NtClose", 1),
            ("ntdll.dll", "NtQueryInformationToken", 5),
            ("advapi32.dll", "RegCreateKeyExW", 9),
            ("kernel32.dll", "ReadConsoleW", 5),
            ("kernel32.dll", "SetConsoleInputExeNameW", 1),
            ("ntdll.dll", "NtOpenThreadToken", 4),
        ] {
            assert_eq!(declared_args(dll, name), Some(args), "{name}");
        }
    }


}

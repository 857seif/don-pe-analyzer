//! Original-entry tracker over an event stream: writes and instruction fetches.
//! Log only, it never stops a run and never claims an entry. A candidate is a
//! first fetch into a filled range from outside it after a quiet window; each
//! candidate then gets a fill test and a decode test and the result is a record
//! for a human or a verdict layer to read.
//!
//! TUNED, NOT DERIVED. The two thresholds below are guesses chosen for these
//! samples, not values with a theory behind them:
//!   FILL_BYTES  = 0x1000   one page of distinct bytes written into a range
//!   QUIET_STEPS = 100_000  no write to the range for this many steps
//! ALLOC_BLOCK   = 0x10000  outside the image, writes are grouped by 64 KB block,
//!                          the allocation granularity, since the emulator does not
//!                          yet report allocation extents as a structured list.
use std::collections::{BTreeMap, HashSet};

pub const FILL_BYTES: u64 = 0x1000;
pub const QUIET_STEPS: u64 = 100_000;
pub const ALLOC_BLOCK: u64 = 0x10000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RangeKind {
    Image(String),
    Alloc,
}

#[derive(Debug, Clone)]
pub struct RangeState {
    pub lo: u64,
    pub hi: u64,
    pub kind: RangeKind,
    bytes: HashSet<u64>,
    pub filled_at: Option<u64>,
    pub last_write: u64,
    pub writers: BTreeMap<u64, u64>, // writer rip page -> stores
}

#[derive(Debug, Clone)]
pub struct Candidate {
    pub step: u64,
    pub from_rip: u64,
    pub target: u64,
    pub range_lo: u64,
    pub range_hi: u64,
    pub kind: RangeKind,
    pub filled_bytes: u64,
    pub quiet_steps: u64,
    pub fill_ok: bool,
    pub decode: DecodeResult,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeResult {
    /// followed `hops` trampolines to a landing that is not a trampoline
    Landing { hops: u32, landing: u64 },
    /// the chain did not settle (loop, unreadable bytes, or too long)
    Unstable(String),
}

pub struct Tracker {
    image: Vec<(String, u64, u64, bool)>, // name, lo, hi, executable
    ranges: BTreeMap<u64, RangeState>,
    pub candidates: Vec<Candidate>,
    pub events_seen: u64,
}

impl Tracker {
    pub fn new(image: Vec<(String, u64, u64, bool)>) -> Self {
        Tracker { image, ranges: BTreeMap::new(), candidates: Vec::new(), events_seen: 0 }
    }

    fn range_for(&self, va: u64) -> (u64, u64, RangeKind) {
        if let Some((n, lo, hi, _)) = self.image.iter().find(|(_, lo, hi, x)| *x && va >= *lo && va < *hi) {
            return (*lo, *hi, RangeKind::Image(n.clone()));
        }
        let lo = va & !(ALLOC_BLOCK - 1);
        (lo, lo + ALLOC_BLOCK, RangeKind::Alloc)
    }

    pub fn write(&mut self, step: u64, rip: u64, va: u64, len: u64) {
        self.events_seen += 1;
        let (lo, hi, kind) = self.range_for(va);
        // Writes into data sections are not tracked: only executable image ranges and allocations.
        if matches!(kind, RangeKind::Alloc) && self.image.iter().any(|(_, l, h, _)| va >= *l && va < *h) {
            return;
        }
        let st = self.ranges.entry(lo).or_insert_with(|| RangeState {
            lo, hi, kind, bytes: HashSet::new(), filled_at: None, last_write: step, writers: BTreeMap::new(),
        });
        for b in 0..len.min(64) {
            st.bytes.insert(va + b);
        }
        st.last_write = step;
        *st.writers.entry(rip & !0xfff).or_insert(0) += 1;
        if st.filled_at.is_none() && st.bytes.len() as u64 >= FILL_BYTES {
            st.filled_at = Some(step);
        }
    }

    /// An instruction fetch. `read` returns memory bytes for the decode test.
    pub fn fetch(&mut self, step: u64, rip: u64, prev_rip: u64, read: &dyn Fn(u64, usize) -> Option<Vec<u8>>) {
        self.events_seen += 1;
        let hit = self.ranges.range(..=rip).next_back().map(|(_, s)| s.clone());
        let Some(st) = hit else { return };
        if rip < st.lo || rip >= st.hi || st.filled_at.is_none() {
            return;
        }
        let from_outside = prev_rip < st.lo || prev_rip >= st.hi;
        let quiet = step.saturating_sub(st.last_write);
        if !from_outside || quiet < QUIET_STEPS {
            return;
        }
        if self.candidates.iter().any(|c| c.range_lo == st.lo) {
            return; // first entry only
        }
        let filled = st.bytes.len() as u64;
        self.candidates.push(Candidate {
            step, from_rip: prev_rip, target: rip, range_lo: st.lo, range_hi: st.hi, kind: st.kind.clone(),
            filled_bytes: filled, quiet_steps: quiet, fill_ok: filled >= FILL_BYTES,
            decode: follow_trampolines(rip, read),
        });
    }

    pub fn ranges(&self) -> impl Iterator<Item = &RangeState> {
        self.ranges.values()
    }
    pub fn bytes_written(&self, r: &RangeState) -> u64 {
        r.bytes.len() as u64
    }
}

/// Decode test: follow `jmp rel`, `jmp imm` and `push imm; ret` for up to 8 hops and
/// report where the chain settles. Conditional branches, indirect jumps and
/// unreadable bytes make the chain unstable, which is a result and not a guess.
pub fn follow_trampolines(start: u64, read: &dyn Fn(u64, usize) -> Option<Vec<u8>>) -> DecodeResult {
    use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic};
    let mut at = start;
    let mut seen = HashSet::new();
    for hops in 0..8u32 {
        if !seen.insert(at) {
            return DecodeResult::Unstable(format!("loop at {at:#x}"));
        }
        let Some(b) = read(at, 16) else { return DecodeResult::Unstable(format!("unreadable at {at:#x}")) };
        let bits = if at > u32::MAX as u64 { 64 } else { 32 };
        let mut d = Decoder::with_ip(bits, &b, at, DecoderOptions::NONE);
        let i = d.decode();
        if i.is_invalid() {
            return DecodeResult::Unstable(format!("undecodable at {at:#x}"));
        }
        match (i.mnemonic(), i.flow_control()) {
            (Mnemonic::Jmp, FlowControl::UnconditionalBranch) if i.near_branch_target() != 0 => {
                at = i.near_branch_target();
            }
            (Mnemonic::Push, _) if i.op0_kind() == iced_x86::OpKind::Immediate32 || i.op0_kind() == iced_x86::OpKind::Immediate32to64 => {
                let v = i.immediate(0);
                let mut d2 = Decoder::with_ip(bits, &b[i.len()..], at + i.len() as u64, DecoderOptions::NONE);
                let r = d2.decode();
                if r.mnemonic() == Mnemonic::Ret {
                    at = v & if bits == 32 { 0xFFFF_FFFF } else { u64::MAX };
                } else {
                    return DecodeResult::Landing { hops, landing: at };
                }
            }
            (Mnemonic::Jmp, _) | (Mnemonic::Call, _) => {
                return DecodeResult::Unstable(format!("indirect transfer at {at:#x}"));
            }
            _ => return DecodeResult::Landing { hops, landing: at },
        }
    }
    DecodeResult::Unstable("more than 8 hops".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mem(map: Vec<(u64, Vec<u8>)>) -> impl Fn(u64, usize) -> Option<Vec<u8>> {
        move |va, n| {
            for (b, d) in &map {
                if va >= *b && va < *b + d.len() as u64 {
                    let o = (va - *b) as usize;
                    let mut v = d[o..(o + n).min(d.len())].to_vec();
                    v.resize(n, 0x90);
                    return Some(v);
                }
            }
            None
        }
    }

    #[test]
    fn a_filled_range_entered_from_outside_after_a_quiet_window_is_a_candidate() {
        let mut t = Tracker::new(vec![(".text".into(), 0x401000, 0x405000, true)]);
        for i in 0..0x1000u64 {
            t.write(10 + i, 0x500000, 0x401000 + i, 1);
        }
        let m = mem(vec![(0x401000, vec![0x55, 0x8b, 0xec, 0x90])]);
        t.fetch(10 + 0xFFF + QUIET_STEPS - 1, 0x401000, 0x500010, &m);
        assert!(t.candidates.is_empty(), "the quiet window is not over yet");
        t.fetch(10 + 0x1000 + QUIET_STEPS + 5, 0x401000, 0x500010, &m);
        assert_eq!(t.candidates.len(), 1);
        assert!(t.candidates[0].fill_ok);
        assert_eq!(t.candidates[0].decode, DecodeResult::Landing { hops: 0, landing: 0x401000 });
    }

    #[test]
    fn an_entry_from_inside_the_range_is_not_a_candidate() {
        let mut t = Tracker::new(vec![(".text".into(), 0x401000, 0x405000, true)]);
        for i in 0..0x1000u64 {
            t.write(i, 0x500000, 0x401000 + i, 1);
        }
        let m = mem(vec![(0x401000, vec![0x90; 16])]);
        t.fetch(0x1000 + QUIET_STEPS + 1, 0x401010, 0x401008, &m);
        assert!(t.candidates.is_empty());
    }

    #[test]
    fn an_unfilled_range_is_never_a_candidate() {
        let mut t = Tracker::new(vec![(".text".into(), 0x401000, 0x405000, true)]);
        for i in 0..0x800u64 {
            t.write(i, 0x500000, 0x401000 + i, 1);
        }
        let m = mem(vec![(0x401000, vec![0x90; 16])]);
        t.fetch(0x800 + QUIET_STEPS + 1, 0x401000, 0x500000, &m);
        assert!(t.candidates.is_empty());
    }

    #[test]
    fn fresh_allocations_are_tracked_like_image_ranges() {
        let mut t = Tracker::new(vec![(".text".into(), 0x401000, 0x402000, true)]);
        for i in 0..0x1000u64 {
            t.write(i, 0x401100, 0x5000000 + i, 1);
        }
        let m = mem(vec![(0x5000000, vec![0x90; 16])]);
        t.fetch(0x1000 + QUIET_STEPS + 1, 0x5000000, 0x401100, &m);
        assert_eq!(t.candidates.len(), 1);
        assert_eq!(t.candidates[0].kind, RangeKind::Alloc);
    }

    #[test]
    fn the_decode_test_follows_a_push_ret_trampoline_to_its_landing() {
        // 0x1000: push 0x2000; ret    0x2000: jmp 0x3000    0x3000: nop
        let m = mem(vec![
            (0x1000, vec![0x68, 0x00, 0x20, 0x00, 0x00, 0xc3]),
            (0x2000, vec![0xe9, 0xfb, 0x0f, 0x00, 0x00]),
            (0x3000, vec![0x90]),
        ]);
        assert_eq!(follow_trampolines(0x1000, &m), DecodeResult::Landing { hops: 2, landing: 0x3000 });
    }

    #[test]
    fn a_loop_is_reported_as_unstable_not_guessed() {
        let m = mem(vec![(0x1000, vec![0xeb, 0xfe])]); // jmp $
        assert!(matches!(follow_trampolines(0x1000, &m), DecodeResult::Unstable(_)));
    }

    /// The layout of the Themida sample: packed original sections that the run never
    /// writes, a big zero-filled RWX section the protector fills, and the protector's
    /// own code section. The event stream here is the shape the emulator hooks must
    /// provide: step-numbered stores, and a fetch event when rip crosses regions.
    fn themida_shape() -> Tracker {
        Tracker::new(vec![
            ("".into(), 0x401000, 0x410000, true),            // packed original code, never written
            (".themida".into(), 0x41a000, 0x834000, true),   // zero-filled RWX
            (".boot".into(), 0x834000, 0xac4000, true),      // the protector's code
        ])
    }

    #[test]
    fn protector_writes_into_the_zero_filled_section_then_a_fetch_is_a_candidate() {
        let mut t = themida_shape();
        let mut step = 0u64;
        for i in 0..0x3000u64 {
            step += 3;
            t.write(step, 0x834100, 0x41a000 + i, 1);
        }
        let m = mem(vec![(0x41a000, vec![0xe9, 0xfb, 0x0f, 0x00, 0x00]), (0x41b000, vec![0x55, 0x8b, 0xec])]);
        t.fetch(step + QUIET_STEPS + 1, 0x41a000, 0x834200, &m);
        assert_eq!(t.candidates.len(), 1);
        let c = &t.candidates[0];
        assert_eq!(c.kind, RangeKind::Image(".themida".into()));
        assert!(c.fill_ok && c.filled_bytes == 0x3000);
        assert_eq!(c.decode, DecodeResult::Landing { hops: 1, landing: 0x41b000 });
    }

    #[test]
    fn original_sections_that_were_never_written_never_produce_a_candidate() {
        // In the real trace the original sections received no write at all. However
        // many fetches land there, the tracker must stay silent: a candidate from a
        // range nothing filled would be a confident wrong answer.
        let mut t = themida_shape();
        for i in 0..0x3000u64 {
            t.write(i, 0x834100, 0x41a000 + i, 1); // the protector fills .themida only
        }
        let m = mem(vec![(0x401000, vec![0x55, 0x8b, 0xec, 0x90])]);
        for k in 0..50u64 {
            t.fetch(0x3000 + QUIET_STEPS * (k + 2), 0x401000 + k, 0x834300, &m);
        }
        assert!(t.candidates.is_empty(), "{:?}", t.candidates);
        assert!(t.ranges().all(|r| r.lo != 0x401000), "an unwritten range must not even exist");
    }

    #[test]
    fn a_fetch_before_the_fill_or_inside_the_quiet_window_is_not_a_candidate() {
        let mut t = themida_shape();
        let m = mem(vec![(0x41a000, vec![0x90; 16])]);
        for i in 0..0x800u64 {
            t.write(i, 0x834100, 0x41a000 + i, 1);
        }
        t.fetch(0x800 + QUIET_STEPS + 10, 0x41a000, 0x834200, &m); // not filled
        for i in 0x800..0x1800u64 {
            t.write(0x800 + QUIET_STEPS + 20 + i, 0x834100, 0x41a000 + i, 1);
        }
        t.fetch(0x800 + QUIET_STEPS + 20 + 0x1800 + 5, 0x41a000, 0x834200, &m); // quiet window not over
        assert!(t.candidates.is_empty());
    }
}

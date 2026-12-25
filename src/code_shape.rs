//! What a decode has to look like before it is called code.
//!
//! A stream can terminate cleanly and still decode to the wrong bytes, so each
//! codec asks for two more things than the stream's own end marker: the output
//! has to carry the entropy of code rather than of compressed data, and its
//! relative call and jump targets have to land on instructions.
//!
//! Measured on the samples in hand: decoded FSG and Petite come out at 4.86 and
//! 6.69 bits per byte with 0.58 and 0.53 of their targets on an instruction
//! boundary, while the packed bytes they came from sit at 7.84 and 7.98 with
//! 0.30 and 0.36. A linear sweep alone does not separate them - x86 decodes 96
//! to 99% of random bytes as instructions - so coverage is only a floor here.

use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, OpKind};

/// Highest entropy a decode may carry, in bits per byte. Real code measured at
/// 4.86 and 6.69; compressed data at 7.84 and 7.98.
pub const ENTROPY_MAX: f64 = 7.4;

/// Lowest share of relative call and jump targets that must land on an
/// instruction. Real code measured at 0.53 and 0.58; garbage at 0.30 and 0.36.
pub const BOUNDARY_MIN: f64 = 0.45;

/// Lowest share of the range a linear sweep has to cover. Real code measured at
/// 0.985 and 0.999; random bytes reach 0.966, so this only catches truncation.
pub const COVERAGE_MIN: f64 = 0.90;

/// What a linear sweep of a range found.
#[derive(Debug, Clone, PartialEq)]
pub struct CodeShape {
    pub instructions: usize,
    pub covered: usize,
    pub total: usize,
    pub calls_on_boundary: usize,
    pub calls: usize,
    pub entropy: f64,
}

impl CodeShape {
    pub fn coverage(&self) -> f64 {
        if self.total == 0 {
            0.0
        } else {
            self.covered as f64 / self.total as f64
        }
    }

    pub fn boundary(&self) -> f64 {
        if self.calls == 0 {
            0.0
        } else {
            self.calls_on_boundary as f64 / self.calls as f64
        }
    }

    /// Whether this is code by the two gates, with coverage as a floor.
    pub fn is_code(&self) -> bool {
        self.coverage() >= COVERAGE_MIN && self.entropy <= ENTROPY_MAX && self.boundary() >= BOUNDARY_MIN
    }

    /// One line saying what the gates saw, for the unpack report.
    pub fn summary(&self) -> String {
        format!(
            "entropy {:.2} (gate {:.2}), call targets on an instruction {:.1}% (gate {:.0}%), coverage {:.1}% (floor {:.0}%)",
            self.entropy,
            ENTROPY_MAX,
            self.boundary() * 100.0,
            BOUNDARY_MIN * 100.0,
            self.coverage() * 100.0,
            COVERAGE_MIN * 100.0
        )
    }
}

/// Shannon entropy of a range, in bits per byte.
pub fn entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for b in bytes {
        counts[*b as usize] += 1;
    }
    let n = bytes.len() as f64;
    let mut h = 0.0;
    for c in counts.iter() {
        if *c > 0 {
            let p = *c as f64 / n;
            h -= p * p.log2();
        }
    }
    h
}

/// Sweep `code`, which sits at `base` in the image, one instruction at a time.
pub fn sweep(code: &[u8], base: u64) -> CodeShape {
    let mut dec = Decoder::with_ip(32, code, base, DecoderOptions::NONE);
    let mut insn = Instruction::default();
    let mut starts: Vec<u64> = Vec::new();
    let mut calls: Vec<u64> = Vec::new();
    let mut covered = 0usize;
    let mut instructions = 0usize;
    while dec.can_decode() {
        dec.decode_out(&mut insn);
        if insn.is_invalid() {
            continue;
        }
        instructions += 1;
        starts.push(insn.ip());
        covered += insn.len();
        let flow = insn.flow_control();
        if (flow == FlowControl::Call || flow == FlowControl::UnconditionalBranch || flow == FlowControl::ConditionalBranch)
            && (insn.op0_kind() == OpKind::NearBranch32 || insn.op0_kind() == OpKind::NearBranch16)
        {
            calls.push(insn.near_branch_target());
        }
    }
    starts.sort_unstable();
    let on_boundary = calls.iter().filter(|t| starts.binary_search(t).is_ok()).count();
    CodeShape {
        instructions,
        covered,
        total: code.len(),
        calls_on_boundary: on_boundary,
        calls: calls.len(),
        entropy: entropy(code),
    }
}

/// The targets of every relative `call` and `jmp` a decoded sweep of `code`
/// finds, with `code` starting at `base`.
///
/// A byte scan for `E8`/`E9` is not the same measurement: an immediate or a
/// table entry that happens to hold those bytes is not an instruction, and on
/// the Petite 2.2 samples those bytes outnumber the real calls badly enough to
/// drag a containment figure from 0.711 down to 0.380. Codecs that ask how many
/// targets land inside a decoded range should ask this, not a byte scan.
pub fn relative_targets(code: &[u8], base: u64) -> Vec<u64> {
    let mut dec = Decoder::with_ip(32, code, base, DecoderOptions::NONE);
    let mut insn = Instruction::default();
    let mut out = Vec::new();
    while dec.can_decode() {
        dec.decode_out(&mut insn);
        if insn.is_invalid() {
            continue;
        }
        let flow = insn.flow_control();
        if (flow == FlowControl::Call || flow == FlowControl::UnconditionalBranch || flow == FlowControl::ConditionalBranch)
            && (insn.op0_kind() == OpKind::NearBranch32 || insn.op0_kind() == OpKind::NearBranch16)
        {
            out.push(insn.near_branch_target());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A deterministic byte stream that is not code, in the shape a wrong decode
    /// would have: high entropy and call targets that land nowhere.
    fn noise(n: usize) -> Vec<u8> {
        let mut seed = 0x1234_5678u32;
        (0..n)
            .map(|_| {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (seed >> 16) as u8
            })
            .collect()
    }

    #[test]
    fn a_real_decode_passes_both_gates() {
        // tests/fixtures/fsg20_fsg.exe is the FSG 2.0 packer packed with FSG 2.0.
        let file = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/fsg20_fsg.exe")).unwrap();
        let d = crate::fsg_unpack::decode_pe(&file).expect("the fixture decodes");
        let shape = sweep(&d.out, 0x1000);
        assert!(shape.is_code(), "the real decode fell below the gate: {}", shape.summary());
        assert!(shape.entropy <= ENTROPY_MAX, "{}", shape.summary());
        assert!(shape.boundary() >= BOUNDARY_MIN, "{}", shape.summary());
    }

    #[test]
    fn a_stream_of_noise_does_not_pass_the_gates() {
        let shape = sweep(&noise(0x4000), 0x1000);
        assert!(!shape.is_code(), "noise passed the gate: {}", shape.summary());
        assert!(shape.entropy > ENTROPY_MAX, "{}", shape.summary());
    }

    #[test]
    fn the_packed_bytes_a_decode_came_from_do_not_pass() {
        let file = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/fsg20_fsg.exe")).unwrap();
        let d = crate::fsg_unpack::decode_pe(&file).expect("the fixture decodes");
        let packed = &file[..d.out.len().min(file.len())];
        let shape = sweep(packed, 0x1000);
        assert!(!shape.is_code(), "the packed bytes passed as code: {}", shape.summary());
    }

    #[test]
    fn a_truncated_range_fails_the_coverage_floor() {
        let shape = CodeShape { instructions: 1, covered: 1, total: 0x1000, calls_on_boundary: 0, calls: 0, entropy: 6.0 };
        assert!(!shape.is_code());
    }

    #[test]
    fn entropy_of_a_single_repeated_byte_is_zero_and_of_noise_is_near_eight() {
        assert_eq!(entropy(&[7u8; 4096]), 0.0);
        assert!(entropy(&noise(0x4000)) > 7.5);
    }
}

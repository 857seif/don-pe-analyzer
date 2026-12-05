use iced_x86::{Instruction, Mnemonic, OpKind, Register};

pub const NONE: u8 = 0;
pub const PUSH_IMM: u8 = 1;
pub const RET: u8 = 2;
pub const MOV_BL_0: u8 = 3;
pub const CMP_BL_0: u8 = 4;
pub const JCC: u8 = 5;
pub const TAIL: u8 = 6;
pub const PREDICATE: u8 = 7;

#[derive(Clone, Copy, Default)]
pub struct Slot {
    pub at: u64,
    pub kind: u8,
    pub imm: u64,
}

#[derive(Clone, Copy, Default)]
pub struct Window {
    pub older: Slot,
    pub middle: Slot,
    pub newest: Slot,
}

pub fn classify(ins: &Instruction) -> (u8, u64) {
    match ins.mnemonic() {
        Mnemonic::Ret => (RET, 0),
        Mnemonic::Jne | Mnemonic::Je => (JCC, 0),
        Mnemonic::Push => match ins.op0_kind() {
            OpKind::Immediate8 | OpKind::Immediate8to16 | OpKind::Immediate8to32 | OpKind::Immediate8to64 => {
                (PUSH_IMM, ins.immediate8to64() as u64)
            }
            OpKind::Immediate16 | OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate64 => {
                (PUSH_IMM, ins.immediate64())
            }
            _ => (NONE, 0),
        },
        Mnemonic::Mov | Mnemonic::Cmp => {
            if ins.op0_kind() != OpKind::Register || ins.op0_register() != Register::BL {
                return (NONE, 0);
            }
            let zero = match ins.op1_kind() {
                OpKind::Immediate8 => ins.immediate8() == 0,
                OpKind::Immediate8to16 | OpKind::Immediate8to32 | OpKind::Immediate8to64 => ins.immediate8to64() == 0,
                OpKind::Immediate16 => ins.immediate16() == 0,
                OpKind::Immediate32 => ins.immediate32() == 0,
                OpKind::Immediate32to64 | OpKind::Immediate64 => ins.immediate64() == 0,
                _ => false,
            };
            if !zero {
                return (NONE, 0);
            }
            if ins.mnemonic() == Mnemonic::Mov {
                (MOV_BL_0, 0)
            } else {
                (CMP_BL_0, 0)
            }
        }
        _ => (NONE, 0),
    }
}

pub fn tail_line(push_at: u64, oep: u64) -> String {
    format!(
        "call-stack tampering tail at {push_at:#x}: the stub pushes {oep:#x} and returns into it instead of jumping, so the handoff target never appears as a branch"
    )
}

pub fn predicate_line(cmp_at: u64, jcc_at: u64) -> String {
    format!(
        "decoy opaque predicate at {cmp_at:#x}: a zeroed byte is compared with zero, so the flags are decided before the branch at {jcc_at:#x} runs and one side of it is dead code"
    )
}

impl Window {
    pub fn observe(&mut self, at: u64, kind: u8, imm: u64) -> Option<(u8, u64, u64)> {
        self.older = self.middle;
        self.middle = self.newest;
        self.newest = Slot { at, kind, imm };
        if self.middle.kind == PUSH_IMM && self.newest.kind == RET {
            return Some((TAIL, self.middle.at, self.middle.imm));
        }
        if self.older.kind == MOV_BL_0 && self.middle.kind == CMP_BL_0 && self.newest.kind == JCC {
            return Some((PREDICATE, self.middle.at, self.newest.at));
        }
        None
    }
}

pub fn line(finding: (u8, u64, u64)) -> String {
    match finding.0 {
        TAIL => tail_line(finding.1, finding.2),
        _ => predicate_line(finding.1, finding.2),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced_x86::{Decoder, DecoderOptions};

    fn kinds(bytes: &[u8]) -> Vec<(u8, u64)> {
        let mut dec = Decoder::with_ip(32, bytes, 0x1000, DecoderOptions::NONE);
        let mut out = Vec::new();
        for ins in dec.iter() {
            out.push(classify(&ins));
        }
        out
    }

    #[test]
    fn classifies_the_tail_instructions() {
        let k = kinds(&[0x68, 0x34, 0x12, 0x40, 0x00, 0xc3]);
        assert_eq!(k[0], (PUSH_IMM, 0x401234));
        assert_eq!(k[1], (RET, 0));
    }

    #[test]
    fn classifies_the_decoy_predicate_instructions() {
        let k = kinds(&[0xb3, 0x00, 0x80, 0xfb, 0x00, 0x75, 0x10]);
        assert_eq!(k[0], (MOV_BL_0, 0));
        assert_eq!(k[1], (CMP_BL_0, 0));
        assert_eq!(k[2], (JCC, 0));
    }

    #[test]
    fn a_push_of_a_register_is_not_a_tail() {
        let k = kinds(&[0x50, 0xc3]);
        assert_eq!(k[0], (NONE, 0));
        assert_eq!(k[1], (RET, 0));
    }

    #[test]
    fn a_loaded_byte_comparison_is_not_a_decoy() {
        let k = kinds(&[0x8a, 0x1e, 0x80, 0xfb, 0x00, 0x75, 0x10]);
        assert_eq!(k[0], (NONE, 0));
        assert_eq!(k[1], (CMP_BL_0, 0));
    }

    #[test]
    fn a_nonzero_compare_is_not_a_decoy() {
        let k = kinds(&[0xb3, 0x00, 0x80, 0xfb, 0x05, 0x75, 0x10]);
        assert_eq!(k[0], (MOV_BL_0, 0));
        assert_eq!(k[1], (NONE, 0));
    }

    #[test]
    fn the_window_reports_the_tail_once_it_is_complete() {
        let mut w = Window::default();
        assert!(w.observe(0x1000, PUSH_IMM, 0x401234).is_none());
        let f = w.observe(0x1005, RET, 0).expect("tail");
        assert_eq!(f, (TAIL, 0x1000, 0x401234));
    }

    #[test]
    fn the_window_reports_the_predicate_only_when_all_three_arrive() {
        let mut w = Window::default();
        assert!(w.observe(0x2000, MOV_BL_0, 0).is_none());
        assert!(w.observe(0x2002, CMP_BL_0, 0).is_none());
        let f = w.observe(0x2004, JCC, 0).expect("predicate");
        assert_eq!(f, (PREDICATE, 0x2002, 0x2004));
        let text = line(f);
        assert!(text.contains("0x2004"), "{text}");
    }

    #[test]
    fn an_interrupted_sequence_reports_nothing() {
        let mut w = Window::default();
        w.observe(0x2000, MOV_BL_0, 0);
        w.observe(0x2001, NONE, 0);
        assert!(w.observe(0x2004, JCC, 0).is_none());
    }
}

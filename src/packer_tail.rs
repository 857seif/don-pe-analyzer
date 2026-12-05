use iced_x86::{Instruction, Mnemonic, OpKind, Register};

pub const NONE: u8 = 0;
pub const PUSH_IMM: u8 = 1;
pub const RET: u8 = 2;
pub const MOV_BL_0: u8 = 3;
pub const CMP_BL_0: u8 = 4;
pub const JCC: u8 = 5;
pub const TAIL: u8 = 6;
pub const PREDICATE: u8 = 7;
pub const PUSH_MEM: u8 = 8;
pub const UNRESOLVED: u8 = 9;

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
            OpKind::Memory => (PUSH_MEM, 0),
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
        if self.middle.kind == PUSH_MEM && self.newest.kind == RET {
            if self.middle.imm == u64::MAX {
                return Some((UNRESOLVED, self.middle.at, 0));
            }
            return Some((TAIL, self.middle.at, self.middle.imm));
        }
        if self.older.kind == MOV_BL_0 && self.middle.kind == CMP_BL_0 && self.newest.kind == JCC {
            return Some((PREDICATE, self.middle.at, self.newest.at));
        }
        None
    }
}

pub fn unresolved_line(at: u64, operand: &str) -> String {
    format!(
        "handoff through the stack at {at:#x}: the stub pushes {operand} and returns into it, and the value of that operand was not readable from the machine state at that step, so the target stays unresolved"
    )
}

pub fn line(finding: (u8, u64, u64)) -> String {
    match finding.0 {
        TAIL => tail_line(finding.1, finding.2),
        UNRESOLVED => unresolved_line(finding.1, "a memory operand"),
        _ => predicate_line(finding.1, finding.2),
    }
}

fn reg_slot(r: Register) -> Option<usize> {
    Some(match r {
        Register::RAX | Register::EAX | Register::AX | Register::AL | Register::AH => 0,
        Register::RCX | Register::ECX | Register::CX | Register::CL | Register::CH => 1,
        Register::RDX | Register::EDX | Register::DX | Register::DL | Register::DH => 2,
        Register::RBX | Register::EBX | Register::BX | Register::BL | Register::BH => 3,
        Register::RSP | Register::ESP | Register::SP | Register::SPL => 4,
        Register::RBP | Register::EBP | Register::BP | Register::BPL => 5,
        Register::RSI | Register::ESI | Register::SI | Register::SIL => 6,
        Register::RDI | Register::EDI | Register::DI | Register::DIL => 7,
        Register::R8 | Register::R8D | Register::R8W | Register::R8L => 8,
        Register::R9 | Register::R9D | Register::R9W | Register::R9L => 9,
        Register::R10 | Register::R10D | Register::R10W | Register::R10L => 10,
        Register::R11 | Register::R11D | Register::R11W | Register::R11L => 11,
        Register::R12 | Register::R12D | Register::R12W | Register::R12L => 12,
        Register::R13 | Register::R13D | Register::R13W | Register::R13L => 13,
        Register::R14 | Register::R14D | Register::R14W | Register::R14L => 14,
        Register::R15 | Register::R15D | Register::R15W | Register::R15L => 15,
        _ => return None,
    })
}

pub fn mem_addr(ins: &Instruction, regs: &[u64; 16]) -> Option<u64> {
    if ins.op0_kind() != OpKind::Memory {
        return None;
    }
    let base = match ins.memory_base() {
        Register::None => 0,
        r => regs[reg_slot(r)?],
    };
    let index = match ins.memory_index() {
        Register::None => 0,
        r => regs[reg_slot(r)?].wrapping_mul(ins.memory_index_scale() as u64),
    };
    let mut addr = base.wrapping_add(index).wrapping_add(ins.memory_displacement64());
    if ins.is_ip_rel_memory_operand() {
        addr = ins.ip_rel_memory_address();
    }
    Some(addr)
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
    fn a_push_of_memory_followed_by_ret_is_a_tail_once_the_value_is_known() {
        let k = kinds(&[0xff, 0x75, 0x08, 0xc3]);
        assert_eq!(k[0], (PUSH_MEM, 0));
        assert_eq!(k[1], (RET, 0));
        let mut w = Window::default();
        assert!(w.observe(0x3000, k[0].0, u64::MAX).is_none());
        let f = w.observe(0x3002, k[1].0, 0).expect("tail");
        assert_eq!(f, (UNRESOLVED, 0x3000, 0));
        let mut w2 = Window::default();
        w2.observe(0x3000, k[0].0, 0x401234);
        let f2 = w2.observe(0x3002, k[1].0, 0).expect("tail");
        assert_eq!(f2, (TAIL, 0x3000, 0x401234));
    }

    #[test]
    fn the_memory_operand_address_comes_from_the_machine_state() {
        let mut dec = Decoder::with_ip(32, &[0xff, 0x75, 0x08], 0x1000, DecoderOptions::NONE);
        let ins = dec.decode();
        let mut regs = [0u64; 16];
        regs[5] = 0x1ffeec;
        assert_eq!(mem_addr(&ins, &regs), Some(0x1ffef4));
        let mut dec2 = Decoder::with_ip(32, &[0xff, 0x34, 0x8d, 0x00, 0x10, 0x40, 0x00], 0x1000, DecoderOptions::NONE);
        let ins2 = dec2.decode();
        regs[1] = 4;
        assert_eq!(mem_addr(&ins2, &regs), Some(0x401010));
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

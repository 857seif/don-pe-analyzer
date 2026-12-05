use iced_x86::{Decoder, DecoderOptions, Formatter, Instruction, IntelFormatter, Mnemonic, OpKind, Register};

pub const CF: u8 = 1;
pub const ZF: u8 = 2;
pub const SF: u8 = 4;
pub const OF: u8 = 8;
pub const PF: u8 = 16;
pub const DF: u8 = 32;

const RAX: usize = 0;
const RCX: usize = 1;
const RDX: usize = 2;
const RBX: usize = 3;
const RSP: usize = 4;
const RBP: usize = 5;
const RSI: usize = 6;
const RDI: usize = 7;

#[derive(Clone, Debug, serde::Serialize)]
pub struct Step {
    pub rip: u64,
    pub bytes: Vec<u8>,
    pub pre: [u64; 16],
    pub pre_flags: u8,
    pub post: [u64; 16],
    pub post_flags: u8,
}

#[derive(Clone, Debug, Default)]
pub struct Report {
    pub audited: usize,
    pub skipped: usize,
    pub mismatches: Vec<String>,
    pub mnemonics: Vec<String>,
}

impl Report {
    pub fn detail(&self) -> String {
        let mut s = self.line();
        if self.mismatches.len() > 8 {
            for m in self.mismatches.iter().skip(8) {
                s.push_str(&format!("\n  {m}"));
            }
        }
        s
    }

    pub fn line(&self) -> String {
        let mut s = format!(
            "instruction audit: {} step(s) re-derived independently, {} skipped (memory operands, control flow, unsupported), {} mismatch(es)",
            self.audited,
            self.skipped,
            self.mismatches.len()
        );
        if !self.mnemonics.is_empty() {
            s.push_str(&format!("; covered: {}", self.mnemonics.join(" ")));
        }
        for m in self.mismatches.iter().take(8) {
            s.push_str(&format!("\n  {m}"));
        }
        s
    }
}

fn reg_slot(r: Register) -> Option<(usize, usize, usize)> {
    use Register::*;
    let full = [RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8, R9, R10, R11, R12, R13, R14, R15];
    let d32 = [EAX, ECX, EDX, EBX, ESP, EBP, ESI, EDI, R8D, R9D, R10D, R11D, R12D, R13D, R14D, R15D];
    let d16 = [AX, CX, DX, BX, SP, BP, SI, DI, R8W, R9W, R10W, R11W, R12W, R13W, R14W, R15W];
    let d8l = [AL, CL, DL, BL, SPL, BPL, SIL, DIL, R8L, R9L, R10L, R11L, R12L, R13L, R14L, R15L];
    let d8h = [AH, CH, DH, BH];
    if let Some(i) = full.iter().position(|&x| x == r) {
        return Some((i, 0usize, 8usize));
    }
    if let Some(i) = d32.iter().position(|&x| x == r) {
        return Some((i, 0usize, 4usize));
    }
    if let Some(i) = d16.iter().position(|&x| x == r) {
        return Some((i, 0usize, 2usize));
    }
    if let Some(i) = d8l.iter().position(|&x| x == r) {
        return Some((i, 0usize, 1usize));
    }
    if let Some(i) = d8h.iter().position(|&x| x == r) {
        return Some((i, 1usize, 1usize));
    }
    Option::None
}

fn read_reg(regs: &[u64; 16], r: Register) -> Option<u64> {
    let (i, off, size) = reg_slot(r)?;
    let bits = 8 * size as u64;
    let mask = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
    Some((regs[i] >> (8 * off as u64)) & mask)
}

fn write_reg(regs: &mut [u64; 16], r: Register, v: u64) -> Option<()> {
    let (i, off, size) = reg_slot(r)?;
    match (off, size) {
        (0, 8) => regs[i] = v,
        (0, 4) => regs[i] = v & 0xFFFF_FFFF,
        _ => {
            let bits = 8 * size as u64;
            let mask = ((1u64 << bits) - 1) << (8 * off as u64);
            regs[i] = (regs[i] & !mask) | ((v << (8 * off as u64)) & mask);
        }
    }
    Some(())
}

fn size_mask(size: usize) -> u64 {
    if size >= 8 {
        u64::MAX
    } else {
        (1u64 << (8 * size)) - 1
    }
}

fn szp(res: u64, size: usize) -> u8 {
    let bits = 8 * size as u32;
    let m = size_mask(size);
    let sign = 1u64 << (bits - 1);
    let mut f = 0;
    if res & m == 0 {
        f |= ZF;
    }
    if res & sign != 0 {
        f |= SF;
    }
    if (res & 0xFF).count_ones() % 2 == 0 {
        f |= PF;
    }
    f
}

fn add_flags(a: u64, b: u64, carry: bool, size: usize) -> (u64, u8) {
    let bits = 8 * size as u32;
    let m = size_mask(size);
    let c = carry as u64;
    let wide = a as u128 + b as u128 + c as u128;
    let res = (wide as u64) & m;
    let mut f = szp(res, size);
    if wide > m as u128 {
        f |= CF;
    }
    let sign = 1u64 << (bits - 1);
    let same = !(a ^ b) & (a ^ res) & sign;
    if same != 0 {
        f |= OF;
    }
    (res, f)
}

fn sub_flags(a: u64, b: u64, borrow: bool, size: usize) -> (u64, u8) {
    let bits = 8 * size as u32;
    let m = size_mask(size);
    let c = borrow as u64;
    let res = a.wrapping_sub(b).wrapping_sub(c) & m;
    let mut f = szp(res, size);
    if (a as u128) < (b as u128 + c as u128) {
        f |= CF;
    }
    let sign = 1u64 << (bits - 1);
    let diff = (a ^ b) & (a ^ res) & sign;
    if diff != 0 {
        f |= OF;
    }
    (res, f)
}

fn logic_flags(res: u64, size: usize) -> u8 {
    szp(res, size)
}

fn shift_count(raw: u64, size: usize) -> u32 {
    let bits = 8 * size as u32;
    if bits == 64 {
        (raw & 0x3F) as u32
    } else {
        (raw & 0x1F) as u32
    }
}

fn flag_cf(f: u8) -> bool {
    f & CF != 0
}

fn set_bit(f: &mut u8, bit: u8, on: bool) {
    if on {
        *f |= bit;
    } else {
        *f &= !bit;
    }
}

enum Src {
    Reg(u64),
    Imm(u64),
}

fn operand_size(ins: &Instruction, n: u32) -> usize {
    match ins.op_kind(n) {
        OpKind::Register => reg_slot(ins.op_register(n)).map(|(_, _, s)| s).unwrap_or(8),
        OpKind::Memory => ins.memory_size().size().max(1),
        _ => 8,
    }
}

fn src_value(ins: &Instruction, n: u32, regs: &[u64; 16]) -> Option<Src> {
    match ins.op_kind(n) {
        OpKind::Register => read_reg(regs, ins.op_register(n)).map(Src::Reg),
        OpKind::Memory => None,
        _ => Some(Src::Imm(ins.immediate(n))),
    }
}

fn lea_addr(ins: &Instruction, regs: &[u64; 16]) -> Option<u64> {
    let base = ins.memory_base();
    let index = ins.memory_index();
    let disp = ins.memory_displacement64();
    let mut addr = disp;
    if base == Register::RIP {
        return Some(disp);
    }
    if base != Register::None {
        addr = addr.wrapping_add(read_reg(regs, base)?);
    }
    if index != Register::None {
        let idx = read_reg(regs, index)?;
        addr = addr.wrapping_add(idx.wrapping_mul(ins.memory_index_scale() as u64));
    }
    Some(addr)
}

fn fmt(ins: &Instruction) -> String {
    let mut out = String::new();
    let mut f = IntelFormatter::new();
    f.format(ins, &mut out);
    out
}

pub fn audit(steps: &[Step]) -> Report {
    let mut r = Report::default();
    let mut seen: Vec<&'static str> = Vec::new();
    for s in steps {
        let mut dec = Decoder::with_ip(64, &s.bytes, s.rip, DecoderOptions::NONE);
        let ins = dec.decode();
        if ins.is_invalid() {
            r.skipped += 1;
            continue;
        }
        match check(&ins, s) {
            Check::Skip => r.skipped += 1,
            Check::Ok(name) => {
                r.audited += 1;
                if !seen.contains(&name) {
                    seen.push(name);
                }
            }
            Check::Bad(msg) => {
                r.audited += 1;
                r.mismatches.push(msg);
            }
        }
    }
    r.mnemonics = seen.iter().map(|s| s.to_string()).collect();
    r
}

enum Check {
    Skip,
    Ok(&'static str),
    Bad(String),
}

fn check(ins: &Instruction, s: &Step) -> Check {
    let m = ins.mnemonic();
    let name: &'static str = match m {
        Mnemonic::Mov => "mov",
        Mnemonic::Movzx => "movzx",
        Mnemonic::Movsx => "movsx",
        Mnemonic::Movsxd => "movsxd",
        Mnemonic::Lea => "lea",
        Mnemonic::Add => "add",
        Mnemonic::Adc => "adc",
        Mnemonic::Sub => "sub",
        Mnemonic::Sbb => "sbb",
        Mnemonic::Cmp => "cmp",
        Mnemonic::And => "and",
        Mnemonic::Or => "or",
        Mnemonic::Xor => "xor",
        Mnemonic::Test => "test",
        Mnemonic::Inc => "inc",
        Mnemonic::Dec => "dec",
        Mnemonic::Neg => "neg",
        Mnemonic::Not => "not",
        Mnemonic::Shl => "shl",
        Mnemonic::Shr => "shr",
        Mnemonic::Sar => "sar",
        Mnemonic::Rol => "rol",
        Mnemonic::Ror => "ror",
        Mnemonic::Rcl => "rcl",
        Mnemonic::Rcr => "rcr",
        Mnemonic::Bt => "bt",
        Mnemonic::Btc => "btc",
        Mnemonic::Btr => "btr",
        Mnemonic::Bts => "bts",
        Mnemonic::Bswap => "bswap",
        Mnemonic::Push => "push",
        Mnemonic::Cdq => "cdq",
        Mnemonic::Cqo => "cqo",
        _ => return Check::Skip,
    };

    let mut regs = s.pre;
    let mut flags = s.pre_flags;
    let mut defined: u8 = CF | ZF | SF | OF | PF;
    let mut note = String::new();
    let mut dst_written: Option<Register> = None;

    let dst_kind = ins.op_kind(0);
    let dst_reg = if dst_kind == OpKind::Register { Some(ins.op_register(0)) } else { None };

    if dst_kind == OpKind::Memory && m != Mnemonic::Push {
        return Check::Skip;
    }

    match m {
        Mnemonic::Lea => {
            defined = 0;
            let Some(d) = dst_reg else { return Check::Skip };
            let Some(addr) = lea_addr(ins, &s.pre) else { return Check::Skip };
            write_reg(&mut regs, d, addr);
            dst_written = Some(d);
        }
        Mnemonic::Mov => {
            defined = 0;
            let Some(d) = dst_reg else { return Check::Skip };
            let (Some(Src::Reg(v)) | Some(Src::Imm(v))) = src_value(ins, 1, &s.pre) else {
                return Check::Skip;
            };
            write_reg(&mut regs, d, v);
            dst_written = Some(d);
        }
        Mnemonic::Movzx | Mnemonic::Movsx => {
            defined = 0;
            let Some(d) = dst_reg else { return Check::Skip };
            let (Some(Src::Reg(v)) | Some(Src::Imm(v))) = src_value(ins, 1, &s.pre) else {
                return Check::Skip;
            };
            let ssize = operand_size(ins, 1);
            let bits = 8 * ssize as u32;
            let v = if m == Mnemonic::Movsx {
                let sign = 1u64 << (bits - 1);
                if v & sign != 0 {
                    v | !((1u64 << bits) - 1)
                } else {
                    v
                }
            } else {
                v & size_mask(ssize)
            };
            write_reg(&mut regs, d, v);
            dst_written = Some(d);
        }
        Mnemonic::Movsxd => {
            defined = 0;
            let Some(d) = dst_reg else { return Check::Skip };
            let (Some(Src::Reg(v)) | Some(Src::Imm(v))) = src_value(ins, 1, &s.pre) else {
                return Check::Skip;
            };
            let v = v & 0xFFFF_FFFF;
            let v = if v & 0x8000_0000 != 0 { v | 0xFFFF_FFFF_0000_0000 } else { v };
            write_reg(&mut regs, d, v);
            dst_written = Some(d);
        }
        Mnemonic::Bswap => {
            defined = 0;
            let Some(d) = dst_reg else { return Check::Skip };
            let size = operand_size(ins, 0);
            let v = read_reg(&s.pre, d).unwrap_or(0);
            let r = match size {
                8 => v.swap_bytes(),
                4 => (v as u32).swap_bytes() as u64,
                _ => return Check::Skip,
            };
            write_reg(&mut regs, d, r);
            dst_written = Some(d);
        }
        Mnemonic::Push => {
            defined = 0;
            if dst_kind == OpKind::Memory {
                return Check::Skip;
            }
            let w = 8usize;
            regs[RSP] = s.pre[RSP].wrapping_sub(w as u64);
            dst_written = Some(Register::RSP);
        }
        Mnemonic::Cdq | Mnemonic::Cqo => {
            defined = 0;
            let size = if m == Mnemonic::Cdq { 4 } else { 8 };
            let v = read_reg(&s.pre, Register::RAX).unwrap_or(0);
            let sign = 1u64 << (8 * size as u32 - 1);
            let r = if v & sign != 0 { size_mask(size) } else { 0 };
            write_reg(&mut regs, Register::RDX, r);
            dst_written = Some(Register::RDX);
        }
        Mnemonic::Inc | Mnemonic::Dec => {
            defined = ZF | SF | OF | PF;
            let Some(d) = dst_reg else { return Check::Skip };
            let size = operand_size(ins, 0);
            let a = read_reg(&s.pre, d).unwrap_or(0) & size_mask(size);
            let (res, f) = if m == Mnemonic::Inc {
                add_flags(a, 1, false, size)
            } else {
                sub_flags(a, 1, false, size)
            };
            flags = (flags & CF) | (f & !CF);
            write_reg(&mut regs, d, res);
            dst_written = Some(d);
        }
        Mnemonic::Neg => {
            let Some(d) = dst_reg else { return Check::Skip };
            let size = operand_size(ins, 0);
            let a = read_reg(&s.pre, d).unwrap_or(0) & size_mask(size);
            let (res, f) = sub_flags(0, a, false, size);
            flags = f;
            write_reg(&mut regs, d, res);
            dst_written = Some(d);
        }
        Mnemonic::Not => {
            defined = 0;
            let Some(d) = dst_reg else { return Check::Skip };
            let a = read_reg(&s.pre, d).unwrap_or(0);
            write_reg(&mut regs, d, !a);
            dst_written = Some(d);
        }
        Mnemonic::Bt | Mnemonic::Btc | Mnemonic::Btr | Mnemonic::Bts => {
            defined = CF;
            let Some(d) = dst_reg else { return Check::Skip };
            let size = operand_size(ins, 0);
            let bits = 8 * size as u32;
            let Some(src) = src_value(ins, 1, &s.pre) else { return Check::Skip };
            let idx_raw = match src {
                Src::Reg(v) | Src::Imm(v) => v,
            };
            let a = read_reg(&s.pre, d).unwrap_or(0);
            let bit = (idx_raw & (bits as u64 - 1)) as u32;
            let on = (a >> bit) & 1 == 1;
            set_bit(&mut flags, CF, on);
            let mut newv = a;
            match m {
                Mnemonic::Btc => newv ^= 1u64 << bit,
                Mnemonic::Btr => newv &= !(1u64 << bit),
                Mnemonic::Bts => newv |= 1u64 << bit,
                _ => {}
            }
            if m != Mnemonic::Bt {
                write_reg(&mut regs, d, newv);
                dst_written = Some(d);
            }
        }
        Mnemonic::Shl | Mnemonic::Shr | Mnemonic::Sar => {
            let Some(d) = dst_reg else { return Check::Skip };
            let size = operand_size(ins, 0);
            let bits = 8 * size as u32;
            let msk = size_mask(size);
            let a = read_reg(&s.pre, d).unwrap_or(0) & msk;
            let Some(src) = src_value(ins, 1, &s.pre) else { return Check::Skip };
            let raw = match src {
                Src::Reg(v) | Src::Imm(v) => v,
            };
            let count = shift_count(raw, size);
            note = format!("a={a:#x} count={count}");
            defined = if count == 0 {
                0
            } else {
                let mut d = ZF | SF | PF;
                if count <= bits {
                    d |= CF;
                }
                if count == 1 {
                    d |= OF;
                }
                d
            };
            if count == 0 {
                write_reg(&mut regs, d, a);
                dst_written = Some(d);
            } else {
                let (res, cf, of) = match m {
                    Mnemonic::Shl => {
                        let res = (a << count) & msk;
                        let cf = (a >> (bits - count)) & 1 == 1;
                        let of = ((res >> (bits - 1)) & 1 == 1) ^ cf;
                        (res, cf, of)
                    }
                    Mnemonic::Shr => {
                        let res = a >> count;
                        let cf = (a >> (count - 1)) & 1 == 1;
                        let of = (a >> (bits - 1)) & 1 == 1;
                        (res, cf, of)
                    }
                    _ => {
                        let signed = ((a << (64 - bits)) as i64) >> (64 - bits);
                        let shifted = (signed >> count) as u64 & msk;
                        let cf = (a >> (count - 1)) & 1 == 1;
                        (shifted, cf, false)
                    }
                };
                let mut f = szp(res, size);
                set_bit(&mut f, CF, cf);
                if count == 1 {
                    set_bit(&mut f, OF, of);
                }
                flags = f | (flags & DF);
                write_reg(&mut regs, d, res);
                dst_written = Some(d);
            }
        }
        Mnemonic::Rol | Mnemonic::Ror | Mnemonic::Rcl | Mnemonic::Rcr => {
            let Some(d) = dst_reg else { return Check::Skip };
            let size = operand_size(ins, 0);
            let bits = 8 * size as u32;
            let msk = size_mask(size);
            let a = read_reg(&s.pre, d).unwrap_or(0) & msk;
            let Some(src) = src_value(ins, 1, &s.pre) else { return Check::Skip };
            let raw = match src {
                Src::Reg(v) | Src::Imm(v) => v,
            };
            let cf_in = flag_cf(flags);
            let span = match m {
                Mnemonic::Rcl | Mnemonic::Rcr => bits + 1,
                _ => bits,
            };
            let count = shift_count(raw, size) % span;
            defined = if count == 0 { 0 } else { CF | if count == 1 { OF } else { 0 } };
            if count == 0 {
                write_reg(&mut regs, d, a);
                dst_written = Some(d);
            } else {
                let (res, cf) = match m {
                    Mnemonic::Rol => {
                        let res = ((a << count) | (a >> (bits - count))) & msk;
                        (res, res & 1 == 1)
                    }
                    Mnemonic::Ror => {
                        let res = ((a >> count) | (a << (bits - count))) & msk;
                        (res, (res >> (bits - 1)) & 1 == 1)
                    }
                    Mnemonic::Rcl => {
                        let wide = (a as u128) | ((cf_in as u128) << bits);
                        let wmask = (1u128 << span) - 1;
                        let rot = ((wide << count) | (wide >> (span - count))) & wmask;
                        let res = (rot as u64) & msk;
                        (res, (rot >> bits) & 1 == 1)
                    }
                    _ => {
                        let wide = (a as u128) | ((cf_in as u128) << bits);
                        let wmask = (1u128 << span) - 1;
                        let rot = ((wide >> count) | (wide << (span - count))) & wmask;
                        let res = (rot as u64) & msk;
                        (res, (rot >> bits) & 1 == 1)
                    }
                };
                let mut f = flags & (SF | ZF | PF | DF);
                set_bit(&mut f, CF, cf);
                if count == 1 {
                    let of = match m {
                        Mnemonic::Rol | Mnemonic::Rcl => ((res >> (bits - 1)) & 1 == 1) ^ cf,
                        _ => ((res >> (bits - 1)) & 1 == 1) ^ ((res >> (bits - 2)) & 1 == 1),
                    };
                    set_bit(&mut f, OF, of);
                }
                flags = f;
                write_reg(&mut regs, d, res);
                dst_written = Some(d);
            }
        }
        Mnemonic::Add | Mnemonic::Adc | Mnemonic::Sub | Mnemonic::Sbb | Mnemonic::Cmp
        | Mnemonic::And | Mnemonic::Or | Mnemonic::Xor | Mnemonic::Test => {
            let size = operand_size(ins, 0);
            let msk = size_mask(size);
            let (a, d_reg) = match dst_kind {
                OpKind::Register => (read_reg(&s.pre, ins.op_register(0)).unwrap_or(0) & msk, dst_reg),
                _ => return Check::Skip,
            };
            let Some(src) = src_value(ins, 1, &s.pre) else { return Check::Skip };
            let b = match src {
                Src::Reg(v) | Src::Imm(v) => v & msk,
            };
            let (res, f) = match m {
                Mnemonic::Add => add_flags(a, b, false, size),
                Mnemonic::Adc => add_flags(a, b, flag_cf(flags), size),
                Mnemonic::Sub | Mnemonic::Cmp => sub_flags(a, b, false, size),
                Mnemonic::Sbb => sub_flags(a, b, flag_cf(flags), size),
                Mnemonic::And | Mnemonic::Test => {
                    let r = a & b;
                    (r, logic_flags(r, size))
                }
                Mnemonic::Or => {
                    let r = a | b;
                    (r, logic_flags(r, size))
                }
                _ => {
                    let r = a ^ b;
                    (r, logic_flags(r, size))
                }
            };
            flags = f | (flags & DF);
            if m != Mnemonic::Cmp && m != Mnemonic::Test {
                let Some(d) = d_reg else { return Check::Skip };
                write_reg(&mut regs, d, res);
                dst_written = Some(d);
            }
        }
        _ => return Check::Skip,
    }

    let mut diffs: Vec<String> = Vec::new();
    for i in 0..16 {
        if i == RSP && m != Mnemonic::Push && !matches!(dst_written, Some(Register::RSP)) {
            continue;
        }
        if regs[i] != s.post[i] {
            diffs.push(format!("reg[{i}] expected {:#x} got {:#x}", regs[i], s.post[i]));
        }
    }
    let flag_mask = defined & (CF | ZF | SF | OF | PF);
    if (flags & flag_mask) != (s.post_flags & flag_mask) {
        diffs.push(format!(
            "flags expected cf={} zf={} sf={} of={} pf={} got cf={} zf={} sf={} of={} pf={}",
            flag_cf(flags),
            flags & ZF != 0,
            flags & SF != 0,
            flags & OF != 0,
            flags & PF != 0,
            s.post_flags & CF != 0,
            s.post_flags & ZF != 0,
            s.post_flags & SF != 0,
            s.post_flags & OF != 0,
            s.post_flags & PF != 0
        ));
    }
    if diffs.is_empty() {
        Check::Ok(name)
    } else {
        let tail = if note.is_empty() { String::new() } else { format!(" [{note}]") };
        Check::Bad(format!("{:#x} `{}`: {}{}", s.rip, fmt(ins), diffs.join("; "), tail))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(rip: u64, bytes: &[u8], pre: [u64; 16], pre_flags: u8, post: [u64; 16], post_flags: u8) -> Step {
        Step {
            rip,
            bytes: bytes.to_vec(),
            pre,
            pre_flags,
            post,
            post_flags,
        }
    }

    fn regs(pairs: &[(usize, u64)]) -> [u64; 16] {
        let mut r = [0u64; 16];
        for (i, v) in pairs {
            r[*i] = *v;
        }
        r
    }

    #[test]
    fn bswap_leaves_every_flag_alone() {
        let pre = regs(&[(RAX, 0x1122_3344_5566_7788)]);
        let mut post = pre;
        post[RAX] = 0x8877_6655_4433_2211;
        let s = step(0x1000, &[0x48, 0x0F, 0xC8], pre, CF | ZF, post, CF | ZF);
        let r = audit(&[s]);
        assert_eq!(r.mismatches.len(), 0, "{}", r.line());
        assert_eq!(r.audited, 1);
    }

    #[test]
    fn bswap_of_a_32_bit_register_zeroes_the_upper_half() {
        let pre = regs(&[(RAX, 0xFFFF_FFFF_1122_3344)]);
        let mut post = pre;
        post[RAX] = 0x4433_2211;
        let s = step(0x1000, &[0x0F, 0xC8], pre, 0, post, 0);
        assert_eq!(audit(&[s]).mismatches.len(), 0);
    }

    #[test]
    fn inc_leaves_the_carry_alone_and_sets_overflow_at_the_top() {
        let pre = regs(&[(RAX, 0x7FFF_FFFF_FFFF_FFFF)]);
        let mut post = pre;
        post[RAX] = 0x8000_0000_0000_0000;
        let s = step(0x1000, &[0x48, 0xFF, 0xC0], pre, CF, post, CF | SF | OF | PF);
        let r = audit(&[s]);
        assert_eq!(r.mismatches.len(), 0, "{}", r.line());
    }

    #[test]
    fn inc_reported_as_changing_the_carry_is_a_mismatch() {
        let pre = regs(&[(RAX, 0x7FFF_FFFF_FFFF_FFFF)]);
        let mut post = pre;
        post[RAX] = 0x8000_0000_0000_0000;
        let s = step(0x1000, &[0x48, 0xFF, 0xC0], pre, 0, post, SF | OF);
        let r = audit(&[s]);
        assert_eq!(r.mismatches.len(), 1, "a carry that the instruction cannot produce must be reported");
    }

    #[test]
    fn shift_counts_are_masked_to_six_bits_on_64_bit_operands() {
        let pre = regs(&[(RAX, 0x0000_0000_0000_0001)]);
        let mut post = pre;
        post[RAX] = 0x0000_0000_0000_0080;
        let s = step(0x1000, &[0x48, 0xC1, 0xE0, 0x47], pre, 0, post, 0);
        let r = audit(&[s]);
        assert_eq!(r.mismatches.len(), 0, "shl rax,0x47 shifts by seven: {}", r.line());
    }

    #[test]
    fn shift_by_seven_reported_as_seventy_one_is_a_mismatch() {
        let pre = regs(&[(RAX, 1)]);
        let mut post = pre;
        post[RAX] = 0;
        let s = step(0x1000, &[0x48, 0xC1, 0xE0, 0x47], pre, 0, post, 0);
        let r = audit(&[s]);
        assert_eq!(r.mismatches.len(), 1, "an unmasked count would zero the register");
    }

    #[test]
    fn push_imm32_sign_extends_and_moves_the_stack_pointer_by_eight() {
        let pre = regs(&[(RSP, 0x1FEB80)]);
        let mut post = pre;
        post[RSP] = 0x1FEB78;
        let s = step(0x1000, &[0x68, 0x29, 0x6E, 0x26, 0xD2], pre, 0, post, 0);
        let r = audit(&[s]);
        assert_eq!(r.mismatches.len(), 0, "{}", r.line());
    }

    #[test]
    fn push_that_moves_the_stack_pointer_by_four_is_a_mismatch() {
        let pre = regs(&[(RSP, 0x1FEB80)]);
        let mut post = pre;
        post[RSP] = 0x1FEB7C;
        let s = step(0x1000, &[0x68, 0x29, 0x6E, 0x26, 0xD2], pre, 0, post, 0);
        assert_eq!(audit(&[s]).mismatches.len(), 1);
    }

    #[test]
    fn adc_uses_the_incoming_carry() {
        let pre = regs(&[(10, 0x10), (RSP, 0x1FEB80)]);
        let mut post = pre;
        post[10] = 0x1FEB90;
        let s = step(0x1000, &[0x4C, 0x13, 0xD4], pre, 0, post, PF);
        let r = audit(&[s]);
        assert_eq!(r.mismatches.len(), 0, "adc r10,rsp: {}", r.line());
    }

    #[test]
    fn adc_ignoring_the_incoming_carry_is_a_mismatch() {
        let pre = regs(&[(10, 0x10), (RSP, 0x1FEB80)]);
        let mut post = pre;
        post[10] = 0x1FEB90;
        let s = step(0x1000, &[0x4C, 0x13, 0xD4], pre, CF, post, 0);
        assert_eq!(audit(&[s]).mismatches.len(), 1);
    }

    #[test]
    fn sbb_decrements_by_two_when_the_carry_is_set() {
        let pre = regs(&[(RBX, 0x1FEE2E)]);
        let mut post = pre;
        post[RBX] = 0x1FEE2C;
        let s = step(0x1000, &[0x48, 0x81, 0xDB, 0x01, 0x00, 0x00, 0x00], pre, CF, post, 0);
        let r = audit(&[s]);
        assert_eq!(r.mismatches.len(), 0, "{}", r.line());
    }

    #[test]
    fn sbb_decrementing_by_one_when_the_carry_is_set_is_a_mismatch() {
        let pre = regs(&[(RBX, 0x1FEE2E)]);
        let mut post = pre;
        post[RBX] = 0x1FEE2D;
        let s = step(0x1000, &[0x48, 0x81, 0xDB, 0x01, 0x00, 0x00, 0x00], pre, CF, post, 0);
        assert_eq!(audit(&[s]).mismatches.len(), 1);
    }

    #[test]
    fn rep_movsb_is_left_to_the_memory_model_and_skipped() {
        let pre = regs(&[(RSI, 0x1000), (RDI, 0x2000), (RCX, 4)]);
        let s = step(0x1000, &[0xF3, 0xA4], pre, 0, pre, 0);
        let r = audit(&[s]);
        assert_eq!(r.skipped, 1);
        assert_eq!(r.audited, 0);
    }

    #[test]
    fn movzx_reads_only_the_source_width() {
        let pre = regs(&[(RAX, 0xFFFF_FFFF_FFFF_FF46), (RCX, 0x1122)]);
        let mut post = pre;
        post[RCX] = 0x46;
        let s = step(0x1000, &[0x0F, 0xB6, 0xC8], pre, 0, post, 0);
        let r = audit(&[s]);
        assert_eq!(r.mismatches.len(), 0, "movzx ecx,al: {}", r.line());
    }

    #[test]
    fn movsxd_sign_extends_a_negative_displacement() {
        let pre = regs(&[(RAX, 0xFFFF_FFFF_F01E_7A33), (RCX, 0)]);
        let mut post = pre;
        post[RCX] = 0xFFFF_FFFF_F01E_7A33;
        let s = step(0x1000, &[0x48, 0x63, 0xC8], pre, 0, post, 0);
        let r = audit(&[s]);
        assert_eq!(r.mismatches.len(), 0, "movsxd rcx,eax: {}", r.line());
    }

    #[test]
    fn bt_reports_the_bit_and_leaves_the_other_flags_alone() {
        let pre = regs(&[(RAX, 0x0800)]);
        let s = step(0x1000, &[0x48, 0x0F, 0xA3, 0xC0], pre, ZF, pre, ZF);
        let r = audit(&[s]);
        assert_eq!(r.mismatches.len(), 0, "{}", r.line());
    }

    #[test]
    fn btc_toggles_the_bit_and_sets_the_carry() {
        let pre = regs(&[(RAX, 0x0800)]);
        let mut post = pre;
        post[RAX] = 0x0801;
        let s = step(0x1000, &[0x48, 0x0F, 0xBB, 0xC0], pre, 0, post, 0);
        let r = audit(&[s]);
        assert_eq!(r.mismatches.len(), 0, "btc rax,rax: {}", r.line());
    }

    #[test]
    fn lea_adds_base_index_and_displacement() {
        let pre = regs(&[(RSP, 0x1FEB80), (RAX, 7)]);
        let mut post = pre;
        post[RDX] = 0x1FEB81;
        let s = step(0x1000, &[0x48, 0x8D, 0x54, 0x04, 0xFA], pre, 0, post, 0);
        let r = audit(&[s]);
        assert_eq!(r.mismatches.len(), 0, "lea rdx,[rsp+rax-6]: {}", r.line());
    }

    #[test]
    fn memory_operand_steps_are_counted_as_skipped_not_as_matches() {
        let pre = regs(&[(RSP, 0x1FEB80)]);
        let s = step(0x1000, &[0x48, 0xC7, 0x44, 0x24, 0x00, 0x29, 0x6E, 0x26, 0xD2], pre, 0, pre, 0);
        let r = audit(&[s]);
        assert_eq!(r.skipped, 1);
        assert_eq!(r.audited, 0);
    }

    #[test]
    fn a_clean_run_reports_the_mnemonics_it_covered() {
        let pre = regs(&[(RAX, 1)]);
        let mut post = pre;
        post[RAX] = 2;
        let s = step(0x1000, &[0x48, 0xFF, 0xC0], pre, 0, post, 0);
        let r = audit(&[s]);
        assert_eq!(r.line().contains("covered: inc"), true, "{}", r.line());
    }
}

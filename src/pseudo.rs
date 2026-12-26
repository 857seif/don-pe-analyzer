//! Phase 3: simplified pseudo-C with structure recovery.
//!
//! What this does on top of the linear translation:
//! - names stack variables ([rbp-0x10] -> var_10) and declares them at the top
//! - recovers call arguments (rcx/rdx/r8/r9 on x64, pushed args on x86)
//! - structures simple if / if-else / while regions from the control-flow graph
//!
//! Still NOT a real decompiler: no type recovery, no do-while, no switch
//! recovery; anything irreducible falls back to goto + labels. Unknown
//! instructions stay as `/* asm */` comments so nothing is silently dropped.
use crate::disasm::{Disassembler, Function};
use iced_x86::{ConditionCode, FlowControl, Formatter, Instruction, IntelFormatter, Mnemonic, OpKind, Register};
use std::collections::{BTreeMap, BTreeSet, HashMap};

// ---------------------------------------------------------------- frame / vars

#[derive(Clone, Debug)]
enum Frame {
    None,
    Rbp,           // classic push rbp; mov rbp, rsp frame
    Rsp { size: u64 }, // rsp-relative frame of `size` bytes
}

fn detect_frame(f: &Function, bits: u32) -> Frame {
    let (bp, sp) = if bits == 64 { (Register::RBP, Register::RSP) } else { (Register::EBP, Register::ESP) };
    let mut rsp_size: Option<u64> = None;
    let mut uses_rbp = false;
    if let Some(entry) = f.blocks.first() {
        for i in entry.insns.iter().take(25) {
            if i.mnemonic() == Mnemonic::Mov
                && i.op0_register() == bp
                && i.op1_kind() == OpKind::Register
                && i.op1_register() == sp
            {
                uses_rbp = true;
            }
            if i.mnemonic() == Mnemonic::Sub
                && i.op0_register() == sp
                && matches!(
                    i.op1_kind(),
                    OpKind::Immediate8 | OpKind::Immediate16 | OpKind::Immediate32 | OpKind::Immediate64
                    | OpKind::Immediate8to32 | OpKind::Immediate8to64 | OpKind::Immediate32to64
                )
            {
                rsp_size = Some(i.immediate(1));
            }
            if matches!(i.flow_control(), FlowControl::Call | FlowControl::Return) {
                break;
            }
        }
    }
    if uses_rbp {
        Frame::Rbp
    } else if let Some(size) = rsp_size {
        Frame::Rsp { size }
    } else {
        Frame::None
    }
}

/// (C lvalue text, variable name, size in bytes) for a stack memory operand.
fn mem_name(i: &Instruction, frame: &Frame, bits: u32) -> Option<(String, String, u32)> {
    if !matches!(i.op0_kind(), OpKind::Memory)
        && !matches!(i.op1_kind(), OpKind::Memory)
        && i.memory_base() == Register::None
    {
        return None;
    }
    if i.memory_index() != Register::None {
        return None;
    }
    let base = i.memory_base();
    let disp = i.memory_displacement64() as i64;
    let size = i.memory_size().size() as u32;
    let ty = match size {
        1 => "u8",
        2 => "u16",
        4 => "u32",
        8 => "u64",
        _ => "u32",
    };
    let name = match frame {
        Frame::Rbp if base == Register::RBP || base == Register::EBP => {
            let arg_base: i64 = if bits == 64 { 0x10 } else { 0x8 };
            // arguments are numbered by position, so the first stack argument is the fifth
            let first = if bits == 64 { 5 } else { 1 };
            if disp < 0 {
                format!("var_{:x}", -disp)
            } else if disp >= arg_base {
                format!("arg_{:x}", (disp - arg_base) / if bits == 64 { 8 } else { 4 } + first)
            } else {
                return None;
            }
        }
        Frame::Rsp { size } if base == Register::RSP || base == Register::ESP => {
            let s = *size as i64;
            if disp >= 0 && disp < s {
                format!("var_{:x}", s - disp)
            } else if bits == 32 && disp > s {
                format!("arg_{:x}", (disp - s - 4) / 4 + 1)
            } else {
                return None;
            }
        }
        _ => return None,
    };
    Some((format!("*({ty}*){name}"), name, size))
}

// ---------------------------------------------------------------- stmt rendering

#[derive(Clone)]
struct CmpState {
    a: String,
    b: String,
    is_test: bool,
    // a bit expression that lands in CF, for instructions that only test or set a bit
    carry: Option<String>,
}

struct Ctx<'a> {
    frame: &'a Frame,
    bits: u32,
    env: HashMap<String, String>,
    pushes: Vec<String>,
    vars: BTreeMap<String, u32>, // name -> size bytes
}

fn op(fm: &mut IntelFormatter, i: &Instruction, n: u32, ctx: &mut Ctx) -> String {
    if (n == 0 && i.op0_kind() == OpKind::Memory) || (n == 1 && i.op1_kind() == OpKind::Memory) {
        if let Some((lv, name, size)) = mem_name(i, ctx.frame, ctx.bits) {
            ctx.vars.insert(name, size);
            return lv;
        }
    }
    let mut s = String::new();
    if fm.format_operand(i, &mut s, n).is_err() {
        return "?".into();
    }
    if s.starts_with('[') {
        // the formatter drops the size prefix when the other operand is a register, so a
        // store through a pointer would read as `*(rax) = edi` with no width at all
        return format!("*({}*){}", ty_of(i.memory_size().size() as u32), paren(&s));
    }
    deref(&s)
}

/// The immediate of a two-operand instruction, if the second operand is one.
fn imm_of(i: &Instruction) -> Option<u64> {
    if i.op_count() < 2 {
        return None;
    }
    match i.op1_kind() {
        OpKind::Immediate8 | OpKind::Immediate8to32 | OpKind::Immediate8to64 | OpKind::Immediate16 | OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate64 => Some(i.immediate(1)),
        _ => None,
    }
}

/// All bits of the destination operand width set.
fn ones_mask(i: &Instruction) -> u64 {
    let bits = if i.op0_kind() == OpKind::Register {
        i.op0_register().size() as u32 * 8
    } else {
        i.memory_size().size() as u32 * 8
    };
    match bits {
        64 => u64::MAX,
        n => (1u64 << n) - 1,
    }
}

fn imm_all_ones(i: &Instruction) -> bool {
    imm_of(i).map(|v| v & ones_mask(i) == ones_mask(i)).unwrap_or(false)
}

/// The bit index of a bt/bts/btr/btc, when the operation stays inside one operand.
fn bt_certain(i: &Instruction) -> bool {
    match i.op1_kind() {
        OpKind::Register => true,
        OpKind::Immediate8 | OpKind::Immediate8to32 | OpKind::Immediate8to64 | OpKind::Immediate16 | OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate64 => i.immediate(1) < operand_bits(i),
        _ => false,
    }
}

fn bt_index(i: &Instruction) -> String {
    match i.op1_kind() {
        OpKind::Register => reg_name(i.op1_register()),
        _ => format!("0x{:x}", i.immediate(1)),
    }
}

fn operand_bits(i: &Instruction) -> u64 {
    if i.op0_kind() == OpKind::Register {
        i.op0_register().size() as u64 * 8
    } else {
        i.memory_size().size() as u64 * 8
    }
}

fn ty_of(size: u32) -> &'static str {
    match size {
        1 => "u8",
        2 => "u16",
        4 => "u32",
        8 => "u64",
        16 => "u128",
        _ => "u32",
    }
}

/// "&x" form for LEA when the memory operand is a named variable.
fn lea_target(fm: &mut IntelFormatter, i: &Instruction, ctx: &mut Ctx) -> String {
    if i.op1_kind() == OpKind::Memory {
        if let Some((lv, name, size)) = mem_name(i, ctx.frame, ctx.bits) {
            ctx.vars.insert(name.clone(), size);
            let _ = lv;
            return format!("&{name}");
        }
    }
    let mut s = String::new();
    if fm.format_operand(i, &mut s, 1).is_err() {
        return "?".into();
    }
    deref(&s).trim_start_matches('*').trim_start_matches('(').trim_end_matches(')').to_string()
}

/// "dword ptr [rbp-0x10]" -> "*(u32*)(rbp-0x10)"
fn deref(s: &str) -> String {
    for (pfx, ty) in [("byte ptr ", "u8"), ("word ptr ", "u16"), ("dword ptr ", "u32"), ("qword ptr ", "u64"), ("xmmword ptr ", "u128")] {
        if let Some(rest) = s.strip_prefix(pfx) {
            return format!("*({ty}*){}", paren(rest));
        }
    }
    if s.starts_with('[') {
        return format!("*{}", paren(s));
    }
    s.to_string()
}
fn paren(s: &str) -> String {
    if s.starts_with('[') && s.ends_with(']') {
        format!("({})", &s[1..s.len() - 1])
    } else {
        s.to_string()
    }
}

fn reg_name(r: Register) -> String {
    format!("{r:?}").to_lowercase()
}

fn env_get(ctx: &Ctx, regs: &[&str]) -> Option<String> {
    regs.iter().find_map(|r| ctx.env.get(*r).cloned())
}

/// All names of the same physical register (`ecx` is the low half of `rcx`, `cl` its low byte).
fn reg_family(name: &str) -> Vec<String> {
    let legacy = [("a", "ax"), ("b", "bx"), ("c", "cx"), ("d", "dx")];
    for (l, w) in legacy {
        let (r, e, lo, hi) = (format!("r{w}"), format!("e{w}"), format!("{l}l"), format!("{l}h"));
        if [&r, &e, &lo, &hi].iter().any(|x| x.as_str() == name) || name == w {
            return vec![r, e, w.to_string(), lo, hi];
        }
    }
    for (r, e, w, b) in [("rsi", "esi", "si", "sil"), ("rdi", "edi", "di", "dil"), ("rbp", "ebp", "bp", "bpl"), ("rsp", "esp", "sp", "spl")] {
        if [r, e, w, b].contains(&name) {
            return vec![r.into(), e.into(), w.into(), b.into()];
        }
    }
    if let Some(rest) = name.strip_prefix('r') {
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if !digits.is_empty() && rest[digits.len()..].chars().all(|c| matches!(c, 'd' | 'w' | 'b')) {
            return vec![format!("r{digits}"), format!("r{digits}d"), format!("r{digits}w"), format!("r{digits}b")];
        }
    }
    vec![name.to_string()]
}

fn env_kill(ctx: &mut Ctx, name: &str) {
    let fam = reg_family(name);
    for n in &fam {
        ctx.env.remove(n);
    }
    // a remembered value that mentions the overwritten register is stale: the earlier
    // register still holds the old value, so show that register instead of the expression
    ctx.env.retain(|_, v| !words(v).any(|w| fam.iter().any(|f| f == w)));
}

fn env_set(ctx: &mut Ctx, name: String, val: String) {
    env_kill(ctx, &name);
    ctx.env.insert(name, val);
}

fn clobber_caller_saved(ctx: &mut Ctx) {
    for r in [
        "rax", "eax", "ax", "al", "rcx", "ecx", "cx", "cl", "rdx", "edx", "dx", "dl", "r8", "r8d", "r9", "r9d",
        "r10", "r10d", "r11", "r11d", "rsi", "esi", "rdi", "edi",
    ] {
        env_kill(ctx, r);
    }
}

fn cond_text(cc: ConditionCode, c: &Option<CmpState>) -> String {
    use ConditionCode as C;
    let Some(c) = c else { return format!("flags({cc:?})") };
    if let Some(cf) = &c.carry {
        match cc {
            C::b => return cf.clone(),
            C::ae => {
                return match cf.strip_suffix(" != 0") {
                    Some(bit) => format!("{bit} == 0"),
                    None => format!("!({cf})"),
                }
            }
            _ => {}
        }
    }
    if c.is_test {
        let expr = if c.a == c.b { c.a.clone() } else { format!("({} & {})", c.a, c.b) };
        return match cc {
            C::e => format!("{expr} == 0"),
            C::ne => format!("{expr} != 0"),
            C::s => format!("(int){expr} < 0"),
            C::ns => format!("(int){expr} >= 0"),
            _ => format!("flags({cc:?}) after test {expr}"),
        };
    }
    let (x, y) = (&c.a, &c.b);
    match cc {
        C::e => format!("{x} == {y}"),
        C::ne => format!("{x} != {y}"),
        C::l => format!("(int){x} < (int){y}"),
        C::ge => format!("(int){x} >= (int){y}"),
        C::le => format!("(int){x} <= (int){y}"),
        C::g => format!("(int){x} > (int){y}"),
        C::b => format!("(uint){x} < (uint){y}"),
        C::ae => format!("(uint){x} >= (uint){y}"),
        C::be => format!("(uint){x} <= (uint){y}"),
        C::a => format!("(uint){x} > (uint){y}"),
        C::s => format!("({x} - {y}) < 0"),
        C::ns => format!("({x} - {y}) >= 0"),
        _ => format!("flags({cc:?}) after cmp {x}, {y}"),
    }
}

fn negate_cc(cc: ConditionCode) -> ConditionCode {
    use ConditionCode as C;
    match cc {
        C::e => C::ne,
        C::ne => C::e,
        C::l => C::ge,
        C::ge => C::l,
        C::le => C::g,
        C::g => C::le,
        C::b => C::ae,
        C::ae => C::b,
        C::be => C::a,
        C::a => C::be,
        C::s => C::ns,
        C::ns => C::s,
        other => other,
    }
}

/// Render one non-terminator instruction; returns None when it only sets flags.
fn one(
    d: &Disassembler,
    fm: &mut IntelFormatter,
    i: &Instruction,
    cmp: &mut Option<CmpState>,
    ret: &str,
    ctx: &mut Ctx,
    sigs: &HashMap<String, usize>,
) -> Option<String> {
    use Mnemonic::*;
    let m = i.mnemonic();
    let two = i.op_count() == 2;
    let is_reg0 = i.op0_kind() == OpKind::Register;
    let reg0 = || reg_name(i.op0_register());
    let zeroing = matches!(m, Xor | Sub) && two && i.op0_kind() == OpKind::Register && i.op1_kind() == OpKind::Register && i.op0_register() == i.op1_register();
    let stmt = match m {
        Nop | Int3 => return None,
        // stack-pointer bookkeeping is frame noise once variables are named
        Add | Sub if is_reg0 && matches!(i.op0_register(), Register::RSP | Register::ESP) => return None,
        Mov if two && i.op0_register() == Register::RBP && i.op1_kind() == OpKind::Register && i.op1_register() == Register::RSP => return None,
        Mov if two && i.op0_register() == Register::EBP && i.op1_kind() == OpKind::Register && i.op1_register() == Register::ESP => return None,
        Push if matches!(i.op0_kind(), OpKind::Register) && matches!(i.op0_register(), Register::RBP | Register::EBP) && matches!(ctx.frame, Frame::Rbp) => return None,
        Pop if matches!(i.op0_kind(), OpKind::Register) && matches!(i.op0_register(), Register::RBP | Register::EBP) && matches!(ctx.frame, Frame::Rbp) => return None,
        Mov | Movzx | Movsx | Movsxd if two => {
            let dst = op(fm, i, 0, ctx);
            let src = op(fm, i, 1, ctx);
            if is_reg0 {
                env_set(ctx, reg0(), src.clone());
            }
            format!("{dst} = {src};")
        }
        Lea if two => {
            let dst = op(fm, i, 0, ctx);
            let t = lea_target(fm, i, ctx);
            if is_reg0 {
                env_set(ctx, reg0(), t.clone());
            }
            format!("{dst} = {t};")
        }
        Xor if two && is_reg0 && i.op1_kind() == OpKind::Register && i.op0_register() == i.op1_register() => {
            let r = reg0();
            env_set(ctx, r.clone(), "0".into());
            format!("{r} = 0;")
        }
        Xor if two => {
            if is_reg0 {
                env_kill(ctx, &reg0());
            }
            format!("{} ^= {};", op(fm, i, 0, ctx), op(fm, i, 1, ctx))
        }
        Add if two => {
            if is_reg0 && matches!(i.op1_kind(), OpKind::Immediate8 | OpKind::Immediate8to32 | OpKind::Immediate8to64 | OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate64) {
                let r = reg0();
                let imm = i.immediate(1);
                let e = ctx.env.get(&r).cloned().unwrap_or_else(|| r.clone());
                env_set(ctx, r.clone(), format!("({e} + 0x{imm:x})"));
            } else if is_reg0 {
                env_kill(ctx, &reg0());
            }
            format!("{} += {};", op(fm, i, 0, ctx), op(fm, i, 1, ctx))
        }
        Sub if two => {
            if is_reg0 && matches!(i.op1_kind(), OpKind::Immediate8 | OpKind::Immediate8to32 | OpKind::Immediate8to64 | OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate64) {
                let r = reg0();
                let imm = i.immediate(1);
                let e = ctx.env.get(&r).cloned().unwrap_or_else(|| r.clone());
                env_set(ctx, r.clone(), format!("({e} - 0x{imm:x})"));
            } else if is_reg0 {
                env_kill(ctx, &reg0());
            }
            format!("{} -= {};", op(fm, i, 0, ctx), op(fm, i, 1, ctx))
        }
        And if two => {
            if is_reg0 {
                env_kill(ctx, &reg0());
            }
            format!("{} &= {};", op(fm, i, 0, ctx), op(fm, i, 1, ctx))
        }
        // or x, -1 leaves every bit set whatever x was, so the old value does not take
        // part: it is an assignment. A mask that is not all ones keeps the |= form.
        Or if two && imm_all_ones(i) => {
            let ones = format!("0x{:x}", ones_mask(i));
            if is_reg0 {
                env_set(ctx, reg0(), ones.clone());
            }
            format!("{} = {ones};", op(fm, i, 0, ctx))
        }
        Or if two => {
            if is_reg0 {
                env_kill(ctx, &reg0());
            }
            format!("{} |= {};", op(fm, i, 0, ctx), op(fm, i, 1, ctx))
        }
        Shl if two => {
            if is_reg0 {
                env_kill(ctx, &reg0());
            }
            format!("{} <<= {};", op(fm, i, 0, ctx), op(fm, i, 1, ctx))
        }
        Shr | Sar if two => {
            if is_reg0 {
                env_kill(ctx, &reg0());
            }
            format!("{} >>= {};", op(fm, i, 0, ctx), op(fm, i, 1, ctx))
        }
        // imul dst, src, imm: the destination does not take part in the product
        Imul if i.op_count() == 3 => {
            let dst = op(fm, i, 0, ctx);
            let src = if i.op1_kind() == OpKind::Register { reg_name(i.op1_register()) } else { op(fm, i, 1, ctx) };
            let imm = match i.op2_kind() {
                OpKind::Immediate8 | OpKind::Immediate8to32 | OpKind::Immediate8to64 | OpKind::Immediate16 | OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate64 => format!("0x{:x}", i.immediate(2)),
                _ => op(fm, i, 2, ctx),
            };
            if is_reg0 {
                env_set(ctx, reg0(), format!("({src} * {imm})"));
            }
            format!("{dst} = {src} * {imm};")
        }
        Imul if two => {
            if is_reg0 {
                env_kill(ctx, &reg0());
            }
            format!("{} *= {};", op(fm, i, 0, ctx), op(fm, i, 1, ctx))
        }
        Inc => {
            if is_reg0 {
                env_kill(ctx, &reg0());
            }
            format!("{}++;", op(fm, i, 0, ctx))
        }
        Dec => {
            if is_reg0 {
                env_kill(ctx, &reg0());
            }
            format!("{}--;", op(fm, i, 0, ctx))
        }
        Neg => format!("{0} = -{0};", op(fm, i, 0, ctx)),
        Not => format!("{0} = ~{0};", op(fm, i, 0, ctx)),
        Push => {
            let v = op(fm, i, 0, ctx);
            ctx.pushes.push(v.clone());
            format!("push({v});")
        }
        Pop => {
            if is_reg0 {
                env_kill(ctx, &reg0());
            }
            format!("{} = pop();", op(fm, i, 0, ctx))
        }
        Leave => "leave();  // mov rsp, rbp; pop rbp".to_string(),
        Cmp if two => {
            *cmp = Some(CmpState { a: op(fm, i, 0, ctx), b: op(fm, i, 1, ctx), is_test: false, carry: None });
            return None;
        }
        Test if two => {
            *cmp = Some(CmpState { a: op(fm, i, 0, ctx), b: op(fm, i, 1, ctx), is_test: true, carry: None });
            return None;
        }
        Call => {
            let import = d.import_target(i);
            let target = if let Some(imp) = import.clone() {
                imp
            } else if matches!(i.op0_kind(), OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64) {
                d.name_of(i.near_branch_target())
            } else {
                format!("(*{})(/* indirect */)", op(fm, i, 0, ctx))
            };
            let mut args = call_args(ctx);
            // an import takes the number of arguments its prototype declares, and the rest of the
            // window is whatever the caller's registers held
            if let Some((dll, name)) = import.as_deref().and_then(|s| s.split_once('!')) {
                if let Some(n) = crate::emu::call_arg_count(dll, name) {
                    args = keep_args(&args, n);
                }
            } else if let Some(n) = sigs.get(&target).filter(|n| **n > 0) {
                // an internal callee's own body says how many arguments it reads; a register the
                // caller never set up past that count is the window, not an argument, while a value
                // it did set up is never dropped
                args = trim_placeholders(&args, *n);
            }
            ctx.pushes.clear();
            clobber_caller_saved(ctx);
            format!("{ret} = {target}({args});")
        }
        // bt reads one bit into CF and changes nothing else, so the useful statement is
        // the branch that follows; bts, btr and btc also set, clear or flip the bit. A
        // bit index past the operand width walks into the next word, which this does
        // not model, so those keep the raw form.
        Bt | Bts | Btr | Btc if two && bt_certain(i) => {
            let dst = op(fm, i, 0, ctx);
            let idx = bt_index(i);
            *cmp = Some(CmpState {
                a: String::new(),
                b: String::new(),
                is_test: false,
                carry: Some(format!("(({dst} >> {idx}) & 1) != 0")),
            });
            match m {
                Bt => return None,
                Bts => {
                    if is_reg0 {
                        env_kill(ctx, &reg0());
                    }
                    format!("{dst} |= (1 << {idx});")
                }
                Btr => {
                    if is_reg0 {
                        env_kill(ctx, &reg0());
                    }
                    format!("{dst} &= ~(1 << {idx});")
                }
                _ => {
                    if is_reg0 {
                        env_kill(ctx, &reg0());
                    }
                    format!("{dst} ^= (1 << {idx});")
                }
            }
        }
        Cmovo | Cmovno | Cmovb | Cmovae | Cmove | Cmovne | Cmovbe | Cmova | Cmovs | Cmovns | Cmovp | Cmovnp | Cmovl | Cmovge | Cmovle | Cmovg if two => {
            let dst = op(fm, i, 0, ctx);
            let src = op(fm, i, 1, ctx);
            if is_reg0 {
                env_kill(ctx, &reg0());
            }
            format!("{dst} = ({}) ? {src} : {dst};", cond_text(i.condition_code(), cmp))
        }
        // sbb x, x gives 0 or all ones from the carry. That is certain only when the
        // carry is one this pass derived (a compare, a negate or a bit test); a borrow
        // chain out of a wider compare is not, and keeps the raw form.
        Sbb if two && i.op0_kind() == OpKind::Register && i.op1_kind() == OpKind::Register
            && i.op0_register() == i.op1_register()
            && cmp.as_ref().map(|c| c.carry.is_some()).unwrap_or(false) =>
        {
            let dst = op(fm, i, 0, ctx);
            let cond = cond_text(ConditionCode::b, cmp);
            let ones = match i.op0_register().size() {
                8 => "0xffffffffffffffff",
                4 => "0xffffffff",
                2 => "0xffff",
                _ => "0xff",
            };
            if is_reg0 {
                env_kill(ctx, &reg0());
            }
            format!("{dst} = ({cond}) ? {ones} : 0;")
        }
        Sete | Setne | Setl | Setle | Setg | Setge | Seta | Setae | Setb | Setbe | Sets | Setns | Seto | Setno | Setp | Setnp => {
            let dst = op(fm, i, 0, ctx);
            if is_reg0 {
                env_kill(ctx, &reg0());
            }
            format!("{dst} = ({});", cond_text(i.condition_code(), cmp))
        }
        _ if i.flow_control() == FlowControl::ConditionalBranch => {
            format!("if ({}) goto loc_{:x};", cond_text(i.condition_code(), cmp), i.near_branch_target())
        }
        _ => {
            if is_reg0 {
                env_kill(ctx, &reg0());
            }
            let mut t = String::new();
            fm.format(i, &mut t);
            format!("/* {t} */")
        }
    };
    // an ALU write leaves ZF/SF describing its own result, so the branch that follows
    // compares against zero instead of printing an opaque flags(...) expression
    if matches!(m, Inc | Dec | Add | Sub | And | Or | Xor | Shl | Shr | Sar | Neg) && !zeroing {
        let dst = op(fm, i, 0, ctx);
        let carry = if m == Neg { Some(format!("{dst} != 0")) } else { None };
        *cmp = Some(CmpState { a: dst.clone(), b: dst, is_test: true, carry });
    }
    Some(stmt)
}

/// A register name as it appears in the text, kept for the length of the run.
fn leak(s: String) -> &'static str {
    Box::leak(s.into_boxed_str())
}

/// The arguments of a call, split at the commas that are not inside a nested call or a cast.
fn arg_parts(args: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut depth, mut start) = (0usize, 0usize);
    for (i, c) in args.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                out.push(args[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    let last = args[start..].trim();
    if !last.is_empty() {
        out.push(last);
    }
    out
}

/// Trailing argument registers the caller never set up, trimmed down to the count the callee reads.
/// A value the caller did set up is never trimmed, whatever the callee's count says.
fn trim_placeholders(args: &str, n: usize) -> String {
    let mut parts = arg_parts(args);
    while parts.len() > n && matches!(parts.last(), Some(&"rcx") | Some(&"rdx") | Some(&"r8") | Some(&"r9")) {
        parts.pop();
    }
    parts.join(", ")
}

/// The arguments a call prints, cut to the count the callee declares. The list is split at the
/// commas that are not inside a nested call or a cast.
fn keep_args(args: &str, n: usize) -> String {
    if n == 0 {
        return String::new();
    }
    let (mut depth, mut seen) = (0usize, 0usize);
    for (i, c) in args.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                seen += 1;
                if seen == n {
                    return args[..i].trim_end().to_string();
                }
            }
            _ => {}
        }
    }
    args.to_string()
}

/// Best-effort call arguments from the linear env of this block.
fn call_args(ctx: &Ctx) -> String {
    if ctx.bits == 64 {
        let mut args = Vec::new();
        for regs in [
            ["rcx", "ecx"].as_slice(),
            ["rdx", "edx"].as_slice(),
            ["r8", "r8d"].as_slice(),
            ["r9", "r9d"].as_slice(),
        ] {
            match env_get(ctx, regs) {
                Some(v) => args.push(v),
                None => args.push(regs[0].to_string()),
            }
        }
        for p in &ctx.pushes {
            args.push(p.clone());
        }
        // trim trailing raw-register placeholders
        while matches!(args.last().map(|s| s.as_str()), Some("rcx") | Some("rdx") | Some("r8") | Some("r9")) {
            args.pop();
        }
        args.join(", ")
    } else {
        ctx.pushes.iter().rev().cloned().collect::<Vec<_>>().join(", ")
    }
}

// ---------------------------------------------------------------- blocks & tails

#[derive(Clone)]
enum Tail {
    None,
    Ret(String),
    Fall(u64),
    Goto(u64),
    Indirect(String),
    Switch {
        index: String,
        jt: crate::switch::JumpTable,
        default: Option<u64>,
        bodies: Vec<Option<Vec<String>>>,
        default_body: Option<Vec<String>>,
    },
    Cond { cc: ConditionCode, cmp: Option<CmpState>, t: u64, f: u64 },
}

#[derive(Clone)]
struct PBlock {
    start: u64,
    stmts: Vec<String>,
    tail: Tail,
}

#[derive(Clone)]
enum Region {
    Block(PBlock),
    Seq(Vec<Region>),
    If { addr: u64, cond: String, then: Box<Region>, els: Option<Box<Region>> },
    While { addr: u64, cond: String, forever: bool, exits: Vec<u64>, body: Box<Region> },
    DoWhile { addr: u64, cond: String, body: Box<Region> },
}

/// A loop that is already printed as while or do-while does not need the jump back to
/// its own header: the closing brace says it. The label goes with it, since nothing
/// else points at the header.
fn strip_loop_back_edges(r: &mut Region) {
    match r {
        Region::While { addr, body, .. } | Region::DoWhile { addr, body, .. } => {
            let h = *addr;
            strip_tail_goto(body, h);
            strip_loop_back_edges(body);
        }
        Region::If { then, els, .. } => {
            strip_loop_back_edges(then);
            if let Some(e) = els {
                strip_loop_back_edges(e);
            }
        }
        Region::Seq(v) => {
            for x in v.iter_mut() {
                strip_loop_back_edges(x);
            }
        }
        Region::Block(_) => {}
    }
}

fn strip_tail_goto(r: &mut Region, target: u64) {
    match r {
        Region::Seq(v) => {
            if let Some(last) = v.last_mut() {
                strip_tail_goto(last, target);
            }
        }
        Region::Block(b) => {
            if matches!(b.tail, Tail::Goto(t) | Tail::Fall(t) if t == target) {
                b.tail = Tail::None;
            }
        }
        _ => {}
    }
}


fn first_addr(r: &Region) -> u64 {
    match r {
        Region::Block(b) => b.start,
        Region::Seq(v) => v.first().map(first_addr).unwrap_or(0),
        Region::If { addr, .. } | Region::While { addr, .. } | Region::DoWhile { addr, .. } => *addr,
    }
}

fn in_data_va(d: &Disassembler, t: u64) -> bool {
    t >= d.base
        && t - d.base <= u32::MAX as u64
        && d.p.section_of_rva((t - d.base) as u32).map(|s| s.readable && !s.executable).unwrap_or(false)
}

/// Recognise a switch dispatch in this block: the table it reads and the index
/// expression the cases are selected with.
fn switch_shape(d: &Disassembler, f: &Function, b: &crate::disasm::Block, ctx: &Ctx) -> Option<(String, crate::switch::JumpTable, Option<u64>)> {
    let mut rel_base: Option<u64> = None;
    let mut data_lea: Option<u64> = None;
    let mut loaded_index: Option<Register> = None;
    let mut direct: Option<(u64, Option<Register>)> = None;
    let mut bound: Option<(Register, u64)> = None;
    let mut default: Option<u64> = None;
    for ins in &b.insns {
        if ins.mnemonic() == Mnemonic::Lea && ins.op1_kind() == OpKind::Memory && ins.is_ip_rel_memory_operand() {
            let t = ins.ip_rel_memory_address();
            if in_data_va(d, t) {
                data_lea = Some(t);
            } else if d.is_exec(t) {
                rel_base = Some(t);
            }
            continue;
        }
        if ins.mnemonic() == Mnemonic::Cmp && ins.op0_kind() == OpKind::Register {
            if let Some(v) = (0..ins.op_count()).filter(|&k| k > 0).find_map(|k| match ins.op_kind(k) {
                OpKind::Immediate8 | OpKind::Immediate8to32 | OpKind::Immediate8to64 | OpKind::Immediate16 | OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate64 => Some(ins.immediate(k)),
                _ => None,
            }) {
                bound = Some((ins.op0_register().full_register(), v));
            }
            continue;
        }
        if ins.flow_control() == FlowControl::ConditionalBranch {
            if let Some((r, _)) = bound {
                let cc = ins.condition_code();
                if matches!(cc, ConditionCode::a | ConditionCode::ae | ConditionCode::b | ConditionCode::be | ConditionCode::g | ConditionCode::ge | ConditionCode::l | ConditionCode::le) {
                    let t = ins.near_branch_target();
                    if d.is_exec(t) {
                        default = Some(t);
                    }
                }
                let _ = r;
            }
            continue;
        }
        if ins.memory_index() != Register::None {
            if ins.is_ip_rel_memory_operand() {
                direct = Some((ins.ip_rel_memory_address(), Some(ins.memory_index())));
            } else if ins.memory_base() == Register::None {
                direct = Some((ins.memory_displacement64(), Some(ins.memory_index())));
            } else {
                loaded_index = Some(ins.memory_index());
            }
        }
    }
    // the dispatch often sits in its own block (the range check splits it off), so a
    // table label loaded just before the branch belongs to the block above this one
    if data_lea.is_none() || rel_base.is_none() {
        let mut last_data: Option<(u64, u64)> = None;
        let mut last_code: Option<(u64, u64)> = None;
        for bb in &f.blocks {
            for ins in &bb.insns {
                if ins.ip() >= b.start || ins.mnemonic() != Mnemonic::Lea || ins.op1_kind() != OpKind::Memory || !ins.is_ip_rel_memory_operand() {
                    continue;
                }
                let t = ins.ip_rel_memory_address();
                if in_data_va(d, t) {
                    if last_data.map(|(ip, _)| ins.ip() > ip).unwrap_or(true) {
                        last_data = Some((ins.ip(), t));
                    }
                } else if d.is_exec(t) && last_code.map(|(ip, _)| ins.ip() > ip).unwrap_or(true) {
                    last_code = Some((ins.ip(), t));
                }
            }
        }
        if data_lea.is_none() {
            data_lea = last_data.map(|(_, t)| t);
        }
        if rel_base.is_none() {
            rel_base = last_code.map(|(_, t)| t);
        }
    }
    // the range check also splits off: the compare and the out-of-range branch end the
    // block that falls through into the dispatch
    if bound.is_none() || default.is_none() {
        let prev = f.blocks.iter().find(|bb| {
            let end = bb.insns.iter().map(|i| i.len() as u64).sum::<u64>();
            bb.start + end == b.start
        });
        if let Some(bb) = prev {
            for ins in &bb.insns {
                if ins.mnemonic() == Mnemonic::Cmp && ins.op0_kind() == OpKind::Register {
                    if let Some(v) = (0..ins.op_count()).filter(|&k| k > 0).find_map(|k| match ins.op_kind(k) {
                        OpKind::Immediate8 | OpKind::Immediate8to32 | OpKind::Immediate8to64 | OpKind::Immediate16 | OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate64 => Some(ins.immediate(k)),
                        _ => None,
                    }) {
                        bound = Some((ins.op0_register().full_register(), v));
                    }
                }
                if ins.flow_control() == FlowControl::ConditionalBranch && bound.is_some() {
                    let cc = ins.condition_code();
                    if matches!(cc, ConditionCode::a | ConditionCode::ae | ConditionCode::b | ConditionCode::be | ConditionCode::g | ConditionCode::ge | ConditionCode::l | ConditionCode::le) {
                        let t = ins.near_branch_target();
                        if d.is_exec(t) {
                            default = Some(t);
                        }
                    }
                }
            }
        }
    }
    let (table, idx) = match direct {
        Some((t, i)) => (t, i),
        None => (data_lea?, loaded_index),
    };
    let jt = crate::switch::table_at_with(d.p, table, rel_base)?;
    let index = idx
        .map(|r| {
            let n = reg_name(r);
            ctx.env.get(&n).cloned().unwrap_or(n)
        })
        .unwrap_or_else(|| "index".to_string());
    let default = default.filter(|t| *t != table);
    Some((index, jt, default))
}

/// The position the calling convention gives an argument register, counting from one.
fn position(reg: &str) -> usize {
    match reg {
        "rcx" => 1,
        "rdx" => 2,
        "r8" => 3,
        _ => 4,
    }
}

/// True when the instruction replaces operand 0 without reading it first.
fn writes_operand0(i: &Instruction) -> bool {
    let m = i.mnemonic();
    if matches!(m, Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd | Mnemonic::Lea | Mnemonic::Pop) {
        return true;
    }
    matches!(m, Mnemonic::Xor | Mnemonic::Sub | Mnemonic::And)
        && i.op0_kind() == OpKind::Register
        && i.op1_kind() == OpKind::Register
        && i.op0_register() == i.op1_register()
}

/// The argument registers a body reads before it writes them, the widths they are read at, and the
/// narrow alias a register is first written through. Read from the instruction stream, so a
/// signature does not depend on how any call happens to print.
#[allow(clippy::type_complexity)]
fn param_scan(
    d: &Disassembler,
    f: &Function,
) -> (
    BTreeMap<&'static str, (&'static str, &'static str, usize)>,
    BTreeMap<&'static str, (&'static str, &'static str)>,
    Option<usize>,
) {
    const ARGS: [&str; 4] = ["rcx", "rdx", "r8", "r9"];
    let frame = detect_frame(f, d.bits);
    let mut first: BTreeMap<&'static str, (&'static str, &'static str, usize)> = BTreeMap::new();
    let mut narrow: BTreeMap<&'static str, (&'static str, &'static str)> = BTreeMap::new();
    let mut done: BTreeSet<&'static str> = BTreeSet::new();
    let mut called: BTreeSet<&'static str> = BTreeSet::new();
    let mut top: Option<usize> = None;
    for b in &f.blocks {
        for i in &b.insns {
            if let Some((_, name, _)) = mem_name(i, &frame, d.bits) {
                if let Some(hex) = name.strip_prefix("arg_") {
                    if let Ok(n) = usize::from_str_radix(hex, 16) {
                        top = Some(top.map_or(n, |t: usize| t.max(n)));
                    }
                }
            }
            // a call passes whatever the convention carries in those registers, so the body reads
            // them here even though the instruction names none of them
            if i.flow_control() == FlowControl::Call {
                for r in ARGS {
                    called.insert(r);
                }
            }
            for k in 0..i.op_count() {
                if i.op_kind(k) != OpKind::Register {
                    continue;
                }
                let alias = reg_name(i.op_register(k).full_register());
                let Some(reg) = canonical(&alias) else { continue };
                if !ARGS.contains(&reg) || done.contains(reg) || first.contains_key(reg) {
                    continue;
                }
                let size = i.op_register(k).size() as u32;
                let rank = match size {
                    8 => 0,
                    4 => 1,
                    2 => 2,
                    _ => 3,
                };
                if k == 0 && writes_operand0(i) {
                    // a write whose source is the same register reads the value the caller passed,
                    // which is how a body that widens or narrows its own parameter starts
                    // a zeroing idiom writes without reading, whatever it names on both sides
                    let copies = matches!(i.mnemonic(), Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd);
                    let self_read = if copies { (0..i.op_count()).filter(|j| *j != k).find_map(|j| {
                        if i.op_kind(j) != OpKind::Register {
                            return None;
                        }
                        let a = reg_name(i.op_register(j).full_register());
                        if canonical(&a) == Some(reg) {
                            Some((a, i.op_register(j).size() as u32))
                        } else {
                            None
                        }
                    }) } else { None };
                    if let Some((a, w)) = self_read {
                        first.insert(reg, (leak(a), ty_of(w), 0));
                        continue;
                    }
                    // a write through a wider alias leaves nothing of the caller's value, while a
                    // 16 or 8 bit write sets part of it and the rest still comes from the caller
                    if rank >= 2 {
                        let what = if rank == 2 { "its low 16 bits" } else { "its low byte" };
                        narrow.insert(reg, (leak(alias), what));
                    } else {
                        done.insert(reg);
                    }
                    continue;
                }
                first.insert(reg, (leak(alias), ty_of(size), rank));
            }
            // a register the instruction only addresses through a memory operand is read in full
            for r in [i.memory_base(), i.memory_index()] {
                if r == Register::None {
                    continue;
                }
                let Some(reg) = canonical(&reg_name(r.full_register())) else { continue };
                if ARGS.contains(&reg) && !done.contains(reg) && !first.contains_key(reg) {
                    first.insert(reg, (leak(reg.to_string()), "u64", 0));
                }
            }
        }
    }
    for r in ARGS {
        if called.contains(r) && !done.contains(r) && !first.contains_key(r) {
            first.insert(r, (r, "u64", 0));
        }
    }
    (first, narrow, top)
}

/// The argument count each function's body supports, for callers that render more than one function.
/// A function whose body was not decoded has no evidence and is left out, which keeps the output
/// for calls to it exactly as it is today.
pub fn signatures(d: &Disassembler, funcs: &[Function]) -> HashMap<String, usize> {
    let mut out = HashMap::new();
    if d.bits != 64 {
        return out;
    }
    for f in funcs {
        if f.blocks.is_empty() {
            continue;
        }
        let (first, _, top) = param_scan(d, f);
        let regs = ["rcx", "rdx", "r8", "r9"].iter().filter(|r| first.contains_key(*r)).count();
        let stack = top.filter(|t| *t >= 4).map_or(0, |t| t + 1);
        out.insert(f.name.clone(), regs.max(stack));
    }
    out
}

fn build_pblocks(d: &Disassembler, f: &Function, frame: &Frame, sigs: &HashMap<String, usize>) -> HashMap<u64, PBlock> {
    let mut fm = Disassembler::formatter();
    let ret = if d.bits == 64 { "rax" } else { "eax" };
    let mut out = HashMap::new();
    for b in &f.blocks {
        let mut ctx = Ctx { frame, bits: d.bits, env: HashMap::new(), pushes: Vec::new(), vars: BTreeMap::new() };
        let mut cmp: Option<CmpState> = None;
        let mut stmts = Vec::new();
        let mut stmt_insns: Vec<u64> = Vec::new();
        let n = b.insns.len();
        for (k, insn) in b.insns.iter().enumerate() {
            let last = k + 1 == n;
            if last {
                // terminator
                let tail = match insn.flow_control() {
                    FlowControl::Return => Tail::Ret(format!("return {ret};")),
                    FlowControl::UnconditionalBranch => {
                        if matches!(insn.op0_kind(), OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64) {
                            Tail::Goto(insn.near_branch_target())
                        } else if let Some(imp) = d.import_target(insn) {
                            Tail::Ret(format!("return {imp}(/* tail call */);"))
                        } else {
                            Tail::Indirect(format!("goto *{};  // indirect", op(&mut fm, insn, 0, &mut ctx)))
                        }
                    }
                    FlowControl::IndirectBranch if d.import_target(insn).is_some() => {
                        Tail::Ret(format!("return {}(/* tail call through the import table */);", d.import_target(insn).unwrap_or_default()))
                    }
                    FlowControl::IndirectBranch if matches!(insn.mnemonic(), Mnemonic::Jmp) => {
                        match switch_shape(d, f, b, &ctx) {
                            Some((index, jt, default)) => Tail::Switch { index, jt, default, bodies: Vec::new(), default_body: None },
                            None => {
                                let target = op(&mut fm, insn, 0, &mut ctx);
                                Tail::Indirect(format!("goto *{target};  // indirect (no jump table found in this block)"))
                            }
                        }
                    }
                    FlowControl::ConditionalBranch => Tail::Cond {
                        cc: insn.condition_code(),
                        cmp: cmp.clone(),
                        t: insn.near_branch_target(),
                        f: insn.next_ip(),
                    },
                    _ if insn.mnemonic() == Mnemonic::Int3 => Tail::Ret("/* int3 */ return;".into()),
                    _ => {
                        if let Some(l) = one(d, &mut fm, insn, &mut cmp, ret, &mut ctx, sigs) {
                            stmts.push(l);
                        }
                        Tail::Fall(insn.next_ip())
                    }
                };
                let (kept, dropped, _) = prune_arg_setup(prune_dead_ret(stmts.clone(), ret));
                for (i, a) in stmt_insns.iter().enumerate() {
                    record_insn(*a, if dropped.contains(&i) { ELIDED_ARG } else { "stmt" });
                }
                record_insn(insn.ip(), "tail");
                out.insert(b.start, PBlock { start: b.start, stmts: kept.into_iter().map(|l| annotate_api(annotate_strings(d, l))).collect(), tail });
                stmts.clear();
                stmt_insns.clear();
            } else if let Some(l) = one(d, &mut fm, insn, &mut cmp, ret, &mut ctx, sigs) {
                stmts.push(l);
                stmt_insns.push(insn.ip());
            } else {
                record_insn(insn.ip(), ELIDED_NONE);
            }
        }
    }
    out
}

// ---------------------------------------------------------------- structurizer

/// A stand-in node for a loop body with two entry points.
const SYNTH: u64 = u64::MAX;

struct Graph {
    regions: HashMap<u64, Region>,
    succ: HashMap<u64, Vec<u64>>,
}

impl Graph {
    fn preds(&self) -> HashMap<u64, Vec<u64>> {
        let mut p: HashMap<u64, Vec<u64>> = HashMap::new();
        for (n, ss) in &self.succ {
            for s in ss {
                p.entry(*s).or_default().push(*n);
            }
        }
        p
    }

    #[allow(dead_code)]
    fn reachable(&self, from: u64, avoid: &[u64]) -> BTreeSet<u64> {
        let mut seen = BTreeSet::new();
        let mut stack = vec![from];
        while let Some(n) = stack.pop() {
            if avoid.contains(&n) || !self.regions.contains_key(&n) || !seen.insert(n) {
                continue;
            }
            for s in self.succ.get(&n).cloned().unwrap_or_default() {
                stack.push(s);
            }
        }
        seen
    }

    fn dominators(&self, entry: u64) -> HashMap<u64, BTreeSet<u64>> {
        let nodes: BTreeSet<u64> = self.regions.keys().copied().collect();
        let preds = self.preds();
        let mut dom: HashMap<u64, BTreeSet<u64>> = HashMap::new();
        for &n in &nodes {
            dom.insert(n, if n == entry { [n].into() } else { nodes.clone() });
        }
        loop {
            let mut changed = false;
            for &n in &nodes {
                if n == entry {
                    continue;
                }
                let ps = preds.get(&n).cloned().unwrap_or_default();
                let mut new: BTreeSet<u64> = nodes.clone();
                for p in &ps {
                    if let Some(dp) = dom.get(p) {
                        new = new.intersection(dp).copied().collect();
                    }
                }
                new.insert(n);
                if new != dom[&n] {
                    dom.insert(n, new);
                    changed = true;
                }
            }
            if !changed {
                return dom;
            }
        }
    }

    /// Immediate post-dominator via a virtual exit node (handles functions
    /// that never return, e.g. CRT entry points that end in ExitProcess).
    fn ipdom(&self) -> HashMap<u64, u64> {
        const EXIT: u64 = u64::MAX;
        let mut nodes: BTreeSet<u64> = self.regions.keys().copied().collect();
        nodes.insert(EXIT);
        // exit nodes: no alive successors, or an unconditional Ret/Indirect tail
        let is_exit = |n: u64| -> bool {
            let alive: Vec<u64> = self.succ.get(&n).cloned().unwrap_or_default().into_iter().filter(|s| self.regions.contains_key(s)).collect();
            alive.is_empty()
        };
        let succ_of = |n: u64| -> Vec<u64> {
            if n == EXIT {
                return Vec::new();
            }
            let alive: Vec<u64> = self.succ.get(&n).cloned().unwrap_or_default().into_iter().filter(|s| self.regions.contains_key(s)).collect();
            if alive.is_empty() {
                vec![EXIT]
            } else {
                alive
            }
        };
        let mut pdom: HashMap<u64, BTreeSet<u64>> = HashMap::new();
        for &n in &nodes {
            pdom.insert(n, if n == EXIT { [EXIT].into() } else { nodes.clone() });
        }
        loop {
            let mut changed = false;
            for &n in &nodes {
                if n == EXIT {
                    continue;
                }
                let mut new: BTreeSet<u64> = nodes.clone();
                for s in succ_of(n) {
                    if let Some(ds) = pdom.get(&s) {
                        new = new.intersection(ds).copied().collect();
                    }
                }
                new.insert(n);
                if new != pdom[&n] {
                    pdom.insert(n, new);
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        let _ = is_exit;
        let mut out = HashMap::new();
        for &n in &nodes {
            if n == EXIT {
                continue;
            }
            let strict: Vec<u64> = pdom[&n].iter().copied().filter(|&d| d != n && d != EXIT).collect();
            // immediate = the strict postdom that every other strict postdom post-dominates
            'cand: for &c in &strict {
                for &o in &strict {
                    if o != c && !pdom[&c].contains(&o) {
                        continue 'cand;
                    }
                }
                out.insert(n, c);
                break;
            }
        }
        out
    }
}

/// Structurize one (sub)graph with the given entry; returns the region tree.
fn structurize(mut g: Graph, entry: u64, depth: u32) -> Region {
    if depth > 32 {
        return finish_linear(g, entry);
    }
    loop {
        let preds = g.preds();
        let mut changed = false;

        // ---- 1. sequence collapse: A -> B, B's only pred is A
        let mut cand: Vec<u64> = g.regions.keys().copied().collect();
        cand.sort_unstable();
        for a in cand {
            let ss = g.succ.get(&a).cloned().unwrap_or_default();
            if ss.len() != 1 {
                continue;
            }
            let b = ss[0];
            if b == a || !g.regions.contains_key(&b) {
                continue;
            }
            if preds.get(&b).map(|p| p.as_slice()) != Some(&[a][..]) {
                continue;
            }
            // A must not end in a conditional (that would lose the other edge)
            if matches!(g.regions.get(&a), Some(Region::Block(pb)) if matches!(pb.tail, Tail::Cond{..})) {
                continue;
            }
            // folding the back-edge source into the loop header would hide the loop:
            // the header has to stay a single block for the loop pass to see it
            if g.succ.get(&b).map(|ss| ss.contains(&a)).unwrap_or(false) {
                continue;
            }
            let ra = g.regions.remove(&a).unwrap();
            let rb = g.regions.remove(&b).unwrap();
            let merged = match ra {
                Region::Seq(mut v) => {
                    v.push(rb);
                    Region::Seq(v)
                }
                other => Region::Seq(vec![other, rb]),
            };
            g.regions.insert(a, merged);
            g.succ.insert(a, g.succ.get(&b).cloned().unwrap_or_default());
            g.succ.remove(&b);
            changed = true;
            break;
        }

        // ---- 2. if / if-else collapse
        if !changed {
            let ipd = g.ipdom();
            let mut cands: Vec<u64> = g
                .regions
                .iter()
                .filter(|(_, r)| matches!(r, Region::Block(pb) if matches!(pb.tail, Tail::Cond{..})))
                .map(|(a, _)| *a)
                .collect();
            cands.sort_unstable();
            for c in cands {
                let Some(Region::Block(pb)) = g.regions.get(&c) else { continue };
                let Tail::Cond { cc, cmp, t, f } = pb.tail.clone() else { continue };
                let Some(&m) = ipd.get(&c) else { continue };
                if m == c {
                    continue; // self loop, handled by loop pass
                }
                let cond = cond_text(cc, &cmp);
                let ncond = cond_text(negate_cc(cc), &cmp);
                // Conservative shapes only: single-block then/else whose only exit is
                // the merge. Anything more complex stays as goto + labels, which is
                // always correct. (Region escapes can lose labels; do not risk it.)
                let single_to = |g: &Graph, n: u64, want: u64| -> bool {
                    let ss = g.succ.get(&n).cloned().unwrap_or_default();
                    ss.iter().all(|&s| s == want)
                };
                if m == f && t != f && g.regions.contains_key(&t) && single_to(&g, t, f) {
                    let body = take_sub(&mut g, &[t].into_iter().collect(), t, depth);
                    g.regions.insert(c, Region::If { addr: c, cond, then: Box::new(body), els: None });
                    g.succ.insert(c, vec![f]);
                    changed = true;
                    break;
                }
                if m == t && t != f && g.regions.contains_key(&f) && single_to(&g, f, t) {
                    let body = take_sub(&mut g, &[f].into_iter().collect(), f, depth);
                    g.regions.insert(c, Region::If { addr: c, cond: ncond, then: Box::new(body), els: None });
                    g.succ.insert(c, vec![t]);
                    changed = true;
                    break;
                }
                if m != t && m != f && g.regions.contains_key(&m) && single_to(&g, t, m) && single_to(&g, f, m) {
                    let then_r = take_sub(&mut g, &[t].into_iter().collect(), t, depth);
                    let els_r = take_sub(&mut g, &[f].into_iter().collect(), f, depth);
                    g.regions.insert(c, Region::If { addr: c, cond, then: Box::new(then_r), els: Some(Box::new(els_r)) });
                    g.succ.insert(c, vec![m]);
                    changed = true;
                    break;
                }
            }
        }

        // ---- 3. loop collapse (natural loops over back edges)
        if !changed {
            let dom = g.dominators(entry);
            let mut backedges: Vec<(u64, u64)> = Vec::new();
            for (n, ss) in &g.succ {
                for s in ss {
                    if n != s && dom.get(n).map(|d| d.contains(s)).unwrap_or(false) {
                        backedges.push((*n, *s));
                    }
                }
            }
            // self loops count too
            for (n, ss) in &g.succ {
                if ss.contains(n) {
                    backedges.push((*n, *n));
                }
            }
            backedges.sort_unstable();
            'outer: for (s, h) in backedges {
                if unfold_loop_header(&mut g, h).is_none() {
                    continue;
                }
                // natural loop of back edge s -> h
                let mut lset: BTreeSet<u64> = [h].into();
                if s != h {
                    lset.insert(s);
                    let mut stack = vec![s];
                    let preds = g.preds();
                    while let Some(m) = stack.pop() {
                        // the header is the loop entry: its own predecessors are outside
                        // the body, so the preheader must not be pulled in
                        if m == h {
                            continue;
                        }
                        for p in preds.get(&m).cloned().unwrap_or_default() {
                            if lset.insert(p) {
                                stack.push(p);
                            }
                        }
                    }
                }
                // body nodes (except h) must have all preds inside the loop
                let preds = g.preds();
                for &n in &lset {
                    if n == h {
                        continue;
                    }
                    for p in preds.get(&n).cloned().unwrap_or_default() {
                        if !lset.contains(&p) {
                            continue 'outer;
                        }
                    }
                }
                let Some(hb) = unfold_loop_header(&mut g, h) else { continue };
                let body_set_early: BTreeSet<u64> = lset.iter().copied().filter(|&n| n != h).collect();
                let mut exits_early: Vec<u64> = Vec::new();
                for &n in &lset {
                    for x in g.succ.get(&n).cloned().unwrap_or_default() {
                        if !lset.contains(&x) && g.regions.contains_key(&x) && !exits_early.contains(&x) {
                            exits_early.push(x);
                        }
                    }
                }
                // the header's test sends both edges back inside the loop, so it is not the
                // loop condition: the loop runs until something breaks out of it, and the
                // test is a diamond at the top of the body
                if let Tail::Cond { cc, cmp, t, f } = &hb.tail {
                    if lset.contains(t) && lset.contains(f) && !body_set_early.is_empty() {
                        let mut h_only = hb.clone();
                        h_only.tail = Tail::None;
                        let mut set = body_set_early.clone();
                        set.insert(SYNTH);
                        g.regions.insert(
                            SYNTH,
                            Region::Block(PBlock {
                                start: SYNTH,
                                stmts: Vec::new(),
                                tail: Tail::Cond { cc: *cc, cmp: cmp.clone(), t: *t, f: *f },
                            }),
                        );
                        g.succ.insert(SYNTH, vec![*t, *f]);
                        let inner = take_sub(&mut g, &set, SYNTH, depth);
                        let body = Region::Seq(vec![Region::Block(h_only), inner]);
                        g.regions.insert(
                            h,
                            Region::While { addr: h, cond: "1".into(), forever: true, exits: exits_early.clone(), body: Box::new(body) },
                        );
                        g.succ.insert(h, exits_early);
                        changed = true;
                        break;
                    }
                }
                let (cond, forever, body_entry, header_exit) = match &hb.tail {
                    Tail::Cond { cc, cmp, t, f } => {
                        let t_in = lset.contains(t);
                        let f_in = lset.contains(f);
                        if *t == h && !f_in {
                            // the test sits at the bottom of the same block: do/while, not while
                            let mut h_only = hb.clone();
                            h_only.tail = Tail::None;
                            g.regions.insert(h, Region::DoWhile { addr: h, cond: cond_text(*cc, cmp), body: Box::new(Region::Block(h_only)) });
                            g.succ.insert(h, vec![*f]);
                            changed = true;
                            break 'outer;
                        }
                        if t_in && !f_in {
                            (cond_text(*cc, cmp), false, Some(*t), vec![*f])
                        } else if f_in && !t_in {
                            (cond_text(negate_cc(*cc), cmp), false, Some(*f), vec![*t])
                        } else {
                            continue; // both in or both out: too complex
                        }
                    }
                    Tail::Goto(t) if lset.contains(t) => ("1".into(), true, Some(*t), Vec::new()),
                    Tail::Fall(t) if lset.contains(t) => ("1".into(), true, Some(*t), Vec::new()),
                    _ => continue,
                };
                let body_set: BTreeSet<u64> = lset.iter().copied().filter(|&n| n != h).collect();
                // conservative: the body must not escape except through the header's exit
                let mut escapes = false;
                for &n in &body_set {
                    for x in g.succ.get(&n).cloned().unwrap_or_default() {
                        if !lset.contains(&x) {
                            escapes = true;
                        }
                    }
                }
                if escapes {
                    // do-while: the header is only entered from outside plus the back edge,
                    // and the single escape leaves from the back-edge source, whose other
                    // edge returns to the header. That is `do { ... } while (cond);`.
                    let mut ok = s != h;
                    let mut escape: Option<u64> = None;
                    for &n in &body_set {
                        for x in g.succ.get(&n).cloned().unwrap_or_default() {
                            if !lset.contains(&x) {
                                if n != s || escape.is_some() {
                                    ok = false;
                                }
                                escape = Some(x);
                            }
                        }
                    }
                    if ok {
                        let preds = g.preds();
                        let inside: Vec<u64> = preds.get(&h).cloned().unwrap_or_default().into_iter().filter(|p| lset.contains(p)).collect();
                        ok = inside.iter().all(|p| *p == s);
                    }
                    if ok {
                        let Some(Region::Block(hb)) = g.regions.get(&h).cloned() else { continue };
                        let entry_ok = matches!(&hb.tail, Tail::Goto(t) | Tail::Fall(t) if lset.contains(t));
                        let Some(Region::Block(sb)) = g.regions.get(&s).cloned() else { continue };
                        let (cond, _) = match &sb.tail {
                            Tail::Cond { cc, cmp, t, f } => {
                                if *t == h {
                                    (cond_text(*cc, cmp), *f)
                                } else if *f == h {
                                    (cond_text(negate_cc(*cc), cmp), *t)
                                } else {
                                    continue;
                                }
                            }
                            _ => continue,
                        };
                        if !entry_ok || escape.is_none() {
                            continue;
                        }
                        let mut h_only = hb.clone();
                        h_only.tail = Tail::None;
                        let mut s_only = sb.clone();
                        s_only.tail = Tail::None;
                        let inner_set: BTreeSet<u64> = body_set.iter().copied().filter(|&n| n != s).collect();
                        let inner = if inner_set.is_empty() {
                            Region::Seq(vec![])
                        } else {
                            let be = match &hb.tail {
                                Tail::Goto(t) | Tail::Fall(t) => *t,
                                _ => continue,
                            };
                            if !inner_set.contains(&be) {
                                continue;
                            }
                            take_sub(&mut g, &inner_set, be, depth)
                        };
                        g.regions.remove(&s);
                        let body = Region::Seq(vec![Region::Block(h_only), inner, Region::Block(s_only)]);
                        g.regions.insert(h, Region::DoWhile { addr: h, cond, body: Box::new(body) });
                        g.succ.insert(h, vec![escape.unwrap_or(0)]);
                        changed = true;
                        break;
                    }
                    continue;
                }
                // collect exit targets for graph consistency
                let mut exits: Vec<u64> = header_exit;
                for &n in &body_set {
                    for x in g.succ.get(&n).cloned().unwrap_or_default() {
                        if !lset.contains(&x) && g.regions.contains_key(&x) && !exits.contains(&x) {
                            exits.push(x);
                        }
                    }
                }
                let body = if body_set.is_empty() {
                    Region::Seq(vec![])
                } else if let Some(be) = body_entry {
                    if body_set.contains(&be) {
                        take_sub(&mut g, &body_set, be, depth)
                    } else {
                        Region::Seq(vec![])
                    }
                } else {
                    Region::Seq(vec![])
                };
                g.regions.insert(h, Region::While { addr: h, cond, forever, exits: exits.clone(), body: Box::new(body) });
                g.succ.insert(h, exits);
                changed = true;
                break;
            }
        }

        if !changed {
            break;
        }
    }
    finish_linear(g, entry)
}

/// Move `set` out of g into a sub-graph, structurize it, return the region.
/// Sequence collapse folds a block into the block before it, so a loop header can end up
/// as the first element of a Seq. The header is identified by its address, so the same
/// node is still there; split the Seq back so the loop pass can work on it.
fn unfold_loop_header(g: &mut Graph, h: u64) -> Option<PBlock> {
    for _ in 0..8 {
        match g.regions.get(&h) {
            Some(Region::Block(b)) => return Some(b.clone()),
            Some(Region::Seq(_)) => {}
            _ => return None,
        }
        let Some(Region::Seq(v)) = g.regions.remove(&h) else { return None };
        let mut it = v.into_iter();
        match it.next() {
            Some(Region::Block(hb)) if hb.start == h => {
                for r in it {
                    let a = first_addr(&r);
                    g.regions.insert(a, r);
                }
                g.regions.insert(h, Region::Block(hb.clone()));
                return Some(hb);
            }
            Some(Region::Seq(inner)) => {
                let mut flat = inner;
                flat.extend(it);
                g.regions.insert(h, Region::Seq(flat));
            }
            Some(other) => {
                let mut back = vec![other];
                back.extend(it);
                g.regions.insert(h, Region::Seq(back));
                return None;
            }
            None => return None,
        }
    }
    None
}

fn take_sub(g: &mut Graph, set: &BTreeSet<u64>, entry: u64, depth: u32) -> Region {
    let mut regions = HashMap::new();
    let mut succ = HashMap::new();
    for &n in set {
        if let Some(r) = g.regions.remove(&n) {
            regions.insert(n, r);
        }
        let ss: Vec<u64> = g.succ.get(&n).cloned().unwrap_or_default().into_iter().filter(|x| set.contains(x)).collect();
        succ.insert(n, ss);
        g.succ.remove(&n);
    }
    structurize(Graph { regions, succ }, entry, depth + 1)
}

/// Whatever is left alive becomes a Seq in (entry, then address) order.
fn finish_linear(mut g: Graph, entry: u64) -> Region {
    let mut addrs: Vec<u64> = g.regions.keys().copied().collect();
    addrs.sort_unstable();
    addrs.sort_by_key(|&a| (a != entry, a));
    let mut v = Vec::new();
    for a in addrs {
        if let Some(r) = g.regions.remove(&a) {
            v.push(r);
        }
    }
    Region::Seq(v)
}

#[allow(dead_code)]
fn single_entry(g: &Graph, set: &BTreeSet<u64>, from: u64) -> bool {
    let preds = g.preds();
    for &n in set {
        for p in preds.get(&n).cloned().unwrap_or_default() {
            if p != from && !set.contains(&p) {
                return false;
            }
        }
    }
    true
}

// ---------------------------------------------------------------- rendering

/// First pass: collect every goto target so labels can be printed.
fn collect_labels(r: &Region, out: &mut BTreeSet<u64>) {
    match r {
        Region::Block(b) => match &b.tail {
            Tail::Goto(t) | Tail::Fall(t) => {
                out.insert(*t);
            }
            Tail::Cond { t, f, .. } => {
                out.insert(*t);
                out.insert(*f);
            }
            Tail::Switch { jt, default, .. } => {
                for t in &jt.targets {
                    out.insert(*t);
                }
                if let Some(d) = default {
                    out.insert(*d);
                }
            }
            _ => {}
        },
        Region::Seq(v) => {
            for (k, x) in v.iter().enumerate() {
                // fallthrough into the next seq element needs no label
                if let (Region::Block(b), Some(next)) = (x, v.get(k + 1)) {
                    let nt = first_addr(next);
                    match &b.tail {
                        Tail::Fall(t) if *t == nt => {}
                        Tail::Goto(t) if *t == nt => {}
                        Tail::Cond { t, f, .. } => {
                            out.insert(*t);
                            if *f != nt {
                                out.insert(*f);
                            }
                        }
                        _ => collect_labels(x, out),
                    }
                    continue;
                }
                if let Region::Block(b) = x {
                    // last element: a Cond's fallthrough continues outside the Seq
                    if let Tail::Cond { t, f, .. } = &b.tail {
                        out.insert(*t);
                        out.insert(*f);
                        continue;
                    }
                }
                collect_labels(x, out);
            }
        }
        Region::If { then, els, .. } => {
            collect_labels(then, out);
            if let Some(e) = els {
                collect_labels(e, out);
            }
        }
        Region::While { body, .. } | Region::DoWhile { body, .. } => collect_labels(body, out),
    }
}

fn render_region(r: &Region, ind: usize, labels: &BTreeSet<u64>, present: &BTreeSet<u64>, skip: &BTreeSet<u64>, breaks: &BTreeSet<u64>, cont: Option<u64>, out: &mut String) {
    let pad = "    ".repeat(ind);
    match r {
        Region::Block(b) => {
            render_block(b, ind, labels, present, skip, breaks, cont, out, false);
        }
        Region::Seq(v) => {
            for (k, x) in v.iter().enumerate() {
                if let Region::Block(b) = x {
                    let suppress = match (v.get(k + 1), &b.tail) {
                        (Some(next), Tail::Fall(t)) | (Some(next), Tail::Goto(t)) => first_addr(next) == *t,
                        (Some(next), Tail::Cond { f, .. }) => first_addr(next) == *f,
                        _ => false,
                    };
                    render_block(b, ind, labels, present, skip, breaks, cont, out, suppress);
                } else {
                    render_region(x, ind, labels, present, skip, breaks, cont, out);
                }
            }
        }
        Region::If { addr, cond, then, els, .. } => {
            record_emitted(*addr);
            if labels.contains(addr) {
                out.push_str(&format!("{pad}loc_{addr:x}:\n"));
            }
            out.push_str(&format!("{pad}if ({cond}) {{\n"));
            render_region(then, ind + 1, labels, present, skip, breaks, cont, out);
            if let Some(e) = els {
                out.push_str(&format!("{pad}}} else {{\n"));
                render_region(e, ind + 1, labels, present, skip, breaks, cont, out);
            }
            out.push_str(&format!("{pad}}}\n"));
        }
        Region::While { addr, cond, forever, exits, body } => {
            record_emitted(*addr);
            if labels.contains(addr) {
                out.push_str(&format!("{pad}loc_{addr:x}:\n"));
            }
            if *forever {
                out.push_str(&format!("{pad}while (1) {{\n"));
            } else {
                out.push_str(&format!("{pad}while ({cond}) {{\n"));
            }
            let mine: BTreeSet<u64> = if *forever { exits.iter().copied().collect() } else { BTreeSet::new() };
            // the label sits on the condition test, so a jump to it is a continue
            render_region(body, ind + 1, labels, present, skip, &mine, Some(*addr), out);
            out.push_str(&format!("{pad}}}\n"));
        }
        Region::DoWhile { addr, cond, body } => {
            record_emitted(*addr);
            if labels.contains(addr) {
                out.push_str(&format!("{pad}loc_{addr:x}:\n"));
            }
            out.push_str(&format!("{pad}do {{\n"));
            render_region(body, ind + 1, labels, present, skip, &BTreeSet::new(), None, out);
            out.push_str(&format!("{pad}}} while ({cond});\n"));
        }
    }
}

fn render_block(b: &PBlock, ind: usize, labels: &BTreeSet<u64>, present: &BTreeSet<u64>, skip: &BTreeSet<u64>, breaks: &BTreeSet<u64>, cont: Option<u64>, out: &mut String, suppress_tail: bool) {
    if skip.contains(&b.start) {
        return;
    }
    record_emitted(b.start);
    let pad = "    ".repeat(ind);
    if labels.contains(&b.start) {
        out.push_str(&format!("{pad}loc_{:x}:\n", b.start));
    }
    for s in &b.stmts {
        out.push_str(&format!("{pad}{s}\n"));
    }
    match &b.tail {
        Tail::None => {}
        Tail::Ret(r) => out.push_str(&format!("{pad}{r}\n")),
        Tail::Switch { index, jt, default, bodies, default_body } => {
            out.push_str(&format!("{pad}switch ({index}) {{  // jump table @ {:#x}: {} cases, {}\n", jt.table_va, jt.entries, jt.kind));
            for (i, t) in jt.targets.iter().enumerate() {
                if let Some(lines) = bodies.get(i).and_then(|b| b.as_ref()) {
                    out.push_str(&format!("{pad}    case {i}:  // 0x{t:x}\n"));
                    for l in lines {
                        out.push_str(&format!("{pad}        {l}\n"));
                    }
                    continue;
                }
                let note = if present.contains(t) { "" } else { "  /* outside decoded code */" };
                out.push_str(&format!("{pad}    case {i}: goto loc_{t:x};{note}\n"));
            }
            if jt.entries > jt.targets.len() {
                out.push_str(&format!("{pad}    /* ... +{} more cases */\n", jt.entries - jt.targets.len()));
            }
            if let Some(df) = default {
                if let Some(lines) = default_body {
                    out.push_str(&format!("{pad}    default:  // 0x{df:x}\n"));
                    for l in lines {
                        out.push_str(&format!("{pad}        {l}\n"));
                    }
                } else if present.contains(df) {
                    out.push_str(&format!("{pad}    default: goto loc_{df:x};\n"));
                }
            }
            out.push_str(&format!("{pad}}}\n"));
        }
        Tail::Fall(t) | Tail::Goto(t) => {
            if !suppress_tail {
                if Some(*t) == cont {
                    out.push_str(&format!("{pad}continue;\n"));
                } else if breaks.contains(t) {
                    out.push_str(&format!("{pad}break;\n"));
                } else if present.contains(t) {
                    out.push_str(&format!("{pad}goto loc_{t:x};\n"));
                } else {
                    out.push_str(&format!("{pad}/* branch to 0x{t:x}: outside decoded code (undecodable or data) */\n"));
                }
            }
        }
        Tail::Indirect(s) => out.push_str(&format!("{pad}{s}\n")),
        Tail::Cond { cc, cmp, t, f } => {
            if Some(*t) == cont {
                out.push_str(&format!("{pad}if ({}) continue;\n", cond_text(*cc, cmp)));
            } else if breaks.contains(t) {
                out.push_str(&format!("{pad}if ({}) break;\n", cond_text(*cc, cmp)));
            } else if present.contains(t) {
                out.push_str(&format!("{pad}if ({}) goto loc_{t:x};\n", cond_text(*cc, cmp)));
            } else {
                out.push_str(&format!("{pad}/* if ({}) goto 0x{t:x} (outside decoded code) */\n", cond_text(*cc, cmp)));
            }
            if !suppress_tail {
                if present.contains(f) {
                    out.push_str(&format!("{pad}goto loc_{f:x};\n"));
                }
            }
        }
    }
}

const CALLEE_SAVED: [&str; 7] = ["rbx", "rsi", "rdi", "r12", "r13", "r14", "r15"];

/// rbp is a saved register too unless the function actually uses it as the frame.
fn is_saved(r: &str, frame: &Frame) -> bool {
    CALLEE_SAVED.contains(&r) || (r == "rbp" && !matches!(frame, Frame::Rbp))
}

/// `push rbx` ... `pop rbx` is a saved register, not a stack value: name it.
/// Only registers that are both saved and restored are renamed, and only inside
/// the function that does it.
fn rewrite_saved(pblocks: &mut HashMap<u64, PBlock>, entry: u64, frame: &Frame) -> Vec<String> {
    let mut saved = Vec::new();
    let pushed: Vec<String> = pblocks
        .get(&entry)
        .map(|b| {
            b.stmts
                .iter()
                .filter_map(|s| s.strip_prefix("push(").and_then(|r| r.strip_suffix(");")).map(|r| r.to_string()))
                .filter(|r| is_saved(r, frame))
                .collect()
        })
        .unwrap_or_default();
    for r in pushed {
        let pop = format!("{r} = pop();");
        let restored = pblocks.values().any(|b| b.stmts.iter().any(|s| s == &pop));
        if !restored {
            continue;
        }
        let push = format!("push({r});");
        if let Some(b) = pblocks.get_mut(&entry) {
            for s in b.stmts.iter_mut() {
                if *s == push {
                    *s = format!("saved_{r} = {r};");
                }
            }
        }
        for b in pblocks.values_mut() {
            for s in b.stmts.iter_mut() {
                if *s == pop {
                    *s = format!("{r} = saved_{r};");
                }
            }
        }
        saved.push(format!("saved_{r}"));
    }
    saved
}

/// Render the whole function as pseudo-C.

const ELIDED_ARG: &str = "argument setup folded into the call that uses it";
const ELIDED_NONE: &str = "formats to no statement";
/// The call stays and only its assignment goes: the register is written again before
/// anything reads it, so the value could not have been used.
const RET_DROPPED: &str = "call return values dropped (the register is written again before it is read)";

thread_local! {
    static EMITTED: std::cell::RefCell<Option<BTreeSet<u64>>> = const { std::cell::RefCell::new(None) };
    static REWRITES: std::cell::RefCell<Vec<&'static str>> = const { std::cell::RefCell::new(Vec::new()) };
    static INSN: std::cell::RefCell<Vec<(u64, &'static str)>> = const { std::cell::RefCell::new(Vec::new()) };
}

fn record_insn(a: u64, why: &'static str) {
    INSN.with(|r| r.borrow_mut().push((a, why)));
}

fn record_emitted(a: u64) {
    EMITTED.with(|e| {
        if let Some(s) = e.borrow_mut().as_mut() {
            s.insert(a);
        }
    });
}

/// The same text `render` returns, plus the addresses of the blocks whose statements or
/// tail reached it. The set is what the renderer did, not what it should have done: a
/// test compares it against reachability computed from the CFG.
#[doc(hidden)]
pub fn instruction_report(d: &Disassembler, f: &Function) -> (String, Vec<(u64, &'static str)>) {
    let text = render(d, f);
    let recs = INSN.with(|r| r.borrow().clone());
    (text, recs)
}

#[doc(hidden)]
pub fn render_coverage(d: &Disassembler, f: &Function) -> (String, BTreeSet<u64>) {
    EMITTED.with(|e| *e.borrow_mut() = Some(BTreeSet::new()));
    let text = render(d, f);
    let set = EMITTED.with(|e| e.borrow_mut().take().unwrap_or_default());
    (text, set)
}

pub fn render(d: &Disassembler, f: &Function) -> String {
    render_with(d, f, &HashMap::new())
}

/// `sigs` holds the argument count each function's own body supports, so a call can be cut to the
/// count its callee really reads. Without it a call prints whatever the caller's registers held.
pub fn render_with(d: &Disassembler, f: &Function, sigs: &HashMap<String, usize>) -> String {
    INSN.with(|r| r.borrow_mut().clear());
    let frame = detect_frame(f, d.bits);
    let mut pblocks = build_pblocks(d, f, &frame, sigs);
    let saved = rewrite_saved(&mut pblocks, f.start, &frame);
    // a case target that only the switch reaches and that ends by returning is the
    // case body: print it under its `case N:` instead of a goto to a label below
    let mut inline_skip: BTreeSet<u64> = BTreeSet::new();
    {
        let mut preds: HashMap<u64, Vec<u64>> = HashMap::new();
        for b in &f.blocks {
            for s in &b.succ {
                preds.entry(*s).or_default().push(b.start);
            }
        }
        let mut starts: Vec<u64> = pblocks.keys().copied().collect();
        starts.sort_unstable();
        let block_of = |addr: u64| -> Option<u64> {
            match starts.binary_search(&addr) {
                Ok(_) => Some(addr),
                Err(0) => None,
                Err(k) => Some(starts[k - 1]),
            }
        };
        let guard_of = |a: u64| -> Option<u64> {
            f.blocks.iter().find(|bb| {
                let end = bb.insns.iter().map(|i| i.len() as u64).sum::<u64>();
                bb.start + end == a
            }).map(|bb| bb.start)
        };
        let body_at = |a: u64, t: u64, preds: &HashMap<u64, Vec<u64>>| -> Option<Vec<String>> {
            // only the switch reaches it: no predecessor at all (an indirect edge is
            // not in the CFG), the switch block itself, or the range-check block that
            // branches to the default arm and falls through into the dispatch
            let guard = guard_of(a);
            let only = preds.get(&t)
                .map(|p| p.iter().all(|x| *x == a || Some(*x) == guard))
                .unwrap_or(true);
            if !only || t == f.start {
                return None;
            }
            let body = pblocks.get(&t)?;
            let Tail::Ret(r) = &body.tail else { return None };
            let mut lines = body.stmts.clone();
            lines.push(r.clone());
            Some(lines)
        };
        let mut found: Vec<(u64, Option<usize>, u64, Vec<String>)> = Vec::new();
        for (&a, pb) in pblocks.iter() {
            let Tail::Switch { jt, default, .. } = &pb.tail else { continue };
            for (i, t) in jt.targets.iter().enumerate() {
                let Some(t) = block_of(*t) else { continue };
                if let Some(lines) = body_at(a, t, &preds) {
                    found.push((a, Some(i), t, lines));
                }
            }
            if let Some(d) = default {
                if let Some(d) = block_of(*d) {
                    if let Some(lines) = body_at(a, d, &preds) {
                        found.push((a, None, d, lines));
                    }
                }
            }
        }
        for (a, slot, t, lines) in found {
            if let Some(pb) = pblocks.get_mut(&a) {
                if let Tail::Switch { jt, bodies, default_body, .. } = &mut pb.tail {
                    match slot {
                        Some(i) => {
                            if bodies.is_empty() {
                                *bodies = vec![None; jt.targets.len()];
                            }
                            if let Some(s) = bodies.get_mut(i) {
                                *s = Some(lines);
                            }
                        }
                        None => *default_body = Some(lines),
                    }
                }
            }
            record_emitted(t);
            inline_skip.insert(t);
        }
    }
    let mut regions: HashMap<u64, Region> = HashMap::new();
    let mut succ: HashMap<u64, Vec<u64>> = HashMap::new();
    let present: BTreeSet<u64> = pblocks.keys().copied().collect();
    for (a, pb) in pblocks {
        regions.insert(a, Region::Block(pb));
    }
    for b in &f.blocks {
        let ss: Vec<u64> = b.succ.iter().copied().filter(|s| present.contains(s)).collect();
        succ.insert(b.start, ss);
    }
    let mut tree = structurize(Graph { regions, succ }, f.start, 0);
    strip_loop_back_edges(&mut tree);
    let mut labels = BTreeSet::new();
    collect_labels(&tree, &mut labels);

    // variable declarations: re-walk for vars (build_pblocks collected per-block)
    let mut fm = Disassembler::formatter();
    let mut decl: BTreeMap<String, u32> = BTreeMap::new();
    for b in &f.blocks {
        let mut ctx = Ctx { frame: &frame, bits: d.bits, env: HashMap::new(), pushes: Vec::new(), vars: BTreeMap::new() };
        let mut cmp = None;
        let ret = if d.bits == 64 { "rax" } else { "eax" };
        for i in &b.insns {
            let _ = one(d, &mut fm, i, &mut cmp, ret, &mut ctx, sigs);
        }
        for (k, v) in ctx.vars {
            let e = decl.entry(k).or_insert(0);
            if v > *e {
                *e = v;
            }
        }
    }

    let mut out = String::new();
    out.push_str(&format!("// {} @ 0x{:x}\nvoid {}(void) {{\n", f.name, f.start, f.name));
    let mut decls: Vec<(String, u32)> = decl.into_iter().collect();
    decls.sort_by(|a, b| a.0.cmp(&b.0));
    for name in &saved {
        out.push_str(&format!("    u64 {name};\n"));
    }
    let mut slot_ty: Vec<(String, &'static str)> = Vec::new();
    for (name, size) in decls {
        if name.starts_with("var_") {
            let ty = match size {
                1 => "u8",
                2 => "u16",
                8 => "u64",
                _ => "u32",
            };
            out.push_str(&format!("    {ty} {name};\n"));
            slot_ty.push((name, ty));
        }
    }
    if !matches!(frame, Frame::None) {
        out.push_str("    // stack slots are named by frame offset, and the type is the width of the access\n");
    }
    render_region(&tree, 1, &labels, &present, &inline_skip, &BTreeSet::new(), None, &mut out);
    let mut elided: BTreeMap<&str, usize> = BTreeMap::new();
    INSN.with(|r| {
        for (_, why) in r.borrow().iter() {
            if *why != "stmt" && *why != "tail" {
                *elided.entry(why).or_default() += 1;
            }
        }
    });
    if !elided.is_empty() {
        let parts: Vec<String> = elided.iter().map(|(w, c)| format!("{c} {w}")).collect();
        out.push_str(&format!("    // elided: {}\n", parts.join(", ")));
    }
    let rewritten = REWRITES.with(|r| {
        let mut b = r.borrow_mut();
        let n = b.len();
        b.clear();
        n
    });
    if rewritten > 0 {
        out.push_str(&format!("    // rewritten: {rewritten} {RET_DROPPED}\n"));
    }
    out.push_str("}\n");
    // a stack slot is declared with the width it is used at, so a cast that only
    // repeats the declaration adds noise: `*(u32*)var_8` reads better as `var_8`.
    // Uses at a different width keep their cast, and `&var_8` is untouched.
    // fall-through jumps are noise that hides the shape: a goto that lands on the next label
    // splits the branch it sits in, so the tidy pass runs first and the recovered block is tidied
    // again afterwards, which is what removes the label it leaves behind.
    let mut out = out;
    let mut fell_through = 0usize;
    let mut unreferenced = 0usize;
    let mut recovered = 0usize;
    for _ in 0..4 {
        let (t, f, u) = tidy_gotos(&out);
        out = t;
        fell_through += f;
        unreferenced += u;
        let (t, r) = recover_if_else(&out);
        out = t;
        recovered += r;
        if r == 0 {
            break;
        }
    }
    let mut folds = 0usize;
    loop {
        let (t, n) = fold_temporaries(&out);
        out = t;
        folds += n;
        if n == 0 {
            break;
        }
    }
    let mut text = out;
    if fell_through > 0 || unreferenced > 0 {
        let mut parts: Vec<String> = Vec::new();
        if fell_through > 0 {
            parts.push(format!("{fell_through} goto{} that fell into the next line", if fell_through == 1 { "" } else { "s" }));
        }
        if unreferenced > 0 {
            parts.push(format!("{unreferenced} label{} nothing jumps to", if unreferenced == 1 { "" } else { "s" }));
        }
        if let Some(at) = text.rfind("}\n") {
            text.insert_str(at, &format!("    // cleaned: {}\n", parts.join(", ")));
        }
    }
    if recovered > 0 {
        if let Some(at) = text.rfind("}\n") {
            text.insert_str(
                at,
                &format!("    // structured: {recovered} if/else block{} whose condition was inverted\n", if recovered == 1 { "" } else { "s" }),
            );
        }
    }
    for (name, ty) in &slot_ty {
        text = text.replace(&format!("*({ty}*){name}"), name);
        text = text.replace(&format!("*({ty}*)({name})"), name);
    }
    let mut text = text.lines().map(|l| name_globals(d, l.to_string())).collect::<Vec<_>>().join("\n") + "\n";
    if d.bits == 64 {
        // A register that the body reads before anything in it writes is a parameter, and that
        // is the only evidence there is: the calling convention says which registers carry
        // arguments, but it does not say this function takes any. Each register is followed
        // through every width it is read at, because a body that reads ecx takes rcx just as
        // much as one that reads rcx. Stated on the declaration so a reader knows the signature
        // was derived from the body rather than assumed.
        const ARGS: [(&str, [(&str, &str); 4]); 4] = [
            ("rcx", [("rcx", "u64"), ("ecx", "u32"), ("cx", "u16"), ("cl", "u8")]),
            ("rdx", [("rdx", "u64"), ("edx", "u32"), ("dx", "u16"), ("dl", "u8")]),
            ("r8", [("r8", "u64"), ("r8d", "u32"), ("r8w", "u16"), ("r8b", "u8")]),
            ("r9", [("r9", "u64"), ("r9d", "u32"), ("r9w", "u16"), ("r9b", "u8")]),
        ];
        let (first, narrow, _) = param_scan(d, f);
        // every register the body reads is a parameter, and each keeps the position the calling
        // convention gives it, so a gap in the numbering says the body never read that one
        let mut params: Vec<(&'static str, &'static str, &'static str, Option<(&'static str, &'static str)>)> = Vec::new();
        for (reg, _) in &ARGS {
            let reg: &'static str = *reg;
            if let Some((name, ty, _)) = first.get(reg) {
                params.push((reg, name, ty, narrow.get(reg).copied()));
            }
        }
        if !params.is_empty() {
            let sig = format!("void {}(void) {{", f.name);
            let with = format!(
                "void {}({}) {{",
                f.name,
                params.iter().map(|(r, _, t, _)| format!("{t} arg_{}", position(r))).collect::<Vec<_>>().join(", ")
            );
            text = text.replacen(&sig, &with, 1);
            let mut ev = format!(
                "// parameters: {} read before this function writes them\n",
                params.iter().map(|(reg, _, _, _)| format!("arg_{} ({reg})", position(reg))).collect::<Vec<_>>().join(", ")
            );
            let partial: Vec<String> = params
                .iter()
                .filter_map(|(reg, _, _, nr)| {
                    nr.map(|(a, what)| format!("{reg} is written as {a} before it is read, which sets only {what}: the rest still comes from the caller"))
                })
                .collect();
            if !partial.is_empty() {
                ev.push_str(&format!("// {}\n", partial.join("; ")));
            }
            if let Some(at) = text.find(&with) {
                let line_end = text[at..].find('\n').map(|i| at + i + 1).unwrap_or(text.len());
                text.insert_str(line_end, &ev);
            }
        }
        // Arguments passed on the stack are read as frame slots, so the signature cannot name
        // them and must not stay silent about them: the body is the evidence that they exist.
        let mut stack_args: BTreeSet<usize> = BTreeSet::new();
        for line in text.lines() {
            let t = line.trim();
            if t.starts_with("//") {
                continue;
            }
            for w in words(t) {
                if let Some(hex) = w.strip_prefix("arg_") {
                    if let Ok(n) = usize::from_str_radix(hex, 16) {
                        if n >= 5 {
                            stack_args.insert(n);
                        }
                    }
                }
            }
        }
        if let Some(top) = stack_args.iter().next_back() {
            if *top >= 5 {
                let names: Vec<String> = stack_args.iter().map(|n| format!("arg_{n:x}")).collect();
                let note = format!(
                    "// the body reads {} stack argument{} ({}), so this function takes at least {} parameters; they are named by frame offset because the binary does not carry their names\n",
                    names.len(),
                    if names.len() == 1 { "" } else { "s" },
                    names.join(", "),
                    top
                );
                if let Some(at) = text.find(") {\n") {
                    let line_end = text[at..].find('\n').map(|i| at + i + 1).unwrap_or(text.len());
                    text.insert_str(line_end, &note);
                }
            }
        }
    }
    if !slot_ty.is_empty() {
        // What each slot is used for is the only evidence that it is anything at all: the name
        // is an offset and the type is a width, so the accesses are counted from the text the
        // reader is about to see rather than assumed from the layout.
        let mut written: BTreeSet<String> = BTreeSet::new();
        let mut read: BTreeSet<String> = BTreeSet::new();
        for line in text.lines() {
            let t = line.trim();
            if t.starts_with("//") {
                continue;
            }
            let (lhs, rhs) = t.split_once(" = ").unwrap_or(("", t));
            if lhs.starts_with("var_") {
                written.insert(lhs.to_string());
            }
            for w in words(rhs) {
                if w.starts_with("var_") {
                    read.insert(w.to_string());
                }
            }
        }
        let (mut both, mut only_read, mut only_written, mut untouched) = (0usize, 0usize, 0usize, 0usize);
        for (name, _) in &slot_ty {
            match (written.contains(name), read.contains(name)) {
                (true, true) => both += 1,
                (false, true) => only_read += 1,
                (true, false) => only_written += 1,
                (false, false) => untouched += 1,
            }
        }
        let mut parts = vec![format!("{both} written and read here")];
        if only_read > 0 {
            parts.push(format!("{only_read} read but never written (incoming stack arguments)"));
        }
        if only_written > 0 {
            parts.push(format!("{only_written} written but never read"));
        }
        if untouched > 0 {
            parts.push(format!("{untouched} declared and never touched"));
        }
        if let Some(at) = text.rfind("}\n") {
            text.insert_str(at, &format!("    // slots: {}\n", parts.join(", ")));
        }
    }
    text
}

fn mentions_ret(s: &str) -> bool {
    s.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|w| matches!(w, "rax" | "eax" | "ax" | "al" | "ah"))
}

/// `rax = f(..);` where the next write to rax happens before any read of it: the
/// return value is unused, so show the call alone. Only fires inside one straight-line
/// block, so a value that could flow to a later block is never dropped.
fn prune_dead_ret(mut stmts: Vec<String>, ret: &str) -> Vec<String> {
    let pfx = format!("{ret} = ");
    for i in 0..stmts.len() {
        let Some(rest) = stmts[i].strip_prefix(&pfx) else { continue };
        let is_call = rest.ends_with(");")
            && rest.find('(').map(|p| {
                let name = &rest[..p];
                !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '!' || c == '.')
            }).unwrap_or(false);
        if !is_call {
            continue;
        }
        let mut dead = false;
        for nxt in &stmts[i + 1..] {
            let (lhs, rhs) = match nxt.split_once(" = ") {
                Some((l, r)) => (l, r),
                None => ("", nxt.as_str()),
            };
            if mentions_ret(rhs) {
                break;
            }
            if !lhs.is_empty() && lhs.trim() == ret {
                dead = true;
                break;
            }
            if mentions_ret(lhs) {
                break;
            }
        }
        if dead {
            REWRITES.with(|r| r.borrow_mut().push(RET_DROPPED));
            stmts[i] = rest.to_string();
        }
    }
    stmts
}

/// Read a printable ASCII (>= 4 chars) or UTF-16LE (>= 4 chars) string at `va`, if the
/// address is in a non-executable section.
fn string_at(d: &Disassembler, va: u64) -> Option<String> {
    if va < d.base || va - d.base > u32::MAX as u64 || d.is_exec(va) {
        return None;
    }
    let rva = (va - d.base) as u32;
    d.p.section_of_rva(rva)?;
    let b = d.p.bytes_at_rva(rva)?;
    let b = &b[..b.len().min(160)];
    let ascii: Vec<u8> = b.iter().copied().take_while(|&c| (0x20..0x7f).contains(&c)).collect();
    if ascii.len() >= 4 && b.get(ascii.len()).map_or(true, |&c| c == 0) {
        return Some(String::from_utf8_lossy(&ascii).into_owned());
    }
    let mut wide = String::new();
    for ch in b.chunks_exact(2) {
        let u = u16::from_le_bytes([ch[0], ch[1]]);
        if (0x20..0x7f).contains(&u) {
            wide.push(u as u8 as char);
        } else {
            break;
        }
    }
    if wide.len() >= 4 && b.len() >= wide.len() * 2 + 2 && b[wide.len() * 2] == 0 && b[wide.len() * 2 + 1] == 0 {
        return Some(wide);
    }
    None
}

/// Append `/* "text" */` when a statement carries an absolute address that points at a string.
fn annotate_strings(d: &Disassembler, line: String) -> String {
    if line.trim_start().starts_with("//") || line.contains("/* \"") {
        return line;
    }
    let mut found: Vec<String> = Vec::new();
    for tok in line.split(|c: char| !c.is_ascii_alphanumeric()) {
        if let Some(h) = tok.strip_prefix("0x") {
            if h.len() >= 5 && h.len() <= 16 {
                if let Ok(va) = u64::from_str_radix(h, 16) {
                    if let Some(t) = string_at(d, va) {
                        let t: String = t.chars().take(48).collect::<String>().replace('"', "'").replace("*/", "* /");
                        if !found.contains(&t) {
                            found.push(t);
                        }
                    }
                }
            }
        }
    }
    if found.is_empty() {
        line
    } else {
        format!("{line} /* {} */", found.iter().map(|t| format!("\"{t}\"")).collect::<Vec<_>>().join(", "))
    }
}

const ARG_FAMILIES: [&[&str]; 4] = [
    &["rcx", "ecx", "cx", "cl", "ch"],
    &["rdx", "edx", "dx", "dl", "dh"],
    &["r8", "r8d", "r8w", "r8b"],
    &["r9", "r9d", "r9w", "r9b"],
];

fn words(s: &str) -> impl Iterator<Item = &str> {
    s.split(|c: char| !c.is_ascii_alphanumeric() && c != '_').filter(|w| !w.is_empty())
}

fn is_call_stmt(st: &str) -> bool {
    let body = st.strip_prefix("rax = ").or_else(|| st.strip_prefix("eax = ")).unwrap_or(st);
    let Some(p) = body.find('(') else { return false };
    let name = &body[..p];
    !name.is_empty()
        && name.chars().next().map_or(false, |c| c.is_ascii_alphabetic())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '!' || c == '.')
        && !matches!(name, "push" | "pop" | "leave" | "if" | "while" | "return" | "goto")
        && body.contains(");")
}

/// `rcx = X;` right before a call whose argument list already shows X is setup noise.
/// Only straight-line, same-block: the register must not be read between the assignment
/// and the call, and the assigned value must not depend on the register itself.
///
/// The call has to show X. A call that merely stops naming the register does not prove the
/// value went into it: the argument could have been built from something else and the
/// assignment could still matter. Dropping the line on that reading takes a value out of the
/// view on the strength of what the text does not say, so it is not dropped. It stays, marked,
/// and the reader sees the setup next to the call that may or may not have used it.
fn prune_arg_setup(stmts: Vec<String>) -> (Vec<String>, Vec<usize>, Vec<usize>) {
    let mut drop = vec![false; stmts.len()];
    let mut unproven = vec![false; stmts.len()];
    for i in 0..stmts.len() {
        let st = &stmts[i];
        let Some((lhs, rhs)) = st.split_once(" = ") else { continue };
        let Some(fam) = ARG_FAMILIES.iter().find(|f| f.contains(&lhs)) else { continue };
        if !st.ends_with(';') && !st.contains("; /*") {
            continue;
        }
        if words(rhs).any(|w| fam.contains(&w)) || rhs.contains('(') && !rhs.starts_with('(') && !rhs.starts_with("*(") {
            continue;
        }
        // find the consuming call; every statement in between must not touch the family
        let mut ok = false;
        let mut seen = false;
        let mut names = false;
        for nxt in stmts.iter().skip(i + 1) {
            if is_call_stmt(nxt) {
                let args = nxt.split_once('(').map(|x| x.1).unwrap_or("");
                seen = true;
                if words(args).any(|w| fam.contains(&w)) {
                    // the call still names the register, so the value did not fold into it
                    names = true;
                    break;
                }
                ok = shows_value(args, rhs);
                break;
            }
            let (l, r) = nxt.split_once(" = ").unwrap_or(("", nxt.as_str()));
            if words(r).any(|w| fam.contains(&w)) || (fam.contains(&l) && false) {
                break;
            }
            if words(l).any(|w| fam.contains(&w)) && !fam.contains(&l) {
                break;
            }
            if fam.contains(&l) {
                // overwritten before the call: this assignment is dead anyway but leave it to the reader
                break;
            }
        }
        if ok {
            drop[i] = true;
        } else if seen && !names {
            unproven[i] = true;
        }
    }
    let dropped: Vec<usize> = drop.iter().enumerate().filter(|(_, d)| **d).map(|(i, _)| i).collect();
    let unproven_at: Vec<usize> = unproven.iter().enumerate().filter(|(_, u)| **u).map(|(i, _)| i).collect();
    let kept: Vec<String> = stmts
        .into_iter()
        .zip(drop)
        .zip(unproven)
        .filter(|((_, d), _)| !*d)
        .map(|((s, _), u)| if u { format!("{s}  // arg setup kept: the call does not show this value") } else { s })
        .collect();
    (kept, dropped, unproven_at)
}

/// Whether the call's argument text carries this value, as a run of tokens in order.
fn shows_value(args: &str, rhs: &str) -> bool {
    let rhs = rhs.trim_end_matches(';').trim();
    let want: Vec<&str> = words(rhs).collect();
    if want.is_empty() {
        return false;
    }
    let have: Vec<&str> = words(args).collect();
    if want.len() > have.len() {
        return false;
    }
    have.windows(want.len()).any(|w| w == want.as_slice())
}

/// Remove `goto L;` when `L:` is the very next line (pure fall-through), then drop labels nothing jumps to.
/// Drop a `goto` that lands on the very next label, and drop labels nothing jumps to. Both
/// are edits to text that has already been written, so the counts come back with the text and
/// the caller states them: a reader can then tell that the dispatch it is looking at is one
/// line shorter than what the instructions said.
/// `if (cond) goto L;` -> (cond, L)
fn cond_goto(t: &str) -> Option<(&str, &str)> {
    let rest = t.strip_prefix("if (")?;
    let close = rest.rfind(") goto ")?;
    let target = rest[close + 7..].strip_suffix(';')?;
    Some((&rest[..close], target))
}

/// The condition with its comparison flipped, when there is exactly one comparison to flip and
/// it is not inside parentheses. Anything else is not inverted: the block stays a goto.
fn invert_cond(cond: &str) -> Option<String> {
    let b = cond.as_bytes();
    let mut depth = 0i32;
    let mut found: Option<(usize, &str, &str)> = None;
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'(' {
            depth += 1;
            i += 1;
            continue;
        }
        if b[i] == b')' {
            depth -= 1;
            i += 1;
            continue;
        }
        if depth == 0 {
            let mut hit = None;
            for (op, inv) in [("==", "!="), ("!=", "=="), ("<=", ">="), (">=", "<="), ("<", ">"), (">", "<")] {
                if cond[i..].starts_with(op) {
                    hit = Some((op, inv));
                    break;
                }
            }
            if let Some((op, inv)) = hit {
                if found.is_some() {
                    return None;
                }
                found = Some((i, op, inv));
                i += op.len();
                continue;
            }
        }
        i += 1;
    }
    let (at, op, inv) = found?;
    Some(format!("{}{}{}", &cond[..at], inv, &cond[at + op.len()..]))
}

/// A jump over a branch is a block with the condition inverted: when the condition holds the
/// body is skipped, so the body runs when it does not. Only the shape where the target label
/// comes next, with no other label between, is recovered. Everything else stays a goto.
fn recover_if_else(text: &str) -> (String, usize) {
    let lines: Vec<&str> = text.lines().collect();
    let mut targeted: BTreeSet<&str> = BTreeSet::new();
    for l in &lines {
        let t = l.trim();
        if let Some(x) = t.strip_prefix("goto ").and_then(|x| x.strip_suffix(';')) {
            targeted.insert(x);
        } else if let Some((_, x)) = cond_goto(t) {
            targeted.insert(x);
        }
    }
    let mut out: Vec<String> = Vec::new();
    let mut recovered = 0usize;
    let mut i = 0usize;
    while i < lines.len() {
        let line = lines[i];
        let indent = line.len() - line.trim_start().len();
        if let Some((cond, target)) = cond_goto(line.trim()) {
            let mut j = i + 1;
            let mut end = None;
            while j < lines.len() {
                let t = lines[j].trim();
                let ind = lines[j].len() - lines[j].trim_start().len();
                if ind < indent {
                    break;
                }
                if let Some(lab) = t.strip_suffix(':') {
                    if lab.starts_with("loc_") && targeted.contains(lab) {
                        if ind == indent && lab == target {
                            end = Some(j);
                        }
                        break;
                    }
                }
                j += 1;
            }
            if let (Some(j), Some(inv)) = (end, invert_cond(cond)) {
                if j > i + 1 {
                    out.push(format!("{}if ({inv}) {{", " ".repeat(indent)));
                    for b in &lines[i + 1..j] {
                        out.push(format!("    {b}"));
                    }
                    out.push(format!("{}}}", " ".repeat(indent)));
                    recovered += 1;
                    i = j;
                    continue;
                }
            }
        }
        out.push(line.to_string());
        i += 1;
    }
    let mut s = out.join("\n");
    s.push('\n');
    (s, recovered)
}

fn tidy_gotos(text: &str) -> (String, usize, usize) {
    let lines: Vec<&str> = text.lines().collect();
    let mut keep: Vec<bool> = vec![true; lines.len()];
    let mut fell_through = 0usize;
    for i in 0..lines.len() {
        let t = lines[i].trim();
        if let Some(l) = t.strip_prefix("goto ").and_then(|x| x.strip_suffix(';')) {
            if let Some(next) = lines.get(i + 1) {
                if next.trim().strip_suffix(':') == Some(l) {
                    keep[i] = false;
                    fell_through += 1;
                }
            }
            // A jump at the end of a branch lands where the branch itself lands: the label after
            // the closing brace is the same place. `} else {` is not that - the other branch runs
            // there - so only plain closing braces are crossed.
            let mut j = i + 1;
            while j < lines.len() && lines[j].trim() == "}" {
                j += 1;
            }
            if j > i + 1 && j < lines.len() && lines[j].trim().strip_suffix(':') == Some(l) && keep[i] {
                keep[i] = false;
                fell_through += 1;
            }
        }
    }
    let mut out = String::new();
    let mut unreferenced = 0usize;
    for (i, l) in lines.iter().enumerate() {
        if !keep[i] {
            continue;
        }
        let t = l.trim();
        if let Some(lab) = t.strip_suffix(':') {
            if lab.starts_with("loc_") && !lab.contains(' ') {
                // label line itself matches `used` only if referenced elsewhere
                let referenced = lines.iter().enumerate().any(|(j, x)| j != i && keep[j] && words(x).any(|w| w == lab));
                if !referenced {
                    unreferenced += 1;
                    continue;
                }
            }
        }
        out.push_str(l);
        out.push('\n');
    }
    (out, fell_through, unreferenced)
}

// ---------------------------------------------------------------- API parameter annotation

#[derive(Clone, Copy, PartialEq)]
enum Fl {
    None,
    Prot,
    Alloc,
    ProcAccess,
    FileAccess,
    Disposition,
}

type Sig = (&'static str, &'static [(&'static str, Fl)]);

const fn p(n: &'static str) -> (&'static str, Fl) {
    (n, Fl::None)
}

const SIGS: &[Sig] = &[
    ("VirtualAlloc", &[p("lpAddress"), p("dwSize"), ("flAllocationType", Fl::Alloc), ("flProtect", Fl::Prot)]),
    ("VirtualAllocEx", &[p("hProcess"), p("lpAddress"), p("dwSize"), ("flAllocationType", Fl::Alloc), ("flProtect", Fl::Prot)]),
    ("VirtualProtect", &[p("lpAddress"), p("dwSize"), ("flNewProtect", Fl::Prot), p("lpflOldProtect")]),
    ("VirtualProtectEx", &[p("hProcess"), p("lpAddress"), p("dwSize"), ("flNewProtect", Fl::Prot), p("lpflOldProtect")]),
    ("VirtualFree", &[p("lpAddress"), p("dwSize"), p("dwFreeType")]),
    ("OpenProcess", &[("dwDesiredAccess", Fl::ProcAccess), p("bInheritHandle"), p("dwProcessId")]),
    ("CreateFile", &[p("lpFileName"), ("dwDesiredAccess", Fl::FileAccess), p("dwShareMode"), p("lpSecurityAttributes"), ("dwCreationDisposition", Fl::Disposition), p("dwFlagsAndAttributes"), p("hTemplateFile")]),
    ("WriteProcessMemory", &[p("hProcess"), p("lpBaseAddress"), p("lpBuffer"), p("nSize"), p("lpNumberOfBytesWritten")]),
    ("ReadProcessMemory", &[p("hProcess"), p("lpBaseAddress"), p("lpBuffer"), p("nSize"), p("lpNumberOfBytesRead")]),
    ("CreateRemoteThread", &[p("hProcess"), p("lpThreadAttributes"), p("dwStackSize"), p("lpStartAddress"), p("lpParameter"), p("dwCreationFlags"), p("lpThreadId")]),
    ("CreateThread", &[p("lpThreadAttributes"), p("dwStackSize"), p("lpStartAddress"), p("lpParameter"), p("dwCreationFlags"), p("lpThreadId")]),
    ("LoadLibrary", &[p("lpLibFileName")]),
    ("LoadLibraryEx", &[p("lpLibFileName"), p("hFile"), p("dwFlags")]),
    ("GetProcAddress", &[p("hModule"), p("lpProcName")]),
    ("GetModuleHandle", &[p("lpModuleName")]),
    ("CreateProcess", &[p("lpApplicationName"), p("lpCommandLine"), p("lpProcessAttributes"), p("lpThreadAttributes"), p("bInheritHandles"), p("dwCreationFlags"), p("lpEnvironment"), p("lpCurrentDirectory"), p("lpStartupInfo"), p("lpProcessInformation")]),
    ("WinExec", &[p("lpCmdLine"), p("uCmdShow")]),
    ("ShellExecute", &[p("hwnd"), p("lpOperation"), p("lpFile"), p("lpParameters"), p("lpDirectory"), p("nShowCmd")]),
    ("RegOpenKeyEx", &[p("hKey"), p("lpSubKey"), p("ulOptions"), p("samDesired"), p("phkResult")]),
    ("RegSetValueEx", &[p("hKey"), p("lpValueName"), p("Reserved"), p("dwType"), p("lpData"), p("cbData")]),
    ("InternetOpen", &[p("lpszAgent"), p("dwAccessType"), p("lpszProxy"), p("lpszProxyBypass"), p("dwFlags")]),
    ("InternetOpenUrl", &[p("hInternet"), p("lpszUrl"), p("lpszHeaders"), p("dwHeadersLength"), p("dwFlags"), p("dwContext")]),
    ("URLDownloadToFile", &[p("pCaller"), p("szURL"), p("szFileName"), p("dwReserved"), p("lpfnCB")]),
    ("socket", &[p("af"), p("type"), p("protocol")]),
    ("connect", &[p("s"), p("name"), p("namelen")]),
    ("send", &[p("s"), p("buf"), p("len"), p("flags")]),
    ("recv", &[p("s"), p("buf"), p("len"), p("flags")]),
    ("MessageBox", &[p("hWnd"), p("lpText"), p("lpCaption"), p("uType")]),
    ("WaitForSingleObject", &[p("hHandle"), p("dwMilliseconds")]),
    ("Sleep", &[p("dwMilliseconds")]),
    ("ExitProcess", &[p("uExitCode")]),
    ("TerminateProcess", &[p("hProcess"), p("uExitCode")]),
    ("SetWindowsHookEx", &[p("idHook"), p("lpfn"), p("hmod"), p("dwThreadId")]),
];

fn parse_num(s: &str) -> Option<u64> {
    let t = s.trim();
    if let Some(h) = t.strip_prefix("0x") {
        u64::from_str_radix(h, 16).ok()
    } else {
        t.parse().ok()
    }
}

fn decode_flags(kind: Fl, v: u64) -> Option<String> {
    let table: &[(u64, &str)] = match kind {
        Fl::Prot => {
            // the low byte is ONE protection value, not a bit set; 0x100+ are modifiers
            let base = match v & 0xff {
                0x80 => "PAGE_EXECUTE_WRITECOPY",
                0x40 => "PAGE_EXECUTE_READWRITE",
                0x20 => "PAGE_EXECUTE_READ",
                0x10 => "PAGE_EXECUTE",
                0x08 => "PAGE_WRITECOPY",
                0x04 => "PAGE_READWRITE",
                0x02 => "PAGE_READONLY",
                0x01 => "PAGE_NOACCESS",
                _ => return None,
            };
            let mut n = vec![base.to_string()];
            for (bit, m) in [(0x100u64, "PAGE_GUARD"), (0x200, "PAGE_NOCACHE"), (0x400, "PAGE_WRITECOMBINE")] {
                if v & bit != 0 {
                    n.push(m.to_string());
                }
            }
            if v & !0x7ff != 0 {
                return None;
            }
            return Some(n.join("|"));
        }
        Fl::Alloc => {
            const T: &[(u64, &str)] = &[(0x1000, "MEM_COMMIT"), (0x2000, "MEM_RESERVE"), (0x80000, "MEM_RESET"), (0x100000, "MEM_TOP_DOWN"), (0x20000000, "MEM_LARGE_PAGES")];
            T
        }
        Fl::ProcAccess => {
            if v == 0x1fffff || v == 0x1f0fff {
                return Some("PROCESS_ALL_ACCESS".into());
            }
            const T: &[(u64, &str)] = &[(0x1000, "PROCESS_QUERY_LIMITED_INFORMATION"), (0x400, "PROCESS_QUERY_INFORMATION"), (0x40, "PROCESS_DUP_HANDLE"), (0x20, "PROCESS_VM_WRITE"), (0x10, "PROCESS_VM_READ"), (0x08, "PROCESS_VM_OPERATION"), (0x02, "PROCESS_CREATE_THREAD"), (0x01, "PROCESS_TERMINATE")];
            T
        }
        Fl::FileAccess => {
            const T: &[(u64, &str)] = &[(0x8000_0000, "GENERIC_READ"), (0x4000_0000, "GENERIC_WRITE"), (0x2000_0000, "GENERIC_EXECUTE"), (0x1000_0000, "GENERIC_ALL")];
            T
        }
        Fl::Disposition => {
            return match v {
                1 => Some("CREATE_NEW".into()),
                2 => Some("CREATE_ALWAYS".into()),
                3 => Some("OPEN_EXISTING".into()),
                4 => Some("OPEN_ALWAYS".into()),
                5 => Some("TRUNCATE_EXISTING".into()),
                _ => None,
            }
        }
        Fl::None => return None,
    };
    let mut rest = v;
    let mut names = Vec::new();
    for (bit, n) in table {
        if rest & bit == *bit && *bit != 0 {
            names.push(n.to_string());
            rest &= !bit;
        }
    }
    if names.is_empty() {
        return None;
    }
    if rest != 0 {
        names.push(format!("{rest:#x}"));
    }
    Some(names.join("|"))
}

fn split_args(args: &str) -> Vec<String> {
    let mut out = Vec::new();
    let (mut depth, mut cur) = (0i32, String::new());
    for c in args.chars() {
        match c {
            '(' | '[' => {
                depth += 1;
                cur.push(c)
            }
            ')' | ']' => {
                depth -= 1;
                cur.push(c)
            }
            ',' if depth == 0 => out.push(std::mem::take(&mut cur).trim().to_string()),
            _ => cur.push(c),
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

/// `DLL!Api(a, b, c);` -> append `/* param=value, ... */`, decoding well-known flag values.
/// Parameter names come from the documented Win32 signature; values are only what the
/// pseudo-C already shows (a bare register means the value was not tracked).
fn annotate_api(line: String) -> String {
    let body = line.strip_prefix("rax = ").or_else(|| line.strip_prefix("eax = ")).unwrap_or(&line);
    let Some(bang) = body.find('!') else { return line };
    let Some(open) = body.find('(') else { return line };
    if bang > open || !body.contains(");") {
        return line;
    }
    let api = &body[bang + 1..open];
    let sig = SIGS.iter().find(|(n, _)| *n == api).or_else(|| {
        let base = api.strip_suffix('A').or_else(|| api.strip_suffix('W')).or_else(|| api.strip_suffix("Ex").filter(|_| false))?;
        SIGS.iter().find(|(n, _)| *n == base)
    });
    let Some((_, params)) = sig else { return line };
    let Some(close) = body.rfind(");") else { return line };
    if close < open {
        return line;
    }
    let args = split_args(&body[open + 1..close]);
    if args.is_empty() {
        return line;
    }
    let mut parts = Vec::new();
    let mut decoded = false;
    for (i, a) in args.iter().enumerate() {
        let Some((name, kind)) = params.get(i) else { break };
        let mut val = a.clone();
        if val.chars().count() > 24 {
            val = format!("{}...", val.chars().take(21).collect::<String>());
        }
        if let Some(sym) = parse_num(a).and_then(|v| decode_flags(*kind, v)) {
            val = format!("{val} = {sym}");
            decoded = true;
        }
        parts.push(format!("{name}={}", val.replace("*/", "* /")));
    }
    if args.len() < 2 && !decoded {
        return line; // a single plain argument adds nothing the call does not already say
    }
    format!("{line} /* {} */", parts.join(", "))
}

#[cfg(test)]
mod api_tests {
    use super::*;

    #[test]
    fn virtualalloc_flags_are_decoded() {
        let l = annotate_api("rax = KERNEL32.dll!VirtualAlloc(0, 0x1000, 0x3000, 0x40);".into());
        assert!(l.contains("flAllocationType=0x3000 = MEM_COMMIT|MEM_RESERVE"), "{l}");
        assert!(l.contains("flProtect=0x40 = PAGE_EXECUTE_READWRITE"), "{l}");
        assert!(l.contains("lpAddress=0"), "{l}");
    }

    #[test]
    fn wide_and_ansi_variants_share_a_signature() {
        let l = annotate_api("rax = KERNEL32.dll!CreateFileW(rcx, 0x80000000, 1, 0, 3, 0x80, 0);".into());
        assert!(l.contains("dwDesiredAccess=0x80000000 = GENERIC_READ"), "{l}");
        assert!(l.contains("dwCreationDisposition=3 = OPEN_EXISTING"), "{l}");
    }

    #[test]
    fn untracked_and_unknown_calls_are_left_alone() {
        assert_eq!(annotate_api("sub_140001000(1, 2);".into()), "sub_140001000(1, 2);");
        assert_eq!(annotate_api("rax = KERNEL32.dll!ExitProcess(1);".into()), "rax = KERNEL32.dll!ExitProcess(1);");
        let l = annotate_api("rax = KERNEL32.dll!OpenProcess(0x1fffff, 0, rdx);".into());
        assert!(l.contains("PROCESS_ALL_ACCESS"), "{l}");
    }

    #[test]
    fn partial_flags_keep_unknown_bits() {
        assert_eq!(decode_flags(Fl::Prot, 0x44), None);
        assert_eq!(decode_flags(Fl::Prot, 0x140).as_deref(), Some("PAGE_EXECUTE_READWRITE|PAGE_GUARD"));
        assert_eq!(decode_flags(Fl::Alloc, 0x3001).as_deref(), Some("MEM_COMMIT|MEM_RESERVE|0x1"));
    }
}

/// `*(u32*)(0x1400153e0)` -> `g_u32_1400153e0` when the absolute address is in a data section.
/// Untyped `*(0xADDR)` becomes `g_ADDR`. Code addresses and unmapped addresses are left alone.
fn name_globals(d: &Disassembler, line: String) -> String {
    let b = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < line.len() {
        if b[i] == b'*' {
            let rest = &line[i + 1..];
            let (ty, after) = match rest.strip_prefix('(') {
                Some(r) => {
                    if let Some(end) = r.find("*)") {
                        let t = &r[..end];
                        if matches!(t, "u8" | "u16" | "u32" | "u64" | "u128") { (Some(t), &r[end + 2..]) } else { (None, rest) }
                    } else {
                        (None, rest)
                    }
                }
                None => (None, rest),
            };
            // after: "(0x...)" 
            if let Some(inner) = after.strip_prefix('(') {
                if let Some(close) = inner.find(')') {
                    let hex = &inner[..close];
                    if let Some(h) = hex.strip_prefix("0x") {
                        if h.len() >= 6 && h.chars().all(|c| c.is_ascii_hexdigit()) {
                            if let Ok(va) = u64::from_str_radix(h, 16) {
                                if va >= d.base && va - d.base <= u32::MAX as u64 && !d.is_exec(va) && d.p.section_of_rva((va - d.base) as u32).is_some() {
                                    match ty {
                                        Some(t) => out.push_str(&format!("g_{t}_{h}")),
                                        None => out.push_str(&format!("g_{h}")),
                                    }
                                    i = line.len() - (inner.len() - close - 1);
                                    continue;
                                }
                            }
                        }
                    }
                }
            }
        }
        let ch = line[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[cfg(test)]
mod arg_setup_tests {
    use super::*;

    fn run(lines: &[&str]) -> (Vec<String>, Vec<usize>, Vec<usize>) {
        prune_arg_setup(lines.iter().map(|s| s.to_string()).collect())
    }

    #[test]
    fn a_value_the_call_shows_is_folded_into_it() {
        let (kept, dropped, unproven) = run(&["rcx = 0x10;", "sub_1(0x10);"]);
        assert_eq!(kept, vec!["sub_1(0x10);".to_string()]);
        assert_eq!(dropped, vec![0]);
        assert!(unproven.is_empty(), "{unproven:?}");
    }

    #[test]
    fn a_value_the_call_does_not_show_stays_in_the_view() {
        let (kept, dropped, unproven) = run(&["rcx = var_8;", "sub_1(edx);"]);
        assert!(dropped.is_empty(), "{dropped:?}");
        assert_eq!(unproven, vec![0]);
        assert_eq!(kept.len(), 2);
        assert!(kept[0].contains("arg setup kept: the call does not show this value"), "{}", kept[0]);
        assert_eq!(kept[1], "sub_1(edx);");
    }

    #[test]
    fn a_return_value_written_again_before_it_is_read_is_dropped_and_counted() {
        let out = prune_dead_ret(
            vec!["rax = sub_1();".to_string(), "rax = 0x10;".to_string()],
            "rax",
        );
        assert_eq!(out, vec!["sub_1();".to_string(), "rax = 0x10;".to_string()]);
        let n = REWRITES.with(|r| r.borrow_mut().len());
        assert_eq!(n, 1, "the rewrite has to be counted so the view can state it");
        REWRITES.with(|r| r.borrow_mut().clear());
    }

    #[test]
    fn a_return_value_that_is_read_before_the_next_write_is_kept() {
        let out = prune_dead_ret(
            vec!["rax = sub_1();".to_string(), "var_8 = rax;".to_string()],
            "rax",
        );
        assert_eq!(out, vec!["rax = sub_1();".to_string(), "var_8 = rax;".to_string()]);
        let n = REWRITES.with(|r| r.borrow_mut().len());
        assert_eq!(n, 0);
    }

    #[test]
    fn a_call_that_still_names_the_register_leaves_the_setup_alone() {
        let (kept, dropped, unproven) = run(&["rcx = var_8;", "sub_1(rcx);"]);
        assert!(dropped.is_empty() && unproven.is_empty());
        assert_eq!(kept, vec!["rcx = var_8;".to_string(), "sub_1(rcx);".to_string()]);
    }
}

#[cfg(test)]
mod tidy_gotos_tests {
    use super::*;

    #[test]
    fn a_goto_into_the_next_line_goes_and_is_counted() {
        let (out, gotos, labels) = tidy_gotos("    goto loc_401010;\n    loc_401010:\n    rax = 1;\n");
        assert_eq!(out, "    rax = 1;\n");
        assert_eq!((gotos, labels), (1, 1), "the goto went, and so did the label it made pointless");
    }

    #[test]
    fn a_label_nothing_jumps_to_goes_and_is_counted() {
        let (out, gotos, labels) = tidy_gotos("    loc_401010:\n    rax = 1;\n");
        assert_eq!(out, "    rax = 1;\n");
        assert_eq!((gotos, labels), (0, 1));
    }

    #[test]
    fn a_label_something_jumps_to_stays_uncounted() {
        let text = "    goto loc_401010;\n    rax = 1;\n    loc_401010:\n    rax = 2;\n";
        let (out, gotos, labels) = tidy_gotos(text);
        assert_eq!(out, text);
        assert_eq!((gotos, labels), (0, 0));
    }
}

/// The 64-bit register a name belongs to, so `eax` and `ax` are recognised as the same register.
fn canonical(reg: &str) -> Option<&'static str> {
    Some(match reg {
        "rax" | "eax" | "ax" | "al" => "rax",
        "rcx" | "ecx" | "cx" | "cl" => "rcx",
        "rdx" | "edx" | "dx" | "dl" => "rdx",
        "rbx" | "ebx" | "bx" | "bl" => "rbx",
        "rsi" | "esi" | "si" | "sil" => "rsi",
        "rdi" | "edi" | "di" | "dil" => "rdi",
        "rbp" | "ebp" | "bp" | "bpl" => "rbp",
        "rsp" | "esp" | "sp" | "spl" => "rsp",
        "r8" | "r8d" | "r8w" | "r8b" => "r8",
        "r9" | "r9d" | "r9w" | "r9b" => "r9",
        "r10" | "r10d" | "r10w" | "r10b" => "r10",
        "r11" | "r11d" | "r11w" | "r11b" => "r11",
        "r12" | "r12d" | "r12w" | "r12b" => "r12",
        "r13" | "r13d" | "r13w" | "r13b" => "r13",
        "r14" | "r14d" | "r14w" | "r14b" => "r14",
        "r15" | "r15d" | "r15w" | "r15b" => "r15",
        _ => return None,
    })
}

/// For each line, the registers read by some path after it. Built backward over the text's own
/// control flow: fall-through, `goto`, and the two edges of a conditional jump.
fn live_after(lines: &[&str]) -> Vec<std::collections::BTreeSet<&'static str>> {
    let mut label_at: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    // a `while` body ends by testing its head again, so the head is reached from the last line of
    // the body; the closing brace is the one at the head's own indentation
    let mut back: std::collections::BTreeMap<usize, usize> = std::collections::BTreeMap::new();
    let indent = |t: &str| t.len() - t.trim_start().len();
    for (i, l) in lines.iter().enumerate() {
        let t = l.trim();
        if !t.starts_with("while (") || !t.ends_with('{') {
            continue;
        }
        let want = indent(l);
        for (j, m) in lines.iter().enumerate().skip(i + 1) {
            if m.trim() == "}" && indent(m) == want {
                back.insert(j, i);
                break;
            }
        }
    }
    for (i, l) in lines.iter().enumerate() {
        if let Some(lab) = l.trim().strip_suffix(':') {
            if lab.starts_with("loc_") {
                label_at.insert(lab.to_string(), i);
            }
        }
    }
    let uses = |t: &str| -> std::collections::BTreeSet<&'static str> {
        let (_, rhs) = t.split_once(" = ").unwrap_or(("", t));
        let mut set = std::collections::BTreeSet::new();
        for w in words(rhs) {
            if let Some(r) = canonical(w) {
                set.insert(r);
            }
        }
        set
    };
    let defs = |t: &str| -> std::collections::BTreeSet<&'static str> {
        let mut set = std::collections::BTreeSet::new();
        if let Some((lhs, _)) = t.split_once(" = ") {
            if let Some(r) = canonical(lhs.trim()) {
                set.insert(r);
            }
        }
        set
    };
    let n = lines.len();
    let mut live_out: Vec<std::collections::BTreeSet<&'static str>> = vec![Default::default(); n];
    let mut changed = true;
    while changed {
        changed = false;
        for i in (0..n).rev() {
            let t = lines[i].trim();
            let mut out: std::collections::BTreeSet<&'static str> = Default::default();
            let mut add = |j: usize, out: &mut std::collections::BTreeSet<&'static str>| {
                if j < n {
                    let u = uses(lines[j].trim());
                    let d = defs(lines[j].trim());
                    for x in live_out[j].iter() {
                        if !d.contains(x) {
                            out.insert(x);
                        }
                    }
                    for x in u {
                        out.insert(x);
                    }
                }
            };
            if t.starts_with("return") || t == "}" && lines.get(i + 1).is_none() {
                // nothing follows
            } else if let Some(target) = t.strip_prefix("goto ").and_then(|x| x.strip_suffix(';')) {
                if let Some(&j) = label_at.get(target) {
                    add(j, &mut out);
                }
            } else if let Some(rest) = t.strip_prefix("if (") {
                if let Some(p) = rest.rfind(") goto ") {
                    let target = &rest[p + 7..rest.len().saturating_sub(1)];
                    if let Some(&j) = label_at.get(target) {
                        add(j, &mut out);
                    }
                }
                add(i + 1, &mut out);
            } else {
                add(i + 1, &mut out);
            }
            if let Some(&head) = back.get(&i) {
                add(head, &mut out);
            }
            if out != live_out[i] {
                live_out[i] = out;
                changed = true;
            }
        }
    }
    live_out
}

/// The place a statement writes: what is left of a plain assignment or of a compound one.
fn dest_of(t: &str) -> &str {
    if let Some((l, _)) = t.split_once(" = ") {
        return l.trim();
    }
    for op in [" >>= ", " <<= ", " += ", " -= ", " *= ", " /= ", " &= ", " |= ", " ^= ", " %= "] {
        if let Some((l, _)) = t.split_once(op) {
            return l.trim();
        }
    }
    ""
}

/// How deeply an expression nests its own brackets. A value that already reads as a chain of
/// three loads does not get clearer by being moved into the line that uses it.
fn paren_depth(s: &str) -> usize {
    let (mut d, mut m) = (0usize, 0usize);
    for c in s.chars() {
        if c == '(' {
            d += 1;
            m = m.max(d);
        } else if c == ')' {
            d = d.saturating_sub(1);
        }
    }
    m
}

/// A name or a call reads as one token, so it takes a register's place without brackets.
fn is_primary(s: &str) -> bool {
    let name = |t: &str| !t.is_empty() && t.chars().all(|c| c.is_ascii_alphanumeric() || "_$!.".contains(c));
    if name(s) {
        return true;
    }
    let Some(open) = s.find('(') else { return false };
    if !s.ends_with(')') || !name(&s[..open]) {
        return false;
    }
    let mut d = 0usize;
    for (i, c) in s.char_indices().skip(open) {
        if c == '(' {
            d += 1;
        } else if c == ')' {
            d -= 1;
            if d == 0 {
                return i == s.len() - 1;
            }
        }
    }
    false
}

/// A register that is written once and read once, and never again, is a temporary the compiler
/// needed and the reader does not. Folding it into the line that reads it removes a line and
/// shortens another without changing what runs.
fn fold_temporaries(text: &str) -> (String, usize) {
    let lines: Vec<&str> = text.lines().collect();
    let mut keep = vec![true; lines.len()];
    let mut folded = 0usize;
    // a loop that can leave early, or a switch, has an edge the map below does not draw; there the
    // older rule stands and the register has to stay unread to the end of the function
    let plain = !lines.iter().any(|l| {
        let t = l.trim();
        t.starts_with("do {") || t == "break;" || t == "continue;"
    });
    let mut live: Option<Vec<std::collections::BTreeSet<&'static str>>> = None;
    for i in 0..lines.len() {
        let Some((lhs, expr)) = lines[i].trim().split_once(" = ") else { continue };
        let Some(expr) = expr.strip_suffix(';') else { continue };
        let Some(reg) = canonical(lhs) else { continue };
        if expr.contains("goto ") || expr.starts_with('(') && expr.contains(" ? ") {
            continue;
        }
        // a constant is already as short as it gets, and a return reads better with the value
        // it returns named in a variable of its own
        let first = expr.chars().next().unwrap_or(' ');
        if first.is_ascii_digit() || first == '-' {
            continue;
        }
        if paren_depth(expr) > 2 {
            continue;
        }
        let Some(next) = lines.get(i + 1) else { continue };
        let t = next.trim();
        if t.starts_with("//") || t.starts_with("loc_") || t.starts_with("return ") {
            continue;
        }
        // the register must be dead from here on, or the assignment has to stay
        let mut dead = true;
        if plain {
            // liveness across the whole function: a register written in one block can be read in a
            // block that follows it, and only the flow says whether that happens
            let map = live.get_or_insert_with(|| live_after(&lines));
            if map[i + 1].contains(reg) {
                dead = false;
            }
        } else {
            // a register written again before it is read is dead there, and the scan to the end of
            // the function cannot see that
            for line in lines.iter().skip(i + 2) {
                let t = line.trim();
                if t.starts_with("//") {
                    continue;
                }
                if words(t).filter_map(canonical).any(|w| w == reg) {
                    let wrote = t.split_once(" = ").map(|(l, _)| l.trim() == lhs).unwrap_or(false);
                    if !wrote {
                        dead = false;
                        break;
                    }
                }
            }
        }
        if !dead {
            continue;
        }
        // the use has to be in the value, not in the destination
        let (next_lhs, next_rhs) = t.split_once(" = ").unwrap_or(("", t));
        if words(next_lhs).any(|w| canonical(w) == Some(reg)) {
            continue;
        }
        // `reg >>= 3` reads and writes the register, so the value has nowhere to go; a load can
        // take its place because then the store is the one the two lines already made
        if canonical(dest_of(t)) == Some(reg) && !expr.starts_with("*(u") {
            continue;
        }
        let uses: Vec<&str> = words(next_rhs).filter(|w| canonical(w) == Some(reg)).collect();
        if uses.len() != 1 {
            continue;
        }
        let use_alias = uses[0];
        // a narrower name is only the same value when the expression is a load of that width
        if use_alias != lhs {
            if !expr.starts_with("*(u") {
                continue;
            }
            let want: u32 = match use_alias {
                "rax" | "rcx" | "rdx" | "rbx" | "rsi" | "rdi" | "rbp" | "rsp" => 64,
                n if n.ends_with('d') => 32,
                n if n.ends_with('w') => 16,
                n if n.ends_with('b') || n.ends_with('l') => 8,
                _ => 0,
            };
            let have: u32 = expr[3..].split('*').next().unwrap_or("").parse().unwrap_or(0);
            if want != have {
                continue;
            }
        }
        let sub = if is_primary(expr) { expr.to_string() } else { format!("({expr})") };
        let folded_line = t.replacen(use_alias, &sub, 1);
        keep[i] = false;
        folded += 1;
        // rewrite the next line in place through a replacement map
        let mut out: Vec<String> = Vec::with_capacity(lines.len());
        for (j, l) in lines.iter().enumerate() {
            if j == i {
                continue;
            }
            if j == i + 1 {
                out.push(format!("{}{}", &l[..l.len() - l.trim_start().len()], folded_line));
            } else if keep[j] {
                out.push((*l).to_string());
            }
        }
        return (out.join("\n") + "\n", folded);
    }
    (text.to_string(), 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fold_all(t: &str) -> String {
        let mut cur = t.to_string();
        loop {
            let (next, n) = fold_temporaries(&cur);
            if n == 0 {
                return next;
            }
            cur = next;
        }
    }

    #[test]
    fn a_value_is_folded_after_the_register_is_written_again() {
        let src = "    rax = sub_1();\n    rbx = rax;\n    rax = sub_2();\n    rcx = rax;\n";
        let got = fold_all(src);
        assert_eq!(got, "    rbx = sub_1();\n    rcx = sub_2();\n");
    }

    #[test]
    fn a_register_that_reads_again_later_keeps_its_assignment() {
        let src = "    rax = sub_1();\n    rbx = rax;\n    rdx = rax;\n";
        assert_eq!(fold_all(src), src);
    }

    #[test]
    fn a_register_the_loop_head_reads_keeps_its_assignment() {
        let src = "    while (rax != 0) {\n        rax = sub_1();\n        rbx = rax;\n    }\n";
        assert_eq!(fold_all(src), src);
    }

    #[test]
    fn a_loop_that_does_not_read_the_register_still_folds() {
        let src = "    while (rbx != 0) {\n        rax = sub_1();\n        rbx = rax;\n    }\n";
        assert_eq!(fold_all(src), "    while (rbx != 0) {\n        rbx = sub_1();\n    }\n");
    }

    #[test]
    fn a_store_keeps_its_destination() {
        let src = "    rcx = *(u64*)(rbp);\n    rcx ^= rbp;\n";
        assert_eq!(fold_all(src), "    (*(u64*)(rbp)) ^= rbp;\n");
    }

    #[test]
    fn a_register_written_by_its_own_use_keeps_its_assignment() {
        let src = "    rcx = rdi;\n    rcx >>= 3;\n";
        assert_eq!(fold_all(src), src);
    }

    #[test]
    fn a_call_is_cut_at_the_count_its_prototype_declares() {
        assert_eq!(keep_args("rcx, rdx, r8, r9, rbx", 1), "rcx");
        assert_eq!(keep_args("a, b, c, d", 4), "a, b, c, d");
        assert_eq!(keep_args("a, b, c", 0), "");
        assert_eq!(keep_args("0, sub_1(rcx, rdx), r8", 2), "0, sub_1(rcx, rdx)");
    }

    #[test]
    fn a_call_keeps_every_argument_the_caller_sets_up() {
        // the window an internal callee never reads is not an argument, but a value the caller
        // put there always is, whatever the callee's own count says
        assert_eq!(trim_placeholders("rcx, rdx, r8, r9", 1), "rcx");
        assert_eq!(trim_placeholders("rcx, rdx, r8, r9", 0), "");
        assert_eq!(trim_placeholders("rcx, rdx, 0x400, rdx-1", 1), "rcx, rdx, 0x400, rdx-1");
        assert_eq!(trim_placeholders("0x140011d40, rsi, rdx, r8", 2), "0x140011d40, rsi");
        assert_eq!(trim_placeholders("sub_1(rcx, rdx), r8, r9", 1), "sub_1(rcx, rdx)");
        assert_eq!(trim_placeholders("", 2), "");
    }

    #[test]
    fn a_chain_of_loads_stays_named() {
        let src = "    rax = *(u64*)((*(u64*)((g_u64_1)+rsi*8))+rsi*8);\n    rbx = rax;\n";
        assert_eq!(fold_all(src), src);
    }
}

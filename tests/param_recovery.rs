// A signature is the most trusted line in the pseudo view, so it has to be earned. This test
// states the rule in both directions, with its own copy of the argument table rather than the
// renderer's:
//   - a declared parameter must be read before anything in the body writes its register;
//   - a register the body reads before writing must be declared, at the width it is read at.
// A call is where the convention carries the arguments, so a call in the body counts as reading the
// four argument registers the convention passes, whether or not the body ever named them.
// A register is followed through every width it is read at, because a body that reads ecx takes
// rcx just as much as one that reads rcx. The signature names each parameter by the position the
// calling convention gives it, arg_1 being rcx and arg_4 r9, and the evidence line says which
// register each name came from, so the rule is checked through that line rather than through the
// name. A signature naming rdx but not rcx tells the reader the second argument is the first,
// which is the failure this test exists to catch.

use don::{disasm, pe_info, pseudo};
use iced_x86::{FlowControl, Mnemonic};
use std::collections::BTreeMap;

const ARGS: [(&str, [&str; 4]); 4] = [
    ("rcx", ["rcx", "ecx", "cx", "cl"]),
    ("rdx", ["rdx", "edx", "dx", "dl"]),
    ("r8", ["r8", "r8d", "r8w", "r8b"]),
    ("r9", ["r9", "r9d", "r9w", "r9b"]),
];

// aliases are listed widest first: a rank below this one is a write that determines the whole
// register, a rank at or above it is a write that leaves the upper bits to the caller
const WIDE: usize = 2;

fn arg_names(sig: &str) -> Vec<String> {
    let Some(open) = sig.find('(') else { return Vec::new() };
    let Some(close) = sig.rfind(')') else { return Vec::new() };
    sig[open + 1..close]
        .split(',')
        .filter_map(|p| p.trim().split_whitespace().last().map(|s| s.to_string()))
        .filter(|s| s != "void")
        .collect()
}

/// The position an argument name claims, `arg_1` being the first.
fn position_of(name: &str) -> Option<usize> {
    name.strip_prefix("arg_")?.parse().ok()
}

/// What the evidence line says each name came from: `arg_1 (rcx), arg_2 (rdx)`.
fn named_registers(text: &str) -> BTreeMap<String, &'static str> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let Some(rest) = line.trim().strip_prefix("// parameters:") else { continue };
        for part in rest.split(',') {
            let Some((name, tail)) = part.trim().split_once(" (") else { continue };
            let reg = tail.split(')').next().unwrap_or("").trim();
            if let Some(canon) = reg_of(reg) {
                out.insert(name.trim().to_string(), canon);
            }
        }
    }
    out
}

fn reg_of(name: &str) -> Option<&'static str> {
    ARGS.iter().find(|(_, aliases)| aliases.iter().any(|a| *a == name)).map(|(r, _)| *r)
}

/// What the function proves, read from its own instructions with this file's own copy of the
/// rules: each argument register mapped to the alias it is read at first, when it is read before
/// anything writes it, and the set of registers a call carries by the convention.
fn proven(f: &disasm::Function) -> (BTreeMap<&'static str, &'static str>, Vec<&'static str>) {
    let mut first: BTreeMap<&'static str, (usize, &'static str)> = BTreeMap::new();
    let mut by_call: Vec<&'static str> = Vec::new();
    let mut determined: Vec<&'static str> = Vec::new();
    let mut note = |reg: &'static str, rank: usize, name: &'static str, first: &mut BTreeMap<&'static str, (usize, &'static str)>| {
        if first.get(reg).map_or(true, |(r, _)| rank < *r) {
            first.insert(reg, (rank, name));
        }
    };
    for b in &f.blocks {
        for i in &b.insns {
            if i.flow_control() == FlowControl::Call {
                for (reg, aliases) in &ARGS {
                    let reg: &'static str = *reg;
                    if !determined.contains(&reg) && !first.contains_key(reg) {
                        by_call.push(reg);
                        first.insert(reg, (0, aliases[0]));
                    }
                }
            }
            for k in 0..i.op_count() {
                if i.op_kind(k) != iced_x86::OpKind::Register {
                    continue;
                }
                // the alias as written, not the full register, or a one byte write reads as a
                // write of the whole register
                let op = i.op_register(k);
                let alias = format!("{op:?}").to_lowercase();
                let Some((reg, aliases)) = ARGS.iter().find(|(_, a)| a.iter().any(|x| *x == alias)) else { continue };
                let reg: &'static str = *reg;
                if determined.contains(&reg) || first.contains_key(reg) {
                    continue;
                }
                let rank = match op.size() {
                    8 => 0,
                    4 => 1,
                    2 => 2,
                    _ => 3,
                };
                let writes = k == 0 && writes_op0(i);
                if writes {
                    // a copy whose source is the same register reads the value the caller passed,
                    // which is how a body that widens its own parameter starts
                    let copies = matches!(i.mnemonic(), Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd);
                    let self_alias = if copies {
                        (0..i.op_count()).filter(|j| *j != k).find_map(|j| {
                            if i.op_kind(j) != iced_x86::OpKind::Register {
                                return None;
                            }
                            let a = format!("{:?}", i.op_register(j)).to_lowercase();
                            aliases.iter().position(|x| *x == a).map(|r| (r, aliases[r]))
                        })
                    } else {
                        None
                    };
                    if let Some((r, name)) = self_alias {
                        note(reg, r, name, &mut first);
                        continue;
                    }
                    if rank < WIDE {
                        determined.push(reg);
                    }
                    // a narrow write sets part of the register and reads nothing
                    continue;
                }
                note(reg, rank, aliases[rank], &mut first);
            }
            for r in [i.memory_base(), i.memory_index()] {
                if r == iced_x86::Register::None {
                    continue;
                }
                let name = format!("{:?}", r.full_register()).to_lowercase();
                if let Some((reg, aliases)) = ARGS.iter().find(|(_, a)| a.iter().any(|x| *x == name)) {
                    let reg: &'static str = *reg;
                    if !determined.contains(&reg) && !first.contains_key(reg) {
                        note(reg, 0, aliases[0], &mut first);
                    }
                }
            }
        }
    }
    (first.into_iter().map(|(reg, (_, name))| (reg, name)).collect(), by_call)
}

/// True when the instruction replaces operand 0 without reading it first.
fn writes_op0(i: &iced_x86::Instruction) -> bool {
    if matches!(i.mnemonic(), Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd | Mnemonic::Lea | Mnemonic::Pop) {
        return true;
    }
    matches!(i.mnemonic(), Mnemonic::Xor | Mnemonic::Sub | Mnemonic::And)
        && i.op0_kind() == iced_x86::OpKind::Register
        && i.op1_kind() == iced_x86::OpKind::Register
        && i.op0_register() == i.op1_register()
}

#[test]
fn a_signature_names_exactly_the_registers_the_body_reads_first() {
    let bytes = std::fs::read("tests/fixtures/t64.exe").expect("fixture");
    let p = pe_info::parse(bytes).expect("parses");
    let mut d = disasm::Disassembler::new(&p);
    let funcs = d.discover(60);
    let mut declared = 0usize;
    let mut bare = 0usize;
    let mut checked = 0usize;
    let mut aliased = 0usize;
    for f in &funcs {
        let c = pseudo::render(&d, f);
        let sig = c.lines().find(|l| l.starts_with("void ")).unwrap_or("");
        let params = arg_names(sig);
        if params.is_empty() {
            bare += 1;
        } else {
            declared += 1;
        }
        let body: Vec<&str> = c.lines().skip_while(|l| !l.starts_with("void ")).skip(1).collect();
        let (evidence, by_call) = proven(f);
        let has_call = !by_call.is_empty();
        let named = named_registers(&c);
        for name in &params {
            let pos = position_of(name).unwrap_or_else(|| panic!("{sig}: {name} is not named by its position\n{c}"));
            let reg = *named
                .get(name)
                .unwrap_or_else(|| panic!("{sig}: {name} is declared but the evidence line does not say which register it came from\n{c}"));
            let expected = ARGS.iter().position(|(r, _)| *r == reg).map(|i| i + 1).unwrap_or(0);
            assert_eq!(pos, expected, "{sig}: {name} is named for position {expected}, which is {reg}\n{c}");
            match evidence.get(reg) {
                None if has_call => {}
                None => panic!("{sig}: {name} ({reg}) is declared but the body writes that register before reading it\n{c}"),
                Some(first) => {
                    assert_eq!(reg_of(first), Some(reg), "{sig}: {name} is declared as {reg} but the body reads {first} first\n{c}");
                    if *first != reg {
                        aliased += 1;
                    }
                }
            }
            checked += 1;
        }
        for (reg, first) in &evidence {
            if by_call.contains(reg) {
                continue;
            }
            assert!(
                named.values().any(|r| r == reg),
                "{sig}: the body reads {first} before writing it, so {reg} is a parameter, but the signature does not name it\n{c}"
            );
        }
    }
    assert!(declared > 0, "no function declared a parameter, the rule is not firing");
    assert!(bare > 0, "every function declared parameters, the rule is not discriminating");
    assert!(checked > 0, "no parameter is ever used in a body");
    assert!(aliased > 0, "no parameter is declared at a width other than 64 bits, the alias path is untested");
    println!("{declared} functions declare parameters, {bare} declare none, {checked} parameter uses checked, {aliased} at a narrower width");
}

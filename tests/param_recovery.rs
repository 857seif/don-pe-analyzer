// A signature is the most trusted line in the pseudo view, so it has to be earned. This test
// states the rule in both directions, with its own copy of the argument table rather than the
// renderer's:
//   - a declared parameter must be read before anything in the body writes its register;
//   - a register the body reads before writing must be declared, at the width it is read at.
// A register is followed through every width it is read at, because a body that reads ecx takes
// rcx just as much as one that reads rcx. A signature naming rdx but not rcx tells the reader the
// second argument is the first, which is the failure this test exists to catch.

use don::{disasm, pe_info, pseudo};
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

fn reg_of(name: &str) -> Option<&'static str> {
    ARGS.iter().find(|(_, aliases)| aliases.iter().any(|a| *a == name)).map(|(r, _)| *r)
}

/// What the body proves, by the rule: each argument register mapped to the alias the body reads
/// first, when it reads one before writing the register.
fn proven(body: &str) -> BTreeMap<&'static str, &'static str> {
    let mut first: BTreeMap<&'static str, (usize, &'static str)> = BTreeMap::new();
    let mut determined: Vec<&'static str> = Vec::new();
    for line in body.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with("//") || t.starts_with("void ") {
            continue;
        }
        let (lhs, rhs) = t.split_once(" = ").unwrap_or(("", t));
        let ws: Vec<&str> = rhs.split(|ch: char| !ch.is_ascii_alphanumeric()).filter(|w| !w.is_empty()).collect();
        for (reg, aliases) in &ARGS {
            let reg: &'static str = *reg;
            if determined.contains(&reg) {
                continue;
            }
            let mut read: Option<(usize, &'static str)> = None;
            for (rank, name) in aliases.iter().enumerate() {
                let name: &'static str = *name;
                if ws.iter().any(|w| *w == name) && read.map_or(true, |(r, _)| rank < r) {
                    read = Some((rank, name));
                }
            }
            if let Some((rank, name)) = read {
                if first.get(reg).map_or(true, |(r, _)| rank < *r) {
                    first.insert(reg, (rank, name));
                }
            }
            let wrote = aliases.iter().enumerate().find(|(_, name)| lhs == **name).map(|(rank, name)| (rank, *name));
            if let Some((rank, name)) = wrote {
                let self_read = ws.iter().any(|w| *w == name);
                if !self_read && rank < WIDE && !first.contains_key(reg) {
                    determined.push(reg);
                }
            }
        }
    }
    first.into_iter().map(|(reg, (_, name))| (reg, name)).collect()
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
        let evidence = proven(&body.join("\n"));
        for name in &params {
            let reg = reg_of(name).unwrap_or_else(|| panic!("{sig}: {name} is not an argument register\n{c}"));
            match evidence.get(reg) {
                None => panic!("{sig}: {name} is declared but the body writes that register before reading it\n{c}"),
                Some(first) => assert_eq!(*first, name.as_str(), "{sig}: {name} is declared but the body reads {first} first\n{c}"),
            }
            checked += 1;
            if name != reg {
                aliased += 1;
            }
        }
        for (reg, first) in &evidence {
            assert!(
                params.iter().any(|p| p == first),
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

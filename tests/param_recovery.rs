// A signature is the most trusted line in the pseudo view, so it has to be earned. The rule
// this test enforces is the one the renderer uses: a register may be declared as a parameter
// only if the body reads it before anything in the body writes it. If a function ever declares
// a parameter whose first appearance is a write, the signature is telling the reader something
// the body contradicts.

use don::{disasm, pe_info, pseudo};
use std::collections::BTreeSet;

fn arg_names(sig: &str) -> Vec<String> {
    let Some(open) = sig.find('(') else { return Vec::new() };
    let Some(close) = sig.rfind(')') else { return Vec::new() };
    sig[open + 1..close]
        .split(',')
        .filter_map(|p| p.trim().split_whitespace().last().map(|s| s.to_string()))
        .filter(|s| s != "void")
        .collect()
}

#[test]
fn a_declared_parameter_is_read_before_the_body_writes_it() {
    let bytes = std::fs::read("tests/fixtures/t64.exe").expect("fixture");
    let p = pe_info::parse(bytes).expect("parses");
    let mut d = disasm::Disassembler::new(&p);
    let funcs = d.discover(60);
    let mut declared = 0usize;
    let mut bare = 0usize;
    let mut checked = 0usize;
    for f in &funcs {
        let c = pseudo::render(&d, f);
        let sig = c.lines().find(|l| l.starts_with("void ")).unwrap_or("");
        let params = arg_names(sig);
        if params.is_empty() {
            bare += 1;
            continue;
        }
        declared += 1;
        let mut read: BTreeSet<String> = BTreeSet::new();
        for line in c.lines().skip(1) {
            let t = line.trim();
            if t.starts_with("//") || t.starts_with("void ") {
                continue;
            }
            let (lhs, rhs) = t.split_once(" = ").unwrap_or(("", t));
            for p in &params {
                let used = rhs.split(|ch: char| !ch.is_ascii_alphanumeric()).any(|w| w == p);
                if used {
                    read.insert(p.clone());
                    checked += 1;
                }
                if lhs == p {
                    assert!(
                        read.contains(p),
                        "{sig}: {p} is written before it is read\n{c}"
                    );
                }
            }
        }
    }
    assert!(declared > 0, "no function declared a parameter, the rule is not firing");
    assert!(bare > 0, "every function declared parameters, the rule is not discriminating");
    assert!(checked > 0, "no parameter is ever used in a body");
    println!("{declared} functions declare parameters, {bare} declare none, {checked} parameter uses checked");
}

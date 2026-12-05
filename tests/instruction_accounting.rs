// Every instruction in a block has to end up somewhere in the pseudo-C: it becomes a
// statement, it becomes the block's tail, or it is elided for a stated reason that the
// reader can see in the output. The two existing referees work at block level; this one
// works at instruction level, which is where a pass can make a function look smaller than
// what was read without either of the others noticing.
//
// What the corpus is, and how that was established. Comparing each fixture byte for byte
// against t64.exe: aspack-like.exe, enigma-like.exe, themida-like.exe and vmprotect-like.exe
// are that binary with only the section names changed (7, 14, 13 and 13 differing bytes, all
// of them inside a section header name field), and obsidium-like.exe is the same with six
// further bytes changed outside the headers. Their names describe a protector; their contents
// are a clean 64-bit compiler binary. t64-xorloop.exe differs from t64.exe in 19 bytes, none
// of them a section name, so it is a patched variant rather than a rename.
//
// What is genuinely packed: the upx, upxlz, upxmod, upx32 and upx32lz families, mpress-real
// and its recovery chain, crypt-xoralloc-upx and its recovery chain, packed32-embed and
// t-mpress1. Those are the files where the CFG has jumps into the middle of instructions and
// blocks with no decoded predecessor. The rest is clean compiler output, x86 and x64.

use don::{disasm, pe_info, pseudo};
use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;

fn reachable(f: &disasm::Function) -> BTreeSet<u64> {
    let by: HashMap<u64, &disasm::Block> = f.blocks.iter().map(|b| (b.start, b)).collect();
    let mut seen = BTreeSet::new();
    let mut stack = vec![f.start];
    while let Some(n) = stack.pop() {
        if !by.contains_key(&n) || !seen.insert(n) {
            continue;
        }
        for s in &by[&n].succ {
            stack.push(*s);
        }
    }
    seen
}

fn fixtures() -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir("tests/fixtures")
        .expect("fixture folder")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_file())
        .collect();
    v.sort();
    v
}

#[test]
fn every_instruction_is_accounted_for() {
    let mut files = 0usize;
    let mut funcs = 0usize;
    let mut insns = 0usize;
    let mut elided = 0usize;
    let mut lost: Vec<String> = Vec::new();
    let mut unstated: Vec<String> = Vec::new();
    for path in fixtures() {
        let Ok(bytes) = std::fs::read(&path) else { continue };
        let Ok(p) = pe_info::parse(bytes) else { continue };
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        files += 1;
        let mut d = disasm::Disassembler::new(&p);
        let fs = d.discover(60);
        for f in &fs {
            if f.blocks.len() > 1200 {
                continue;
            }
            funcs += 1;
            let (text, recs) = pseudo::instruction_report(&d, f);
            let seen: BTreeSet<u64> = recs.iter().map(|(a, _)| *a).collect();
            let mut why: BTreeSet<&str> = BTreeSet::new();
            for (_, w) in &recs {
                if *w != "stmt" && *w != "tail" {
                    why.insert(w);
                    elided += 1;
                }
            }
            for a in reachable(f) {
                let Some(b) = f.blocks.iter().find(|b| b.start == a) else { continue };
                for ins in &b.insns {
                    insns += 1;
                    if !seen.contains(&ins.ip()) {
                        lost.push(format!("{name} {} @ 0x{:x}: instruction at 0x{:x} goes nowhere", f.name, f.start, ins.ip()));
                    }
                }
            }
            for w in why {
                if !text.contains(w) {
                    unstated.push(format!("{name} {} @ 0x{:x}: elided for '{w}' but the output does not say so", f.name, f.start));
                }
            }
        }
    }
    println!(
        "{files} files, {funcs} functions, {insns} instructions, {elided} elided, {} going nowhere, {} elided without a stated reason",
        lost.len(),
        unstated.len()
    );
    assert!(
        lost.is_empty(),
        "{} instructions do not reach the output:\n{}",
        lost.len(),
        lost.iter().take(20).cloned().collect::<Vec<_>>().join("\n")
    );
    assert!(
        unstated.is_empty(),
        "{} functions elide an instruction without saying why:\n{}",
        unstated.len(),
        unstated.iter().take(20).cloned().collect::<Vec<_>>().join("\n")
    );
}

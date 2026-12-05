// Every conditional jump in a function has to be visible in its pseudo-C: as an if, a
// while, a break, or a raw conditional goto. A branch that prints nothing is a branch the
// reader cannot see, and the function then reads as if it always takes one path.
//
// The check is a floor, not an equality: structure may print more decision lines than the
// function has conditional jumps, but never fewer. A label or goto count cannot make this
// claim, because dropping a branch lowers that count too.

use don::{disasm, pe_info, pseudo};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;

fn conditional_jumps(f: &disasm::Function) -> usize {
    f.blocks.iter().filter(|b| b.succ.len() == 2).count()
}

fn decisions(text: &str) -> usize {
    text.lines()
        .filter(|l| {
            l.contains("if (") || l.contains("while (") || l.contains("switch (") || l.trim() == "break;"
        })
        .count()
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

/// How many functions in the corpus drop a branch today. This is a baseline, not a
/// target: the renderer is known to lose branches in this many functions, and the test
/// exists so that number can only go down. When a fix lands, lower it by the number of
/// functions it repaired. If it goes up, the message names the functions that started
/// dropping one.
const KNOWN_DROPS: usize = 733;

#[test]
fn every_conditional_jump_is_visible_in_the_pseudo_c() {
    let mut files = 0usize;
    let mut funcs = 0usize;
    let mut with_jumps = 0usize;
    let mut bad: Vec<String> = Vec::new();
    let mut panics: Vec<String> = Vec::new();
    let mut skipped = 0usize;
    for path in fixtures() {
        let Ok(bytes) = std::fs::read(&path) else { continue };
        let Ok(p) = pe_info::parse(bytes) else { continue };
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        files += 1;
        let mut d = disasm::Disassembler::new(&p);
        // the whole corpus, with a per-file cap and a block cap so one packed binary
        // cannot starve the rest; what is covered is printed below
        let fs = d.discover(60);
        let t0 = std::time::Instant::now();
        for f in &fs {
            funcs += 1;
            if f.blocks.len() > 1200 {
                skipped += 1;
                continue;
            }
            let c = conditional_jumps(f);
            if c == 0 {
                continue;
            }
            with_jumps += 1;
            let r = catch_unwind(AssertUnwindSafe(|| pseudo::render(&d, f)));
            let text = match r {
                Ok(t) => t,
                Err(_) => {
                    panics.push(format!("{name} {} @ 0x{:x}", f.name, f.start));
                    continue;
                }
            };
            let k = decisions(&text);
            if k < c {
                bad.push(format!(
                    "{name} {} @ 0x{:x}: {c} conditional jumps, {k} decisions in the output",
                    f.name, f.start
                ));
            }
        }
        if t0.elapsed().as_millis() > 1000 {
            eprintln!("{name}: {} functions, {:?}", fs.len(), t0.elapsed());
        }
    }
    println!(
        "{files} files, {funcs} functions ({skipped} too large to structure), {with_jumps} with conditional jumps, {} dropping a branch, {} panicking",
        bad.len(),
        panics.len()
    );
    assert!(panics.is_empty(), "renderer panicked on:\n{}", panics.join("\n"));
    assert!(
        bad.len() <= KNOWN_DROPS,
        "{} of {with_jumps} functions with conditional jumps do not show every branch, up from a baseline of {KNOWN_DROPS}:\n{}",
        bad.len(),
        bad.iter().take(40).cloned().collect::<Vec<_>>().join("\n")
    );
}

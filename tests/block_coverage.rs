// Every block reachable from the function entry has to reach the pseudo-C: printed with
// its statements, or printed as the tail of the block before it. Reachability is computed
// here from the block graph, not from the output, so the two sides are independent: the
// expected set comes from the CFG and the actual set is what the renderer says it printed.
//
// This is the referee for the renderer's suppressions: a pass that decides not to print
// something because it thinks the reader can infer it fails here when the inference is
// wrong, whether the thing it dropped was a conditional jump or a whole block.

use don::{disasm, pe_info, pseudo};
use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;

/// Blocks reachable from the entry over the CFG's own edges.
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

/// Blocks in the CFG that jump at a given address, for naming where to look.
fn preds(f: &disasm::Function) -> HashMap<u64, Vec<u64>> {
    let mut p: HashMap<u64, Vec<u64>> = HashMap::new();
    for b in &f.blocks {
        for s in &b.succ {
            p.entry(*s).or_default().push(b.start);
        }
    }
    p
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
fn every_reachable_block_reaches_the_pseudo_c() {
    let mut files = 0usize;
    let mut funcs = 0usize;
    let mut blocks = 0usize;
    let mut bad: Vec<String> = Vec::new();
    let mut missing = 0usize;
    let mut jumps = 0usize;
    let mut unlabelled: Vec<String> = Vec::new();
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
            let want = reachable(f);
            blocks += want.len();
            let (text, emitted) = pseudo::render_coverage(&d, f);
            // the text pass that runs after rendering drops jumps it thinks are implied and
            // labels nothing refers to. A jump left without its label is a broken branch, and
            // this is the only place it can be seen: the recorder runs before the text pass.
            let labels: BTreeSet<&str> = text
                .lines()
                .filter_map(|l| l.trim().strip_suffix(':'))
                .filter(|w| w.starts_with("loc_"))
                .collect();
            for (i, l) in text.lines().enumerate() {
                if !l.contains("goto ") && !l.contains("case ") && !l.contains("default:") {
                    continue;
                }
                for w in l.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
                    if !w.starts_with("loc_") || w.len() < 6 {
                        continue;
                    }
                    jumps += 1;
                    if !labels.contains(w) {
                        unlabelled.push(format!("{name} {} @ 0x{:x} line {}: jump to {w} with no label", f.name, f.start, i + 1));
                    }
                }
            }
            let lost: Vec<u64> = want.difference(&emitted).copied().collect();
            if lost.is_empty() {
                continue;
            }
            missing += lost.len();
            let ps = preds(f);
            let detail: Vec<String> = lost
                .iter()
                .map(|a| {
                    let from = ps
                        .get(a)
                        .map(|v| v.iter().map(|x| format!("{x:x}")).collect::<Vec<_>>().join(","))
                        .unwrap_or_else(|| "no decoded predecessor".to_string());
                    let n = f.blocks.iter().find(|b| b.start == *a).map(|b| b.insns.len()).unwrap_or(0);
                    format!("{a:x} ({n} insns, from {from})")
                })
                .collect();
            bad.push(format!("{name} {} @ 0x{:x}: lost {}", f.name, f.start, detail.join("; ")));
        }
    }
    println!(
        "{files} files, {funcs} functions, {blocks} reachable blocks, {} functions losing a block ({missing} blocks), {jumps} jumps, {} without a label",
        bad.len(),
        unlabelled.len()
    );
    assert!(
        unlabelled.is_empty(),
        "{} jumps have no label in the final text:\n{}",
        unlabelled.len(),
        unlabelled.iter().take(20).cloned().collect::<Vec<_>>().join("\n")
    );
    assert!(
        bad.is_empty(),
        "{} of {funcs} functions do not print every reachable block:\n{}",
        bad.len(),
        bad.iter().take(40).cloned().collect::<Vec<_>>().join("\n")
    );
}

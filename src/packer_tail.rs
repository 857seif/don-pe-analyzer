#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tail {
    pub push_at: u64,
    pub oep: u64,
}

fn imm(text: &str) -> Option<u64> {
    let t = text.trim();
    let t = t.strip_suffix('h').or_else(|| t.strip_suffix('H'))?;
    u64::from_str_radix(t, 16).ok()
}

fn operand(text: &str) -> &str {
    match text.split_once(' ') {
        Some((_, rest)) => rest.trim(),
        None => "",
    }
}

pub fn call_stack_tail(insns: &[(u64, String)]) -> Option<Tail> {
    for pair in insns.windows(2) {
        let (at, ref first) = pair[0];
        let ref second = pair[1].1;
        if !first.starts_with("push ") || second.trim() != "ret" {
            continue;
        }
        if let Some(oep) = imm(operand(first)) {
            return Some(Tail { push_at: at, oep });
        }
    }
    None
}

pub fn dead_predicates(insns: &[(u64, String)]) -> Vec<(u64, u64)> {
    let mut found = Vec::new();
    for w in insns.windows(3) {
        let a = w[0].1.trim().replace(' ', "");
        let b = w[1].1.trim().replace(' ', "");
        let c = w[2].1.trim();
        if a != "movbl,0" || b != "cmpbl,0" {
            continue;
        }
        let low = c.to_ascii_lowercase();
        if !(low.starts_with("jz ") || low.starts_with("je ") || low.starts_with("jnz ") || low.starts_with("jne ")) {
            continue;
        }
        found.push((w[1].0, w[2].0));
    }
    found
}

pub fn summarise(insns: &[(u64, String)]) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(t) = call_stack_tail(insns) {
        out.push(format!(
            "call-stack tampering tail at {:#x}: the stub pushes {:#x} and returns into it instead of jumping, so the handoff target never appears as a branch",
            t.push_at, t.oep
        ));
    }
    for (cmp_at, jcc_at) in dead_predicates(insns) {
        out.push(format!(
            "decoy opaque predicate at {cmp_at:#x}: the comparison of a zeroed byte with zero sets the flags, so the branch at {jcc_at:#x} is decided before it runs and one side is dead code"
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ins(v: &[(u64, &str)]) -> Vec<(u64, String)> {
        v.iter().map(|(a, t)| (*a, t.to_string())).collect()
    }

    #[test]
    fn recognises_push_then_ret_as_the_tail() {
        let code = ins(&[(0x1000, "push ecx"), (0x1001, "push 00401234h"), (0x1006, "ret")]);
        let t = call_stack_tail(&code).expect("tail");
        assert_eq!(t.push_at, 0x1001);
        assert_eq!(t.oep, 0x401234);
    }

    #[test]
    fn ignores_a_push_that_does_not_return_into_it() {
        let code = ins(&[(0x1000, "push 00401234h"), (0x1005, "pop ecx")]);
        assert!(call_stack_tail(&code).is_none());
    }

    #[test]
    fn ignores_a_push_of_a_register_followed_by_ret() {
        let code = ins(&[(0x1000, "push eax"), (0x1001, "ret")]);
        assert!(call_stack_tail(&code).is_none());
    }

    #[test]
    fn recognises_the_decoy_predicate() {
        let code = ins(&[
            (0x2000, "mov bl,0"),
            (0x2002, "cmp bl,0"),
            (0x2004, "jnz 00403000h"),
            (0x200a, "mov ecx,1"),
        ]);
        let p = dead_predicates(&code);
        assert_eq!(p, vec![(0x2002, 0x2004)]);
    }

    #[test]
    fn a_real_comparison_is_not_reported_as_a_decoy() {
        let code = ins(&[(0x2000, "mov bl,[esi]"), (0x2002, "cmp bl,0"), (0x2004, "jnz 00403000h")]);
        assert!(dead_predicates(&code).is_empty());
    }

    #[test]
    fn summary_names_both_shapes() {
        let code = ins(&[
            (0x2000, "mov bl,0"),
            (0x2002, "cmp bl,0"),
            (0x2004, "jnz 00403000h"),
            (0x2010, "push 00401234h"),
            (0x2015, "ret"),
        ]);
        let s = summarise(&code);
        assert_eq!(s.len(), 2);
        assert!(s[0].contains("0x401234"), "{s:?}");
        assert!(s[1].contains("0x2004"), "{s:?}");
    }
}

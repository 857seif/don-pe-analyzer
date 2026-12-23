use std::process::Command;

fn don(args: &[&str]) -> String {
    let o = Command::new(env!("CARGO_BIN_EXE_don")).args(args).output().unwrap();
    assert!(o.status.success());
    String::from_utf8_lossy(&o.stdout).into_owned()
}

const F: &str = "tests/fixtures/t64-signed.exe";

#[test]
fn address_of_local_is_kept_in_call_args() {
    let t = don(&[F, "pseudo", "--func", "0x140001150"]);
    assert!(t.contains("sub_14000c440(&var_20, rbx, 0x14);"), "{t}");
}

#[test]
fn unused_return_value_is_not_assigned() {
    let t = don(&[F, "pseudo", "--func", "0x140001150"]);
    assert!(!t.contains("rax = sub_14000c440(&var_20, rbx"));
    assert!(!t.contains("rax = sub_140001074(r12d, 0x140011dc8)"));
    // but a used return value stays
    assert!(t.contains("rsi = rax;"));
}

#[test]
fn pdata_seeds_function_discovery_and_thunks_are_named() {
    let t = don(&[F, "functions"]);
    let n = t.lines().filter(|l| l.starts_with("0x")).count();
    assert!(n >= 270, "only {n} functions");
    assert!(t.contains("thunk_RtlVirtualUnwind"));
}

#[test]
fn import_thunk_renders_as_tail_call() {
    let t = don(&[F, "pseudo", "--func", "thunk_RtlUnwindEx"]);
    assert!(t.contains("return KERNEL32.dll!RtlUnwindEx("), "{t}");
    assert!(!t.contains("outside decoded code"), "{t}");
}

#[test]
fn string_addresses_are_annotated() {
    let t = don(&[F, "pseudo", "--func", "0x140001150"]);
    assert!(t.contains(r#"sub_140001074(rcx, 0x140011dc8); /* "Unable to find an appended archive." */"#), "{t}");
}

#[test]
fn argument_setup_is_folded_into_the_call_and_redundant_gotos_are_gone() {
    let t = don(&[F, "pseudo", "--func", "0x140001150"]);
    // the assignment that only fed the call is folded away
    assert!(!t.contains("rcx = &var_20;"), "{t}");
    assert!(!t.contains("r8d = 0x14;"), "{t}");
    // a goto to the label on the very next line is not printed
    let lines: Vec<&str> = t.lines().map(|l| l.trim()).collect();
    for w in lines.windows(2) {
        if let Some(l) = w[0].strip_prefix("goto ").and_then(|x| x.strip_suffix(';')) {
            assert_ne!(w[1].strip_suffix(':'), Some(l), "redundant goto before {l}");
        }
    }
    // setne cl changes rcx between the setup and the call, so the call shows the register, not the stale value
    assert!(t.contains("sub_140001074(rcx,"), "{t}");
}

#[test]
fn data_globals_get_names() {
    let t = don(&[F, "pseudo"]);
    assert!(t.contains("g_u32_1400153e0 != 2"), "{t}");
    assert!(!t.contains("*(u32*)(0x1400153e0)"), "{t}");
}

/// A jump over a branch is the same block with the condition inverted. This pins both halves on
/// the whole corpus file: the shape is recovered where it can be, and a jump that survives is one
/// whose condition has no comparison to invert (or whose body a label interrupts), not one the
/// pass missed.
fn top_level_comparison(cond: &str) -> bool {
    let b = cond.as_bytes();
    let mut depth = 0i32;
    let mut i = 0usize;
    while i < b.len() {
        match b[i] {
            b'(' => depth += 1,
            b')' => depth -= 1,
            _ => {}
        }
        if depth == 0 {
            for op in ["==", "!=", "<=", ">=", "<", ">"] {
                if cond[i..].starts_with(op) {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

#[test]
fn a_jump_over_a_branch_renders_as_the_inverted_block() {
    let t = don(&[F, "pseudo", "--all"]);
    let lines: Vec<&str> = t.lines().collect();
    let structured = lines.iter().filter(|l| l.trim().starts_with("// structured:")).count();
    assert!(structured >= 100, "only {structured} functions say what they structured");
    let mut left = 0usize;
    for (i, l) in lines.iter().enumerate() {
        let indent = l.len() - l.trim_start().len();
        let Some(rest) = l.trim().strip_prefix("if (") else { continue };
        let Some(close) = rest.rfind(") goto ") else { continue };
        let Some(target) = rest[close + 7..].strip_suffix(';') else { continue };
        let cond = &rest[..close];
        let mut j = i + 1;
        let mut end = None;
        while j < lines.len() {
            let t = lines[j].trim();
            let ind = lines[j].len() - lines[j].trim_start().len();
            if ind < indent {
                break;
            }
            if let Some(lab) = t.strip_suffix(':') {
                if lab.starts_with("loc_") {
                    if ind == indent && lab == target {
                        end = Some(j);
                    }
                    break;
                }
            }
            j += 1;
        }
        if end.is_some() && j > i + 1 && top_level_comparison(cond) {
            left += 1;
            assert!(left < 3, "this shape is recoverable and was left as a goto: {l}");
        }
    }
    assert_eq!(left, 0, "{left} recoverable jump(s) survived as gotos");
}

/// A jump at the end of a branch that lands on the label right after the branch's closing brace
/// is the same place the branch already falls to, so the view should not make the reader follow
/// it. `} else {` is not that case: the other branch runs there.
#[test]
fn a_jump_out_of_a_branch_is_not_left_for_the_reader_to_follow() {
    let t = don(&[F, "pseudo", "--all"]);
    let lines: Vec<&str> = t.lines().collect();
    let mut left = 0usize;
    for (i, l) in lines.iter().enumerate() {
        let Some(target) = l.trim().strip_prefix("goto ").and_then(|x| x.strip_suffix(';')) else { continue };
        let mut j = i + 1;
        while j < lines.len() && lines[j].trim() == "}" {
            j += 1;
        }
        if j > i + 1 && j < lines.len() && lines[j].trim().strip_suffix(':') == Some(target) {
            left += 1;
            assert!(left < 3, "a fall-through jump across a closing brace survived: {l}");
        }
    }
    assert_eq!(left, 0, "{left} fall-through jump(s) across a closing brace");
}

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

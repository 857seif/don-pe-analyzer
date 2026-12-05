use std::process::Command;

fn run(args: &[&str]) -> (bool, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_don")).args(args).output().unwrap();
    let mut s = String::from_utf8_lossy(&o.stdout).into_owned();
    s.push_str(&String::from_utf8_lossy(&o.stderr));
    (o.status.success(), s)
}

fn claimed_entry(out: &str) -> Option<u64> {
    let line = out.lines().find(|l| l.contains("unpacked ->") || l.contains("rebuilt PE:"))?;
    let hex = line.split("RVA ").nth(1)?.split(|c: char| c == ',' || c == ')' || c == ' ').next()?;
    u64::from_str_radix(hex.trim_start_matches("0x"), 16).ok()
}

#[test]
#[ignore = "corpus oracle: needs the packed corpus on disk and minutes of emulation"]
fn entry_rva_matches_the_shared_original_across_families() {
    let root = std::env::var("DON_CORPUS2").unwrap_or_else(|_| "/tmp/corpus2/don-corpus2/packed".to_string());
    let cases = [
        ("ASPack", "ASPack/aspack_PAGEANT_32.EXE", Some(0x2c3a6)),
        ("MEW", "MEW/mew_PAGEANT_32.EXE", Some(0x2c3a6)),
        ("PECompact", "PECompact/pecompact_PAGEANT_32.EXE", Some(0x2c3a6)),
        ("NSPack", "NSPack/nspack_PAGEANT_32.EXE", Some(0x2c3a6)),
        ("PEtite", "PEtite/petite_PAGEANT_32.EXE", Some(0x2c3a6)),
    ];
    if !std::path::Path::new(&root).is_dir() {
        eprintln!("corpus not present at {root}; set DON_CORPUS2");
        return;
    }
    let mut wrong: Vec<String> = Vec::new();
    for (family, rel, expected) in cases {
        let path = format!("{root}/{rel}");
        if !std::path::Path::new(&path).exists() {
            eprintln!("{family}: sample missing, skipped");
            continue;
        }
        let out_path = std::env::temp_dir().join(format!("don_oracle_{family}.exe"));
        let (_, out) = run(&[
            &path,
            "unpack",
            "--emu",
            "--steps",
            "20000000",
            "--output",
            out_path.to_str().unwrap(),
        ]);
        let got = claimed_entry(&out);
        eprintln!("{family}: claimed {:?} expected {:?}", got.map(|v| format!("{v:#x}")), expected.map(|v| format!("{v:#x}")));
        if family == "PECompact" {
            assert!(
                out.contains("fail entry mapping"),
                "the entry-mapping gate must fail on a claimed entry that sits in the resource section: {out}"
            );
        }
        if let (Some(g), Some(e)) = (got, expected) {
            if g != e {
                wrong.push(format!("{family} claimed {g:#x}, expected {e:#x}"));
            }
        }
    }
    assert!(wrong.is_empty(), "families whose claimed entry disagrees with the shared original: {wrong:?}");
}

use std::process::Command;

/// Run `don compiler` on a fixture with extra strings appended (they are only read, never run).
fn run(base: &str, extra: &str, tag: &str) -> String {
    let mut b = std::fs::read(format!("tests/fixtures/{base}")).unwrap();
    b.extend_from_slice(b"\0");
    b.extend_from_slice(extra.as_bytes());
    let f = std::env::temp_dir().join(format!("don-audit-{tag}.exe"));
    std::fs::write(&f, b).unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_don")).arg(&f).arg("compiler").output().unwrap();
    assert!(o.status.success());
    String::from_utf8_lossy(&o.stdout).into_owned()
}
fn verdicts(t: &str) -> String {
    t.lines().filter(|l| l.contains("confidence]")).collect::<Vec<_>>().join("\n")
}

#[test]
fn rust_on_msvc_is_one_rust_verdict_with_linker_note() {
    let t = run("t64-signed.exe", "\0/rustc/0123abcd/library/core/src/panicking.rs\0rust_begin_unwind\0RUST_BACKTRACE\0", "rust-msvc");
    let v = verdicts(&t);
    assert!(v.contains("Rust (rustc) [high"), "{t}");
    assert!(!v.contains("MSVC / Visual Studio"), "Rust must not also be reported as a competing MSVC verdict:\n{t}");
    assert!(t.contains("linked with the Microsoft toolchain"), "{t}");
}

#[test]
fn single_rust_word_is_only_a_weak_possibility() {
    let t = run("t64-crypto.exe", "\0RUST_BACKTRACE\0", "rust-weak");
    let v = verdicts(&t);
    assert!(v.contains("possibly Rust") && v.contains("[low"), "{t}");
}

#[test]
fn mscorlib_text_is_never_dotnet_without_clr_header() {
    let t = run("t64-signed.exe", "\0mscorlib\0mscoree.dll\0_CorExeMain\0", "net-text");
    assert!(!t.contains(".NET"), "{t}");
}

#[test]
fn go_needs_build_id_or_two_markers() {
    assert!(verdicts(&run("t64-crypto.exe", "\0Go build ID: \"abc/def\"\0", "go1")).contains("Go (golang) [high"));
    assert!(verdicts(&run("t64-crypto.exe", "\0runtime.main\0runtime.goexit\0", "go2")).contains("Go (golang) [high"));
    let one = verdicts(&run("t64-crypto.exe", "\0runtime.main\0", "go3"));
    assert!(one.contains("possibly Go") && one.contains("[low"), "{one}");
}

#[test]
fn lone_delphi_or_autoit_word_does_not_decide() {
    let t = run("t64-signed.exe", "\0Delphi\0Borland\0AutoIt\0Nullsoft\0", "words");
    let v = verdicts(&t);
    assert!(v.contains("MSVC / Visual Studio"), "{t}");
    assert!(!v.contains("Delphi") && !v.contains("AutoIt") && !v.contains("NSIS"), "{t}");
}

#[test]
fn delphi_two_runtime_markers_python_and_autoit_magic() {
    assert!(verdicts(&run("t64-crypto.exe", "\0Software\\Borland\\Delphi\\RTL\0System.SysUtils\0", "delphi")).contains("Delphi / Object Pascal [high"));
    assert!(verdicts(&run("t64-crypto.exe", "\0PYZ-00.pyz\0pyi-windows-manifest-filename\0", "py")).contains("PyInstaller"));
    assert!(verdicts(&run("t64-crypto.exe", "\0AU3!EA06\0", "au3")).contains("AutoIt"));
    assert!(verdicts(&run("t64-crypto.exe", "\0Nullsoft Install System v3.08\0", "nsis")).contains("NSIS"));
}

#[test]
fn nim_needs_markers_and_zig_is_never_better_than_medium() {
    let n = verdicts(&run("t64-crypto.exe", "\0a.nim\0b.nim\0c.nim\0NimMainInner\0NimMain\0", "nim"));
    assert!(n.contains("Nim [high"), "{n}");
    let n1 = verdicts(&run("t64-crypto.exe", "\0NimMain\0", "nim1"));
    assert!(n1.contains("possibly Nim") && n1.contains("[low"), "{n1}");
    let obj = verdicts(&run("t64-signed.exe", "\0GetObjectA\0SelectObject\0", "obj"));
    assert!(!obj.contains("Delphi"), "{obj}");
    let z = verdicts(&run("t64-crypto.exe", "\0zig-cache\0/zig/lib/std/start.zig\0", "zig"));
    assert!(z.contains("possibly Zig") && !z.contains("[high"), "{z}");
}

#[test]
fn mingw_needs_two_clues_and_says_unknown_when_nothing_matches() {
    let g = verdicts(&run("t64-crypto.exe", "\0GCC: (GNU) 13.2.0\0Mingw-w64 runtime failure:\0", "gcc"));
    assert!(g.contains("MinGW / GCC (C or C++) [high"), "{g}");
    let one = verdicts(&run("t64-crypto.exe", "\0mingw32\0", "gcc1"));
    assert!(one.contains("possibly MinGW") && one.contains("[low"), "{one}");
    let u = verdicts(&run("t64-crypto.exe", "", "none"));
    assert!(u.contains("unknown"), "{u}");
}

/// The fixture files git tracks, so artifacts a previous run left behind cannot
/// change what this test reads. Falls back to a filtered directory scan when the
/// repository metadata is not there (a packaged copy of the tree).
fn tracked_fixtures() -> Vec<std::path::PathBuf> {
    if let Ok(o) = Command::new("git").args(["ls-files", "tests/fixtures"]).output() {
        if o.status.success() {
            let list: Vec<std::path::PathBuf> = String::from_utf8_lossy(&o.stdout)
                .lines()
                .filter(|l| !l.is_empty())
                .map(std::path::PathBuf::from)
                .collect();
            if !list.is_empty() {
                return list;
            }
        }
    }
    let mut list: Vec<std::path::PathBuf> = std::fs::read_dir("tests/fixtures")
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            !name.contains(".rebuilt.") && !name.contains(".recovered") && !name.contains(".unpacked")
        })
        .collect();
    list.sort();
    list
}

#[test]
fn every_fixture_gets_a_verdict_and_msvc_fixtures_stay_msvc() {
    for p in tracked_fixtures() {
        if p.extension().map(|x| x == "exe").unwrap_or(false) {
            let o = Command::new(env!("CARGO_BIN_EXE_don")).arg(&p).arg("compiler").output().unwrap();
            let t = String::from_utf8_lossy(&o.stdout).into_owned();
            assert!(!verdicts(&t).is_empty(), "{}: {t}", p.display());
            if p.file_name().unwrap().to_string_lossy().starts_with("t64-signed") {
                assert!(t.contains("MSVC / Visual Studio"), "{t}");
            }
        }
    }
}

#[test]
fn go_is_detected_from_version_string_plus_pclntab_and_not_from_one_word() {
    let mut extra = String::from("\0go1.21.5\0");
    extra.push_str("\u{0}");
    let g = verdicts(&run("t64-signed.exe", &extra, "go1"));
    assert!(!g.contains("Go (golang)"), "one weak marker must not give a Go verdict: {g}");
    let mut bytes_extra = String::from("\0go1.21.5\0runtime.main\0");
    bytes_extra.push('\0');
    let g2 = verdicts(&run("t64-signed.exe", &bytes_extra, "go2"));
    assert!(g2.contains("Go (golang)"), "{g2}");
}

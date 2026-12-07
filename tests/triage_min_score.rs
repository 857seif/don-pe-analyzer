use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The whole-folder pass took 18.0 s for 132 rows on the development machine at
/// f0e74ba (debug build). The deadline is a stored multiple of that number, not a
/// multiple of the run in progress: a limit derived from the current run rises
/// with a regression and never fails. Three times leaves room for a slower machine
/// and is still tight enough that a real slowdown fails the test.
const BASELINE_SECS: u64 = 18;
const LIMIT: Duration = Duration::from_secs(BASELINE_SECS * 3);

/// Run the binary and fail the test instead of hanging if it never finishes. A
/// test that cannot finish hides whatever it was guarding, so every invocation
/// here has a deadline and a message that says it was a hang, not a slow test.
fn run_bounded(args: &[&str], limit: Duration) -> String {
    let out_path = std::env::temp_dir().join(format!("don_triage_{}_{}.out", std::process::id(), args.len() * 7 + args.join("").len()));
    let f = std::fs::File::create(&out_path).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_don"))
        .args(args)
        .stdout(Stdio::from(f))
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let start = Instant::now();
    loop {
        match child.try_wait().unwrap() {
            Some(status) => {
                let took = start.elapsed();
                let text = std::fs::read_to_string(&out_path).unwrap_or_default();
                let _ = std::fs::remove_file(&out_path);
                println!(
                    "don {:?}: {:.2}s (limit {:.0}s)",
                    args,
                    took.as_secs_f64(),
                    limit.as_secs_f64()
                );
                assert!(status.success(), "don {:?} exited with {status}", args);
                return text;
            }
            None => {
                if start.elapsed() > limit {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = std::fs::remove_file(&out_path);
                    panic!(
                        "don {:?} did not finish within {limit:?} ({:.2}s elapsed): treat this as a hang, not as a slow test",
                        args,
                        start.elapsed().as_secs_f64()
                    );
                }
                std::thread::sleep(Duration::from_millis(25));
            }
        }
    }
}

fn run(args: &[&str]) -> String {
    run_bounded(args, LIMIT)
}

/// A small folder with the same shape as the fixture set, so the filter and
/// header behaviour is checked without triaging every sample four times.
fn sample_folder(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("don_triage_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    for f in ["t64.exe", "t64-upx.exe"] {
        std::fs::copy(Path::new("tests/fixtures").join(f), d.join(f)).unwrap();
    }
    std::fs::write(d.join("ordinary.txt"), "an ordinary text file, nothing to see here\n").unwrap();
    d
}

#[test]
fn folder_min_score_filters_rows() {
    let all = run(&["tests/fixtures", "triage", "--csv"]);
    let some = run(&["tests/fixtures", "triage", "--csv", "--min-score", "50"]);
    assert!(all.lines().count() > some.lines().count(), "filter did not drop any row");
    for line in some.lines().skip(1) {
        let score: u32 = line.split(',').nth(3).unwrap().parse().unwrap();
        assert!(score >= 50, "row under the limit survived: {line}");
    }
    assert!(some.lines().skip(1).count() > 0, "nothing survived the limit");
}

#[test]
fn min_score_zero_and_text_header() {
    let dir = sample_folder("hdr");
    let d = dir.to_str().unwrap();
    let plain = run(&[d, "triage", "--csv"]);
    let zero = run(&[d, "triage", "--csv", "--min-score", "0"]);
    assert_eq!(plain, zero);
    let text = run(&[d, "triage", "--min-score", "1"]);
    assert!(text.contains("showing "), "text header lost the filter note: {text}");
    assert!(text.contains("score >= 1"), "{text}");
    let js = run(&[d, "triage", "--json", "--min-score", "1"]);
    assert!(js.contains("\"min_score\": 1"), "{js}");
    let shown: u32 = js.split("\"shown\": ").nth(1).unwrap().split(|c: char| !c.is_ascii_digit()).next().unwrap().parse().unwrap();
    let total: u32 = js.split("\"total\": ").nth(1).unwrap().split(|c: char| !c.is_ascii_digit()).next().unwrap().parse().unwrap();
    assert!(shown > 0 && shown <= total, "shown {shown} total {total}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The whole fixture folder is the case that used to run for minutes: one
/// triage pass over every sample has a deadline here, so a detector that stops
/// terminating fails this test in 90 seconds instead of stalling the suite.
#[test]
fn whole_folder_triage_finishes_inside_the_deadline() {
    let t = run_bounded(&["tests/fixtures", "triage", "--csv"], LIMIT);
    let rows = t.lines().skip(1).count();
    assert!(rows > 50, "the folder triage produced only {rows} rows");
}

/// A 20 MB PE built at run time: the last section of a small sample is extended over 20 MB
/// of padding, so the file is a real parseable PE and not a small file with a big declared
/// size. Written here rather than committed, and removed by the test.
fn padded_20mb_pe(tag: &str) -> PathBuf {
    const TARGET: usize = 20 * 1024 * 1024;
    let mut d = std::fs::read("tests/fixtures/t64.exe").unwrap();
    assert!(d.len() < TARGET, "the sample is already {TARGET} bytes");
    let e = u32::from_le_bytes([d[0x3c], d[0x3d], d[0x3e], d[0x3f]]) as usize;
    assert_eq!(&d[e..e + 4], b"PE\0\0", "sample is not a PE");
    let nsec = u16::from_le_bytes([d[e + 6], d[e + 7]]) as usize;
    let optsz = u16::from_le_bytes([d[e + 20], d[e + 21]]) as usize;
    let opt = e + 24;
    let secalign = u32::from_le_bytes([d[opt + 32], d[opt + 33], d[opt + 34], d[opt + 35]]) as usize;
    let last = opt + optsz + (nsec - 1) * 40;
    let raw_size = u32::from_le_bytes([d[last + 16], d[last + 17], d[last + 18], d[last + 19]]) as usize;
    let pad = TARGET - d.len();
    let new_raw = (raw_size + pad) as u32;
    d[last + 16..last + 20].copy_from_slice(&new_raw.to_le_bytes());
    let img_off = opt + 56;
    let img = u32::from_le_bytes([d[img_off], d[img_off + 1], d[img_off + 2], d[img_off + 3]]) as usize;
    let grown = img + (pad + secalign - 1) / secalign * secalign;
    d[img_off..img_off + 4].copy_from_slice(&(grown as u32).to_le_bytes());
    d.resize(TARGET, 0);
    let p = std::env::temp_dir().join(format!("don_big_{tag}_{}.exe", std::process::id()));
    std::fs::write(&p, &d).unwrap();
    p
}

/// The fixture set jumps from 171 KB to 2.4 MB, so nothing else in the suite would notice a
/// slowdown that only shows on large files. This one is generated at run time and put behind
/// the same deadline guard, with a stored baseline measured on the development machine (52 s
/// for a 20 MB file at this commit, which already includes the ~20 s that autodecode spends on
/// anything it cannot decode). Three times that is the limit; it is a stored number, not a
/// multiple of the run in progress, so a real regression fails here.
const BIG_BASELINE_SECS: u64 = 52;

#[test]
fn a_twenty_megabyte_pe_finishes_inside_the_deadline() {
    let f = padded_20mb_pe("big");
    let path = f.to_str().unwrap().to_string();
    let len = std::fs::metadata(&f).unwrap().len();
    assert_eq!(len, 20 * 1024 * 1024, "the generator wrote {len} bytes, not 20 MB");
    // The size alone proves nothing: a 108 KB image with 20 MB appended after it would pass.
    // The padding has to be inside the last section, which is what the parser must report and
    // what "no overlay" confirms.
    let sec = run(&[&path, "sections"]);
    assert!(sec.contains(".reloc"), "the padded section is missing from the parse: {sec}");
    let ov = run(&[&path, "overlay"]);
    assert!(ov.contains("No overlay"), "the padding landed outside the last section: {ov}");
    let t = run_bounded(&[&path, "triage"], Duration::from_secs(BIG_BASELINE_SECS * 3));
    assert!(t.contains("file type"), "no triage output for the 20 MB file: {t}");
    let _ = std::fs::remove_file(&f);
}

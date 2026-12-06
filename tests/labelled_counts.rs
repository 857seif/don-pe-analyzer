use std::collections::BTreeMap;

fn hand_counts(name: &str) -> BTreeMap<String, usize> {
    let t = std::fs::read_to_string(format!("tests/fixtures/{name}.count")).expect("hand count file");
    t.lines()
        .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .map(|l| {
            let (k, v) = l.split_once('=').expect("key=value line");
            (k.trim().to_string(), v.trim().parse().expect("a number"))
        })
        .collect()
}

#[test]
fn the_archive_report_prints_the_hand_counted_population() {
    let c = hand_counts("archive-labelled");
    let b = std::fs::read("tests/fixtures/archive-labelled.zip").expect("fixture");
    let r = don::archive::scan_archive(&b, "archive-labelled.zip").expect("opens as an archive");
    assert_eq!(r.entries_total, c["entries_total"], "{}", don::archive::read_line(&r, b.len()));
    assert_eq!(r.entries_scanned, c["entries_scanned"], "{}", don::archive::read_line(&r, b.len()));
    assert_eq!(r.entries_triaged, c["entries_triaged"], "{}", don::archive::triaged_line(&r));
}

#[test]
fn the_java_report_prints_the_hand_counted_population() {
    let c = hand_counts("java-labelled");
    let b = std::fs::read("tests/fixtures/java-benign.jar").expect("fixture");
    let r = don::java_scan::scan(&b);
    assert_eq!(r.entries, c["entries"], "{}", don::java_scan::quiet_line(&r));
    assert_eq!(r.classes, c["classes"], "{}", don::java_scan::quiet_line(&r));
}

#[test]
fn the_carve_report_prints_the_hand_counted_population() {
    let c = hand_counts("carve-labelled");
    let b = std::fs::read("tests/fixtures/carve-labelled.bin").expect("fixture");
    let list = don::carve::carve(&b);
    assert_eq!(list.len(), c["payloads"], "{}", don::carve::report_text(&b, &list));
    let single = std::fs::read("tests/fixtures/t64.exe").expect("fixture");
    assert!(don::carve::carve(&single).is_empty(), "one copy must yield nothing, or the hand count is wrong");
}

#[test]
fn the_strings_report_prints_the_hand_counted_population() {
    let c = hand_counts("strings-labelled");
    let b = std::fs::read("tests/fixtures/strings-labelled.txt").expect("fixture");
    let found = don::strings::extract(&b, 6);
    assert_eq!(found.len(), c["strings_min6"], "{}", don::strings::summary_line(found.len(), 6, b.len()));
}

#[test]
fn the_netscan_report_prints_the_hand_counted_population() {
    let c = hand_counts("netscan-labelled");
    let b = std::fs::read("tests/fixtures/netscan-labelled.exe").expect("fixture");
    let p = don::pe_info::parse(b.clone()).expect("parses as a PE");
    let found = don::strings::extract(&b, 5);
    let s = don::netscan::endpoints(&p, &found);
    assert_eq!(s.endpoints.len(), c["endpoints"], "{}", don::netscan::report_text(&s, 60));
}

#[test]
fn the_python_report_prints_the_hand_counted_byte_counts() {
    let c = hand_counts("python-labelled");
    let pyc = std::fs::read("tests/fixtures/py-sample.pyc").expect("fixture");
    let pyi = std::fs::read("tests/fixtures/py-fake-pyi.bin").expect("fixture");
    assert_eq!(pyc.len(), c["bytes_pyc"], "wc -c says {}", pyc.len());
    assert_eq!(pyi.len(), c["bytes_pyi"], "wc -c says {}", pyi.len());
    assert!(don::python_scan::report(&pyc, false).contains(&format!("{} byte(s) read", c["bytes_pyc"])));
    assert!(don::python_scan::report(&pyi, false).contains(&format!("{} byte(s) of the archive", c["bytes_pyi"])));
}

#[test]
fn the_python_report_lists_the_code_units_an_independent_parser_counts() {
    let c = hand_counts("python-labelled");
    let pyc = std::fs::read("tests/fixtures/py-sample.pyc").expect("fixture");
    let t = don::python_scan::report(&pyc, false);
    let defs = t.lines().filter(|l| l.starts_with("def ")).count();
    assert_eq!(defs, c["code_units"], "{t}");
}

#[test]
fn the_script_report_counts_the_patterns_a_reader_can_find_by_grep() {
    let c = hand_counts("script-labelled");
    let b = std::fs::read("tests/fixtures/script-labelled.vbs").expect("fixture");
    let r = don::script_scan::scan(&b);
    let line = don::script_scan::coverage(b.len(), &r);
    assert!(line.starts_with(&format!("{} of ", c["patterns"])), "{line}");
    assert!(line.ends_with(&format!("{} byte(s) of text", b.len())), "{line}");
}

#[test]
fn the_dotnet_report_prints_the_hand_counted_population() {
    let c = hand_counts("dotnet-labelled");
    let b = std::fs::read("tests/fixtures/dotnet-labelled.exe").expect("fixture");
    let p = don::pe_info::parse(b).expect("parses as a PE");
    let i = don::dotnet::info(&p).expect("carries a CLR header and a metadata root");
    assert_eq!(i.types_total, c["types_total"]);
    assert_eq!(i.methods_total, c["methods_total"]);
    assert_eq!(i.identifiers_total, c["identifiers_total"]);
    assert_eq!(i.user_strings_total, c["user_strings_total"]);
    let il = don::dotnet_il::render(&p, true);
    assert_eq!(il.matches("IL_00").count(), c["il_instructions"], "{il}");
    assert!(il.contains("8 bytes IL"), "{il}");
}

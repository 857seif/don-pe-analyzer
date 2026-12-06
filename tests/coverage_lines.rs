fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!("tests/fixtures/{name}")).expect("fixture")
}

fn printed(report: &str, coverage: &str, module: &str) {
    assert!(
        report.contains(coverage),
        "{module} exposes a coverage line its own report does not print:\n  coverage: {coverage}\n  report:\n{report}"
    );
}

#[test]
fn every_module_exposes_the_coverage_line_its_report_prints() {
    let b = fixture("archive-labelled.zip");
    let r = don::archive::scan_archive(&b, "archive-labelled.zip").expect("opens");
    assert_eq!(don::archive::read_line(&r, b.len()), format!("read      : {}", don::archive::coverage(&r, b.len())));

    let b = fixture("java-benign.jar");
    let r = don::java_scan::scan(&b);
    assert_eq!(don::java_scan::quiet_line(&r), format!("no findings: {}", don::java_scan::coverage(&r)));

    let b = fixture("strings-labelled.txt");
    let found = don::strings::extract(&b, 6);
    assert_eq!(
        don::strings::summary_line(found.len(), 6, b.len()),
        format!("read: {}", don::strings::coverage(found.len(), 6, b.len()))
    );
    assert_eq!(
        don::strings::summary_line(0, 6, b.len()),
        don::strings::coverage(0, 6, b.len())
    );

    let b = fixture("netscan-labelled.exe");
    let p = don::pe_info::parse(b).expect("parses as a PE");
    let found = don::strings::extract(&p.bytes, 6);
    let s = don::netscan::endpoints(&p, &found);
    printed(&don::netscan::report_text(&s, 200), &don::netscan::coverage(&s), "netscan");

    let b = fixture("quiet-elf");
    let r = don::elf_scan::scan(&b).expect("parses as an ELF");
    printed(&don::elf_scan::report(&b), &don::elf_scan::coverage(&r), "elf_scan");

    let b = fixture("dotnet-labelled.exe");
    let p = don::pe_info::parse(b).expect("parses as a PE");
    let d = don::dotnet::info(&p).expect("carries a CLR header");
    assert_eq!(
        don::dotnet::coverage(&d),
        format!("types     : {} ({} methods)", d.types_total, d.methods_total)
    );
    let il = don::dotnet_il::render(&p, true);
    printed(&il, &don::dotnet_il::coverage(1, 1, 0, 0), "dotnet_il");
    assert_eq!(
        don::dotnet_il::empty_bodies_line(1, 1, 0),
        "no method bodies found: 1 method row(s) in the MethodDef table, 1 with no RVA (abstract, extern or runtime-provided), 0 whose RVA maps into no section"
    );

    assert_eq!(
        don::deobf::empty_line(3, 5),
        format!("no decode preview: {}, no combination yielded plausible strings", don::deobf::coverage(3, 5))
    );

    let b = fixture("py-sample.pyc");
    printed(&don::python_scan::report(&b, true), &don::python_scan::coverage(&b, 0, 0), "python_scan");

    let b = fixture("carve-labelled.bin");
    let none: Vec<don::carve::Payload> = Vec::new();
    printed(&don::carve::report_text(&b, &none), &don::carve::coverage(&b, &none), "carve empty");
    let list = don::carve::carve(&b);
    assert!(!list.is_empty(), "the labelled fixture carries payloads");
    let t = don::carve::report_text(&b, &list);
    printed(&t, &don::carve::coverage(&b, &list), "carve found");
    assert!(don::carve::coverage(&b, &list).starts_with(&format!("{} embedded payload(s) found in {} byte(s) read", list.len(), b.len())));
}

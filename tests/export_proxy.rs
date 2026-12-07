//! v21: export deep view (proxy/sideload signs) + report inclusion of stack strings and decode previews.
use don::{anomaly, apis, compiler, deobf, hashes, keyscan, mitre, netscan, packers, pe_info, report, stackstr, strings, verdict};

fn load(name: &str) -> pe_info::Parsed {
    let path = format!("tests/fixtures/{name}");
    pe_info::parse(std::fs::read(&path).expect(&path)).expect("parse")
}

#[test]
fn proxy_fixture_export_dll_name() {
    let p = load("t64-proxy.exe");
    assert_eq!(p.export_dll_name.as_deref(), Some("version.dll"));
}

#[test]
fn proxy_fixture_forwarder_rendered_clean() {
    let p = load("t64-proxy.exe");
    assert_eq!(p.exports.len(), 1);
    assert_eq!(p.exports[0].name.as_deref(), Some("GetFileVersionInfoW"));
    assert_eq!(p.exports[0].forwarded_to.as_deref(), Some("real32.GetFileVersionInfoW"));
}

#[test]
fn proxy_anomalies_fire() {
    let p = load("t64-proxy.exe");
    let a = anomaly::scan(&p);
    assert!(a.iter().any(|x| x.title.contains("forwarded to another DLL")), "proxy-forward anomaly missing: {a:?}");
    assert!(a.iter().any(|x| x.title.contains("side-loaded")), "sideload-name anomaly missing: {a:?}");
}

#[test]
fn plain_exe_has_no_proxy_anomaly() {
    let p = load("t64.exe");
    let a = anomaly::scan(&p);
    assert!(!a.iter().any(|x| x.title.contains("forwarded to another DLL")));
    assert!(!a.iter().any(|x| x.title.contains("side-loaded")));
}

fn report_data<'a>(
    path: &'a str, p: &'a pe_info::Parsed, h: &'a hashes::Hashes, v: &'a verdict::Verdict,
    dets: &'a [compiler::Detection], pk: &'a [packers::PackerHit], ni: &'a [netscan::NetImport],
    io: &'a strings::Iocs, m: &'a [mitre::MitreHit], sc: &'a mitre::CapabilityScore,
    ss: &'a [stackstr::StackString], pv: &'a [deobf::DecodePreview], ep: &'a netscan::EndpointScan, sf: usize, ah: usize, se: usize,
) -> report::ReportData<'a> {
    report::ReportData { path, p, hashes: h, verdict: v, compiler: dets, packers: pk, net_imports: ni, iocs: io, endpoints: ep, mitre: m, score: sc, stack_strings: ss, stack_functions: sf, api_hits_checked: ah, strings_examined: se, strings_floor: 5, previews: pv, api_sites: &[], rules: None }
}

#[test]
fn report_includes_stack_strings_and_previews() {
    let p = load("t64-deobf.exe");
    let path = "tests/fixtures/t64-deobf.exe";
    let s = strings::extract(&p.bytes, 5);
    let io = strings::find_iocs(&s);
    let ni = netscan::net_imports(&p.imports.iter().chain(p.delay_imports.iter()).cloned().collect::<Vec<_>>());
    let v = verdict::analyze(&p);
    let h = hashes::compute(&p.bytes, &p.imports, &p.sections);
    let dets = compiler::detect(&p, &s);
    let hits = apis::scan(&p.imports, &p.delay_imports);
    let pk = packers::detect(&p);
    let m = mitre::map(&hits);
    let sc = mitre::score(&hits);
    let ss = stackstr::scan(&p);
    let pv = deobf::preview(&p, &keyscan::scan(&p));
    let ep = netscan::endpoints_from_file(&p, &io);
    let d = report_data(path, &p, &h, &v, &dets, &pk, &ni, &io, &m, &sc, &ss, &pv, &ep, ss.len(), hits.len(), s.len());
    let html = report::html(&d);
    let md = report::markdown(&d);
    assert!(html.contains("Decode preview"), "html missing decode preview card");
    assert!(html.contains("Stack strings"), "html missing stack strings card");
    assert!(md.contains("decode preview"), "md missing decode preview section");
    assert!(md.contains("stack strings"), "md missing stack strings section");
    if !pv.is_empty() {
        let first = &pv[0];
        assert!(!first.strings.is_empty());
        assert!(html.contains(&first.strings[0].text), "html missing preview string {}", first.strings[0].text);
        assert!(md.contains(&first.strings[0].text), "md missing preview string");
    }
}

#[test]
fn an_empty_result_carries_its_denominator_and_its_method() {
    let p = load("t64-crypto.exe");
    let path = "tests/fixtures/t64-crypto.exe";
    let s = strings::extract(&p.bytes, 5);
    let io = strings::find_iocs(&s);
    let ni = netscan::net_imports(&p.imports.iter().chain(p.delay_imports.iter()).cloned().collect::<Vec<_>>());
    let v = verdict::analyze(&p);
    let h = hashes::compute(&p.bytes, &p.imports, &p.sections);
    let dets = compiler::detect(&p, &s);
    let hits = apis::scan(&p.imports, &p.delay_imports);
    let pk = packers::detect(&p);
    let m = mitre::map(&hits);
    let sc = mitre::score(&hits);
    let (ss, funcs) = stackstr::scan_counted(&p);
    let pv = deobf::preview(&p, &keyscan::scan(&p));
    let ep = netscan::endpoints_from_file(&p, &io);
    let d = report_data(path, &p, &h, &v, &dets, &pk, &ni, &io, &m, &sc, &ss, &pv, &ep, funcs, hits.len(), s.len());
    let md = report::markdown(&d);
    assert!(md.contains("interesting API(s) in the disassembly"), "{md}");
    assert!(md.contains("scanned ") || md.contains("not examined"), "{md}");
    assert!(md.contains("section(s) checked for at least 4096 bytes"), "{md}");
    assert!(md.contains("extracted string(s)"), "{md}");
    let html = report::html(&d);
    assert!(html.contains("interesting API(s) in the disassembly"), "html lost the method line");
    assert!(html.contains("section(s) checked for at least 4096 bytes"), "html lost the threshold line");
}

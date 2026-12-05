use std::path::PathBuf;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 2 {
        eprintln!("usage: don-exportcat <out.bin> <path>...");
        eprintln!("       don-exportcat --defaults <out.bin>");
        eprintln!("a path may be a PE file or a directory; directories are walked");
        std::process::exit(2);
    }
    let defaults = args[0] == "--defaults";
    let out = PathBuf::from(if defaults { &args[1] } else { &args[0] });
    let inputs: Vec<PathBuf> = if defaults {
        don::exportcat::default_inputs()
    } else {
        args[1..].iter().map(PathBuf::from).collect()
    };
    let (bytes, report) = match don::exportcat::build(&inputs) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("build failed: {e}");
            std::process::exit(1);
        }
    };
    if let Some(dir) = out.parent() {
        if !dir.as_os_str().is_empty() {
            if let Err(e) = std::fs::create_dir_all(dir) {
                eprintln!("cannot create {}: {e}", dir.display());
                std::process::exit(1);
            }
        }
    }
    if let Err(e) = std::fs::write(&out, &bytes) {
        eprintln!("cannot write {}: {e}", out.display());
        std::process::exit(1);
    }
    let s = &report.stats;
    println!(
        "{} module(s), {} entr{}, {} named, {} forwarder(s), {} ordinal table(s), {} bytes written to {}",
        s.modules,
        s.exports,
        if s.exports == 1 { "y" } else { "ies" },
        s.named,
        s.forwarders,
        s.ordinal_tables,
        bytes.len(),
        out.display()
    );
    println!("{} file(s) read, {} skipped", report.written, report.skipped.len());
    for line in report.skipped.iter().take(10) {
        println!("  skipped {line}");
    }
    if report.skipped.len() > 10 {
        println!("  ... and {} more", report.skipped.len() - 10);
    }
    if s.modules <= 40 {
        if let Ok(c) = don::exportcat::Catalogue::from_file_bytes(&bytes) {
            for m in c.modules() {
                println!(
                    "  {} [{} bit, {}]: {} entr{}, {} named",
                    m.name,
                    if m.bits == 0 { "any" } else if m.bits == 32 { "32" } else { "64" },
                    m.source.label(),
                    m.exports.len(),
                    if m.exports.len() == 1 { "y" } else { "ies" },
                    m.exports.iter().filter(|e| e.name.is_some()).count()
                );
            }
        }
    }
}

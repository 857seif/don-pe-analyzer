// Runs a sample in Don's own emulator and lists every write the program made into
// one page, from the structured write log. Never runs anything on the host.
use don::emu::Emu;
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let path = &a[1];
    let page = u64::from_str_radix(a[2].trim_start_matches("0x"), 16).unwrap();
    let steps: u64 = a.get(3).and_then(|s| s.parse().ok()).unwrap_or(20_000_000);
    let bytes = std::fs::read(path).unwrap();
    let p = don::pe_info::parse(bytes).unwrap();
    let lo = page & !0xfff;
    let e = Emu::load(&p, steps).unwrap().with_watch_addr(Some(page)).with_debug(0, Some((lo, 0x1000)));
    let r = e.run();
    println!("steps={} stop={}", r.steps, r.stop_reason);
    println!("total stores attempted={} logged={}", r.writes, r.write_log.len());
    let hits: Vec<_> = r.write_log.iter().filter(|(_, ad, _, _)| *ad >= lo && *ad < lo + 0x1000).collect();
    println!("logged writes into page {lo:#x}: {}", hits.len());
    for (rip, ad, v, n) in hits.iter().take(40) {
        println!("  rip={rip:#x} addr={ad:#x} value={v:#x} bytes={n}");
    }
    println!("watch hits on {page:#x}: {}", r.watch_hits.len());
    for (st, rip, ad, v, n) in r.watch_hits.iter().take(20) {
        println!("  step={st} rip={rip:#x} addr={ad:#x} value={v:#x} bytes={n}");
    }
    println!("watch_count={}", r.watch_count);
    if let Some((va, d)) = &r.dump {
        let nz = d.iter().filter(|b| **b != 0).count();
        println!("page {va:#x} at end: {nz} non-zero bytes of {}", d.len());
        let off = (page - va) as usize;
        let end = (off + 0x40).min(d.len());
        println!("bytes at {page:#x}: {:02x?}", &d[off..end]);
        let mut i = off; let mut n = 0;
        while i + 20 <= d.len() && n < 40 {
            let w = |k: usize| u32::from_le_bytes(d[i + k..i + k + 4].try_into().unwrap());
            println!("  rec{n} at {:#x}: {:#x} {:#x} {:#x} {:#x} {:#x}", va + i as u64, w(0), w(4), w(8), w(12), w(16));
            i += 20; n += 1;
        }
    }
    println!("write_log first 5 outside image writes:");
    println!("map events: {:?}", r.map_events.iter().take(10).collect::<Vec<_>>());
}

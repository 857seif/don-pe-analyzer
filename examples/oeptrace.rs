// Feeds the emulator's write log (first 200,000 stores only: the emulator caps it
// and gives no step number) into the OEP tracker and prints the shape. No fetch
// events exist yet, so no candidate can be produced from this data.
use don::emu::Emu;
use don::oeptrack::Tracker;
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let steps: u64 = a.get(2).and_then(|s| s.parse().ok()).unwrap_or(20_000_000);
    let p = don::pe_info::parse(std::fs::read(&a[1]).unwrap()).unwrap();
    let base = p.headers.image_base;
    let image: Vec<(String, u64, u64, bool)> = p.sections.iter()
        .map(|s| (s.name.clone(), base + s.virtual_address as u64, base + s.virtual_address as u64 + s.virtual_size.max(s.raw_size) as u64, s.executable))
        .collect();
    let r = Emu::load(&p, steps).unwrap().run();
    println!("steps={} stop={}", r.steps, r.stop_reason.chars().take(160).collect::<String>());
    println!("stores attempted={} logged={} (cap 200000)", r.writes, r.write_log.len());
    let mut t = Tracker::new(image.clone());
    for (i, (rip, va, _v, n)) in r.write_log.iter().enumerate() { t.write(i as u64, *rip, *va, *n); }
    for s in t.ranges() {
        println!("range {:#x}-{:#x} {:?}: {} distinct bytes, filled_at(ordinal)={:?}, writer pages: {:?}",
            s.lo, s.hi, s.kind, t.bytes_written(s), s.filled_at, s.writers.iter().take(4).collect::<Vec<_>>());
    }
    println!("section steps: {:?}", r.sec_exec);
    println!("first img_trace entries: {:x?}", r.img_trace.iter().take(8).collect::<Vec<_>>());
    println!("map events: {:x?}", r.map_events.iter().take(8).collect::<Vec<_>>());
}

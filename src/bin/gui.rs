//! don-gui: graphical front-end (thin wrapper over don::gui).
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut preload: Option<String> = None;
    let mut batch: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--batch" {
            batch = args.get(i + 1).cloned();
            i += 2;
            continue;
        }
        if preload.is_none() {
            preload = Some(args[i].clone());
        }
        i += 1;
    }
    don::gui::run(preload, batch)
}

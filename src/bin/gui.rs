//! don-gui: graphical front-end (thin wrapper over don::gui).
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() -> eframe::Result<()> {
    don::gui::run(std::env::args().nth(1))
}

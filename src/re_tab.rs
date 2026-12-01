//! GUI for the "Reverse engineering it" tab (RetDec front-end).
use crate::re_it::cli::parser;
use crate::re_it::core::install::Install;
use crate::re_it::core::options::{DecompileOptions, Mode, OutputFormat};
use crate::re_it::core::output::Printer;
use crate::re_it::core::runner::{self, Artifact, LogLevel, RunConfig, RunReport};
use eframe::egui::{self, Color32, RichText};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};

enum Msg {
    Log(LogLevel, String),
    Done(Result<RunReport, String>),
}

pub struct ReTab {
    install: Option<Install>,
    install_error: Option<String>,
    root: String,
    input: String,
    output_dir: String,
    silent: bool,
    cleanup: bool,
    keep_unreachable: bool,
    backend_no_opts: bool,
    raw_mode: bool,
    format: usize,
    arch: String,
    timeout: String,
    extra: String,
    logs: Vec<(LogLevel, String)>,
    artifacts: Vec<Artifact>,
    status: String,
    running: bool,
    cancel: Option<Arc<AtomicBool>>,
    rx: Option<mpsc::Receiver<Msg>>,
    last_don_file: String,
    preview: Option<(String, String)>,
    engine: usize,
    saved: Option<String>,
    saved_note: String,
    bi_rx: Option<mpsc::Receiver<Result<(String, usize, Option<String>), String>>>,
    #[allow(dead_code)]
    bi_filter: String,
}

impl ReTab {
    pub fn new() -> Self {
        let (install, install_error) = match Install::locate(None) {
            Ok(i) => (Some(i), None),
            Err(e) => (None, Some(e.to_string())),
        };
        let mut me = Self {
            install, install_error, root: String::new(), input: String::new(), output_dir: String::new(),
            silent: false, cleanup: false, keep_unreachable: false, backend_no_opts: false, raw_mode: false,
            format: 0, arch: String::new(), timeout: String::new(), extra: String::new(),
            logs: vec![], artifacts: vec![], status: "Ready".into(), running: false, cancel: None, rx: None,
            last_don_file: String::new(), preview: None, engine: 0, saved: None, saved_note: String::new(), bi_rx: None, bi_filter: String::new(),
        };
        me.load_saved();
        me
    }

    fn saved_file() -> std::path::PathBuf { crate::config::config_path().with_file_name("retdec_root.txt") }

    fn load_saved(&mut self) {
        match std::fs::read_to_string(Self::saved_file()) {
            Ok(t) if !t.trim().is_empty() => {
                let path = t.trim().to_string();
                self.root = path.clone();
                self.saved = Some(path.clone());
                match Install::locate(Some(std::path::Path::new(&path))) {
                    Ok(i) => { self.install = Some(i); self.install_error = None; self.engine = 1; self.saved_note = "saved RetDec path is valid".into(); }
                    Err(e) => { self.install = None; self.install_error = Some(e.to_string()); self.engine = 0; self.saved_note = "saved RetDec path is NOT valid, using built-in".into(); }
                }
            }
            _ => { self.engine = if self.install.is_some() { 1 } else { 0 }; self.saved_note = if self.install.is_some() { "RetDec auto-detected (not saved)".into() } else { "no RetDec path saved".into() }; }
        }
    }

    fn try_set_root(&mut self, path: &str) {
        match Install::locate(Some(std::path::Path::new(path))) {
            Ok(i) => {
                self.install = Some(i); self.install_error = None; self.engine = 1;
                let f = Self::saved_file();
                if let Some(d) = f.parent() { let _ = std::fs::create_dir_all(d); }
                match std::fs::write(&f, path) {
                    Ok(()) => { self.saved = Some(path.to_string()); self.saved_note = format!("saved RetDec path is valid (stored in {})", f.display()); }
                    Err(e) => { self.saved_note = format!("RetDec found but the path could not be saved: {e}"); }
                }
                self.status = "RetDec found and saved".into();
            }
            Err(e) => { self.install = None; self.install_error = Some(e.to_string()); self.engine = 0; self.status = "That folder is not a valid RetDec install".into(); self.saved_note = "path not valid, using built-in".into(); }
        }
    }


    fn build_options(&self, input: &PathBuf) -> Result<DecompileOptions, String> {
        let mut opts = if self.extra.trim().is_empty() {
            DecompileOptions::default()
        } else {
            let items: Vec<String> = self.extra.split_whitespace().map(|s| s.to_string()).collect();
            parser::parse_extra_decompile_args(items).map_err(|e| e.to_string())?
        };
        opts.silent = self.silent;
        opts.cleanup = self.cleanup;
        opts.keep_unreachable_funcs = self.keep_unreachable;
        opts.backend_no_opts = self.backend_no_opts;
        opts.output_format = Some(match self.format { 1 => OutputFormat::Json, 2 => OutputFormat::JsonHuman, _ => OutputFormat::Plain });
        opts.mode = Some(if self.raw_mode { Mode::Raw } else { Mode::Bin });
        if self.raw_mode {
            if opts.arch.is_none() && !self.arch.trim().is_empty() {
                opts.arch = Some(self.arch.trim().parse().map_err(|e: crate::re_it::core::AppError| e.to_string())?);
            }
            opts.ensure_raw_defaults();
        }
        if !self.timeout.trim().is_empty() {
            let t = self.timeout.trim().parse::<u64>().map_err(|_| "Timeout must be a number".to_string())?;
            opts.timeout = Some(t.to_string());
        }
        if !self.output_dir.trim().is_empty() {
            let stem = input.file_stem().and_then(|s| s.to_str()).unwrap_or("output");
            let ext = match opts.output_format { Some(OutputFormat::Json) | Some(OutputFormat::JsonHuman) => "c.json", _ => "c" };
            opts.output = Some(PathBuf::from(self.output_dir.trim()).join(format!("{stem}.{ext}")));
        }
        Ok(opts)
    }

    /// Built-in engine: Don's own x86/x64 disassembler + pseudo-C. Static only, nothing is executed.
    fn start_builtin(&mut self, ctx: &egui::Context) {
        let input = PathBuf::from(self.input.trim());
        if !input.is_file() { self.status = format!("File not found: {}", input.display()); return; }
        let outdir = self.output_dir.trim().to_string();
        self.preview = None; self.logs.clear(); self.artifacts.clear();
        self.running = true; self.status = "Decompiling with the built-in engine...".into();
        let (tx, rx) = mpsc::channel();
        self.bi_rx = Some(rx);
        let c = ctx.clone();
        std::thread::spawn(move || {
            let r = (|| -> Result<(String, usize, Option<String>), String> {
                let bytes = std::fs::read(&input).map_err(|e| e.to_string())?;
                let p = crate::pe_info::parse(bytes).map_err(|e| e.to_string())?;
                if !p.headers.machine.starts_with("x86") {
                    return Err(format!("built-in engine supports x86/x64 only; this file is {}", p.headers.machine));
                }
                let mut d = crate::disasm::Disassembler::new(&p);
                let funcs = d.discover(2000);
                let mut out = format!("// Don built-in decompiler (static, heuristic pseudo-C)\n// file: {}\n// {} functions found by recursive descent; indirect calls are not followed\n\n", input.display(), funcs.len());
                for f in &funcs { out.push_str(&crate::pseudo::render(&d, f)); out.push_str("\n\n"); }
                let mut saved = None;
                if !outdir.is_empty() {
                    let stem = input.file_stem().and_then(|s| s.to_str()).unwrap_or("output");
                    let path = PathBuf::from(&outdir).join(format!("{stem}.c"));
                    std::fs::create_dir_all(&outdir).map_err(|e| e.to_string())?;
                    std::fs::write(&path, &out).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
                    saved = Some(path.display().to_string());
                }
                Ok((out, funcs.len(), saved))
            })();
            let _ = tx.send(r);
            c.request_repaint();
        });
    }

    fn start(&mut self, ctx: &egui::Context) {
        if self.running { return; }
        let Some(install) = self.install.clone() else {
            self.status = self.install_error.clone().unwrap_or_else(|| "RetDec not found".into());
            return;
        };
        let input = PathBuf::from(self.input.trim());
        if !input.is_file() { self.status = format!("File not found: {}", input.display()); return; }
        let opts = match self.build_options(&input) { Ok(o) => o, Err(e) => { self.status = e; return; } };
        self.logs.clear(); self.artifacts.clear(); self.preview = None;
        self.running = true; self.status = "Decompiling...".into();
        let cancel = Arc::new(AtomicBool::new(false));
        self.cancel = Some(cancel.clone());
        let (tx, rx) = mpsc::channel::<Msg>();
        self.rx = Some(rx);
        let ui_ctx = ctx.clone();
        std::thread::spawn(move || {
            let tx_log = tx.clone();
            let c2 = ui_ctx.clone();
            let sink: Arc<dyn Fn(LogLevel, &str) + Send + Sync> = Arc::new(move |l, t| {
                let _ = tx_log.send(Msg::Log(l, t.to_string()));
                c2.request_repaint();
            });
            let config = RunConfig { dry_run: false, cancel: Some(cancel), log: Some(sink) };
            let printer = Printer { color: false, timestamps: false, quiet: true, verbose: false };
            let res = runner::decompile(&install, &input, &opts, &printer, &config);
            let _ = tx.send(Msg::Done(res.map_err(|e| e.to_string())));
            ui_ctx.request_repaint();
        });
    }

    fn drain(&mut self) {
        let mut n = 0;
        while let Some(msg) = self.rx.as_ref().and_then(|rx| rx.try_recv().ok()) {
            n += 1;
            if n > 300 { break; }
            match msg {
                Msg::Log(l, t) => {
                    if matches!(l, LogLevel::Out) && t.starts_with(" -> ") { continue; }
                    self.logs.push((l, t));
                    if self.logs.len() > 2000 { self.logs.remove(0); }
                }
                Msg::Done(Ok(r)) => {
                    self.running = false; self.cancel = None; self.rx = None;
                    self.artifacts = r.artifacts.clone();
                    self.status = if r.succeeded() { format!("Done in {} ms", r.duration_ms) } else { format!("RetDec exited with code {}", r.exit_code) };
                }
                Msg::Done(Err(e)) => { self.running = false; self.cancel = None; self.rx = None; self.status = e.clone(); self.logs.push((LogLevel::Error, e)); }
            }
        }
    }

    pub fn ui(&mut self, ui: &mut egui::Ui, don_file: &str) {
        const ACC: Color32 = Color32::from_rgb(0x00, 0xe5, 0xff);
        const MUT: Color32 = Color32::from_rgb(0x8b, 0x94, 0x9e);
        const BAD: Color32 = Color32::from_rgb(0xff, 0x4d, 0x5e);
        const OK: Color32 = Color32::from_rgb(0x3f, 0xb9, 0x50);
        const WRN: Color32 = Color32::from_rgb(0xff, 0xb0, 0x20);
        self.drain();
        if let Some(rx) = &self.bi_rx {
            if let Ok(r) = rx.try_recv() {
                self.running = false; self.bi_rx = None;
                match r {
                    Ok((text, n, saved)) => {
                        self.status = match &saved { Some(p) => format!("{n} functions decompiled, saved to {p}"), None => format!("{n} functions decompiled") };
                        self.preview = Some(("built-in pseudo-C".into(), text));
                    }
                    Err(e) => self.status = e,
                }
            }
        }
        if self.input.is_empty() || (self.last_don_file != don_file && !don_file.is_empty()) {
            if !don_file.is_empty() { self.input = don_file.to_string(); }
            self.last_don_file = don_file.to_string();
        }
        ui.horizontal(|ui| {
            ui.label(RichText::new("Reverse engineering it").size(15.0).strong());
            ui.label(RichText::new("RetDec decompiler front-end. Static: the file is read, never run.").size(11.5).color(MUT));
        });
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.label("engine:");
            ui.selectable_value(&mut self.engine, 0, "Built-in");
            ui.selectable_value(&mut self.engine, 1, "RetDec");
            ui.add_space(10.0);
            let (txt, col) = if self.engine == 1 && self.install.is_some() { ("ACTIVE: RetDec", OK) } else { ("ACTIVE: Built-in (Don's own pseudo-C)", ACC) };
            ui.label(RichText::new(txt).strong().color(col));
            ui.label(RichText::new(format!("| {}", self.saved_note)).size(11.5).color(if self.install.is_some() { OK } else { WRN }));
        });
        ui.horizontal(|ui| {
            ui.label("RetDec folder:");
            ui.add(egui::TextEdit::singleline(&mut self.root).desired_width(360.0).hint_text("folder that contains bin/ and share/retdec/"));
            if ui.button("Browse").clicked() {
                if let Some(p) = rfd::FileDialog::new().pick_folder() { self.root = p.display().to_string(); let r = self.root.clone(); self.try_set_root(&r); }
            }
            if ui.button("Save & use").clicked() { let r = self.root.trim().to_string(); self.try_set_root(&r); }
            if self.saved.is_some() && ui.button("Forget").clicked() {
                let _ = std::fs::remove_file(Self::saved_file());
                self.saved = None; self.install = None; self.engine = 0; self.saved_note = "saved path removed".into();
            }
        });
        if self.engine == 1 && self.install.is_none() { self.engine = 0; }
        if let Some(e) = &self.install_error { if self.install.is_none() { ui.label(RichText::new(crate::gui::trunc_pub(e, 200)).size(11.0).color(WRN)); } }
        ui.separator();
        let h = ui.available_height();
        ui.columns(2, |c| {
            // left: options
            egui::ScrollArea::vertical().id_salt("re_opts").max_height(h).auto_shrink([false, false]).show(&mut c[0], |ui| {
                ui.horizontal(|ui| {
                    ui.label("input:");
                    ui.add(egui::TextEdit::singleline(&mut self.input).desired_width(ui.available_width() - 90.0));
                    if ui.button("Browse").clicked() {
                        if let Some(p) = rfd::FileDialog::new().pick_file() { self.input = p.display().to_string(); }
                    }
                });
                if !don_file.is_empty() && self.input != don_file && ui.small_button("use the file open in Don").clicked() { self.input = don_file.to_string(); }
                ui.horizontal(|ui| {
                    ui.label("output folder:");
                    ui.add(egui::TextEdit::singleline(&mut self.output_dir).desired_width(ui.available_width() - 90.0).hint_text("(next to the input)"));
                    if ui.button("Browse").clicked() {
                        if let Some(p) = rfd::FileDialog::new().pick_folder() { self.output_dir = p.display().to_string(); }
                    }
                });
                if self.engine == 1 {
                ui.horizontal(|ui| {
                    ui.label("format:");
                    ui.selectable_value(&mut self.format, 0, "C");
                    ui.selectable_value(&mut self.format, 1, "JSON");
                    ui.selectable_value(&mut self.format, 2, "JSON (readable)");
                });
                ui.checkbox(&mut self.silent, "silent (less RetDec output)");
                ui.checkbox(&mut self.cleanup, "clean up temporary files");
                ui.checkbox(&mut self.keep_unreachable, "keep unreachable functions");
                ui.checkbox(&mut self.backend_no_opts, "no backend optimizations");
                ui.checkbox(&mut self.raw_mode, "raw mode (not a PE/ELF: x86 / little / 32 / VMA 0 by default)");
                if self.raw_mode {
                    ui.horizontal(|ui| { ui.label("arch:"); ui.add(egui::TextEdit::singleline(&mut self.arch).desired_width(100.0).hint_text("x86, arm, mips...")); });
                }
                ui.horizontal(|ui| { ui.label("timeout (s):"); ui.add(egui::TextEdit::singleline(&mut self.timeout).desired_width(80.0)); });
                ui.horizontal(|ui| { ui.label("extra flags:"); ui.add(egui::TextEdit::singleline(&mut self.extra).desired_width(ui.available_width()).hint_text("--select-functions main,add")); });
                } else {
                    ui.label(RichText::new("The built-in engine is Don's own x86/x64 disassembler and pseudo-C writer. It reads the file and never runs it. Output is heuristic, not compilable C. If an output folder is set, the result is saved as <name>.c there.").size(11.5).color(MUT));
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    let ctx = ui.ctx().clone();
                    if self.running {
                        if ui.button("Cancel").clicked() { if let Some(c) = &self.cancel { c.store(true, Ordering::SeqCst); } }
                        ui.spinner();
                    } else if ui.add(egui::Button::new(RichText::new("Decompile").strong().color(ACC)).stroke(egui::Stroke::new(1.2_f32, ACC))).clicked() {
                        if self.engine == 0 { self.start_builtin(&ctx); } else { self.start(&ctx); }
                    }
                    ui.label(RichText::new(crate::gui::trunc_pub(&self.status, 80)).color(MUT).size(12.0));
                });
                ui.add_space(6.0);
                ui.label(RichText::new("Generated files").strong());
                if self.artifacts.is_empty() { ui.label(RichText::new("none yet").color(MUT).size(11.5)); }
                let mut open: Option<PathBuf> = None;
                for a in &self.artifacts {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(format!("{}  ({} B)", a.path.display(), a.bytes)).monospace().size(11.0));
                        if ui.small_button("preview").clicked() { open = Some(a.path.clone()); }
                    });
                }
                if let Some(p) = open {
                    let txt = std::fs::read(&p).map(|b| String::from_utf8_lossy(&b[..b.len().min(200_000)]).into_owned()).unwrap_or_else(|e| format!("cannot read: {e}"));
                    self.preview = Some((p.display().to_string(), txt));
                }
            });
            // right: preview or log
            egui::ScrollArea::both().id_salt("re_out").max_height(h).auto_shrink([false, false]).show(&mut c[1], |ui| {
                if let Some((name, txt)) = &self.preview {
                    ui.label(RichText::new(name).color(ACC).size(11.5));
                    for line in txt.lines().take(4000) { ui.label(RichText::new(line).monospace().size(11.5)); }
                } else {
                    ui.label(RichText::new("log").color(MUT));
                    for (l, t) in &self.logs {
                        let col = match l { LogLevel::Error => BAD, LogLevel::Warn => WRN, LogLevel::Phase => ACC, LogLevel::Info => OK, _ => Color32::from_rgb(0xe6, 0xed, 0xf3) };
                        ui.label(RichText::new(t).monospace().size(11.5).color(col));
                    }
                }
            });
        });
    }
}

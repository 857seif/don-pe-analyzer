//! don-gui: graphical front-end for the don PE analyzer.
//! Static analysis runs in a worker thread; the UI never blocks.
//! The Live / Processes / Memory tabs look at RUNNING processes (dynamic view);
//! they never execute the analyzed file.

use eframe::egui::{self, Color32, RichText, Sense, Stroke, Vec2};
use crate::{anomaly, apis, behavior, classify, compiler, config, crypto, deobf, die, diff, disasm, emu, entropy, fuzzy, hashes, keyscan, mitre, netscan, ordinals, packers, pe_info, pseudo, report, rules, stackstr, strings, stub, sys, verdict, xrefs};
use std::path::PathBuf;
use std::sync::mpsc;

// Palette taken from the black design he sent on Dec 5: neutral near-black
// surfaces with no blue cast, light grey text, grey headings, and quiet warm
// accents. Every value here was sampled out of that image rather than guessed.
const ACCENT: Color32 = Color32::from_rgb(0x9a, 0xa1, 0xa7); // headings, icons, buttons
// The one place his design keeps a colour: the selected rail item and the mark
// beside the name. Sampled from the active tab in the drawing, where the fill is
// a dark teal and the label goes white.
const FOCUS: Color32 = Color32::from_rgb(0x2e, 0x6f, 0x7a);
const ACCENT2: Color32 = Color32::from_rgb(0xb0, 0xa8, 0xa2); // secondary headings
const GOOD: Color32 = Color32::from_rgb(0x6f, 0xa8, 0x8a);
const WARN: Color32 = Color32::from_rgb(0xc4, 0x8a, 0x66); // the copper from the bars
const BAD: Color32 = Color32::from_rgb(0xc0, 0x6a, 0x62);

static LIGHT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
fn is_light() -> bool { LIGHT.load(std::sync::atomic::Ordering::Relaxed) }
fn pick(d: (u8, u8, u8), l: (u8, u8, u8)) -> Color32 { let c = if is_light() { l } else { d }; Color32::from_rgb(c.0, c.1, c.2) }
fn bg() -> Color32 { pick((0x0b, 0x0c, 0x10), (0xf4, 0xf6, 0xf9)) }
fn panel() -> Color32 { pick((0x0c, 0x0f, 0x14), (0xe8, 0xec, 0xf2)) }
fn card_bg() -> Color32 { pick((0x0e, 0x11, 0x16), (0xff, 0xff, 0xff)) }
fn border() -> Color32 { pick((0x1d, 0x21, 0x26), (0xcc, 0xd3, 0xdd)) }
fn fg() -> Color32 { pick((0xd7, 0xd8, 0xdc), (0x1b, 0x22, 0x2c)) }
const API_CATS: &[(&str, ())] = &[("all", ()), ("file", ()), ("registry", ()), ("network", ()), ("process", ()), ("memory", ()), ("crypto", ()), ("service", ()), ("evasion", ()), ("other", ())];

fn api_category(name: &str) -> &'static str {
    let n = name.to_lowercase();
    let has = |ks: &[&str]| ks.iter().any(|k| n.contains(k));
    if has(&["isdebugger", "checkremotedebugger", "ntqueryinformationprocess", "gettickcount", "sleep", "queryperformance", "outputdebugstring"]) { "evasion" }
    else if has(&["reg"]) && !has(&["register"]) { "registry" }
    else if has(&["crypt", "hash", "cert"]) { "crypto" }
    else if has(&["internet", "http", "wsa", "socket", "connect", "send", "recv", "urldownload", "dns", "gethostby", "winhttp", "inet"]) { "network" }
    else if has(&["service", "scmanager"]) { "service" }
    else if has(&["virtual", "heap", "writeprocessmemory", "readprocessmemory", "mapviewof", "rtlmovememory", "loadlibrary", "getprocaddress"]) { "memory" }
    else if has(&["exitprocess", "createprocess", "openprocess", "createthread", "createremotethread", "terminateprocess", "winexec", "shellexecute", "resumethread", "suspendthread", "setthreadcontext", "queueuserapc", "ntunmap"]) { "process" }
    else if has(&["file", "readfile", "writefile", "deletefile", "copyfile", "movefile", "directory", "findfirst", "findnext"]) { "file" }
    else { "other" }
}

fn api_cat_color(c: &str) -> Color32 {
    match c {
        "file" => Color32::from_rgb(0x58, 0xa6, 0xff),
        "registry" => ACCENT2,
        "network" => ACCENT,
        "process" => BAD,
        "memory" => WARN,
        "crypto" => Color32::from_rgb(0xf7, 0x8c, 0xc7),
        "service" => Color32::from_rgb(0xff, 0x8a, 0x3d),
        "evasion" => Color32::from_rgb(0xe3, 0xb3, 0x41),
        _ => GOOD,
    }
}

fn muted() -> Color32 { pick((0x87, 0x8e, 0x94), (0x5b, 0x65, 0x72)) }
#[allow(dead_code)]
const MONO: &str = "monospace";

/// rounded content card used by every tab
fn card(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui)) {
    card_styled(ui, border(), add);
}

/// rounded content card with a custom border color (e.g. verdict)
fn card_styled(ui: &mut egui::Ui, border: Color32, add: impl FnOnce(&mut egui::Ui)) {
    // clamp to the visible strip: a column inside a scroll area can report a
    // width that runs under the scroll bar, which used to push the last card
    // past the window edge
    let vis_right = ui.clip_rect().right() - 2.0;
    let w = ui.available_width().min((vis_right - ui.cursor().left()).max(80.0));
    egui::Frame::default()
        .fill(card_bg())
        .stroke(Stroke::new(1.0_f32, border))
        .corner_radius(12u8)
        .inner_margin(egui::Margin::same(16))
        .show(ui, |ui| {
            let iw = (w - 36.0).max(100.0);
            ui.set_min_width(iw);
            ui.set_max_width(iw);
            // remember the real content width: a label's own available width can
            // be wider than the card, which let long hex lines run past the border
            ui.data_mut(|d| d.insert_temp(egui::Id::new("don_card_w"), (iw - 12.0).max(60.0)));
            // headings render as plain card titles inside a card and keep the
            // accent bar outside one, so every card header looks the same
            let prev: bool = ui.data(|d| d.get_temp(egui::Id::new("don_in_card")).unwrap_or(false));
            ui.data_mut(|d| d.insert_temp(egui::Id::new("don_in_card"), true));
            add(ui);
            ui.data_mut(|d| d.insert_temp(egui::Id::new("don_in_card"), prev));
        });
}

/// card title row: cyan icon + white bold text + optional right-aligned count
fn card_title(ui: &mut egui::Ui, icon: &str, text: &str, count: Option<usize>) {
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(egui::vec2(22.0, 22.0), Sense::hover());
        ui.painter().rect_filled(r, 6.0, ACCENT.gamma_multiply(0.12));
        let inner = r.shrink(4.0);
        let mut child = ui.new_child(egui::UiBuilder::new().max_rect(inner).layout(egui::Layout::centered_and_justified(egui::Direction::LeftToRight)));
        nav_icon(&mut child, icon, ACCENT);
        ui.add_space(2.0);
        ui.label(RichText::new(text).size(13.5).color(fg()).strong());
        if let Some(n) = count {
            ui.add_space(6.0);
            chip(ui, &format!("{n}"), muted());
        }
    });
    ui.add_space(6.0);
    let w = card_width(ui);
    let (r, _) = ui.allocate_exact_size(egui::vec2(w, 1.0), Sense::hover());
    ui.painter().rect_filled(r, 0.0, border().gamma_multiply(0.7));
    ui.add_space(9.0);
}

/// outlined pill (top bar risk pill style)
fn pill_outlined(ui: &mut egui::Ui, text: &str, color: Color32) {
    egui::Frame::default()
        .fill(color.gamma_multiply(0.10))
        .stroke(Stroke::new(1.2_f32, color))
        .corner_radius(10u8)
        .inner_margin(egui::Margin::symmetric(10, 4))
        .show(ui, |ui| {
            ui.label(RichText::new(text).color(color).size(11.5).strong());
        });
}

/// small rounded severity/status pill
fn chip(ui: &mut egui::Ui, text: &str, color: Color32) {
    egui::Frame::default()
        .fill(color.gamma_multiply(0.12))
        .stroke(Stroke::new(1.0_f32, color.gamma_multiply(0.55)))
        .corner_radius(6u8)
        .inner_margin(egui::Margin::symmetric(8, 3))
        .show(ui, |ui| {
            // a chip is a label, not a paragraph: a narrow row must move it to
            // the next line, never break its words into one letter per line
            ui.add(egui::Label::new(RichText::new(text).color(color).size(11.5).strong()).wrap_mode(egui::TextWrapMode::Extend));
        });
}

/// content width of the card currently being built (see card_styled)
fn card_width(ui: &egui::Ui) -> f32 {
    ui.data(|d| d.get_temp::<f32>(egui::Id::new("don_card_w"))).unwrap_or_else(|| ui.available_width())
}

/// cut a line to the width the card actually gives it, measured in pixels and
/// with the ellipsis counted inside the budget. A fixed character count is the
/// wrong unit: it holds at one font size, dpi and theme and strands a tail of a
/// few characters on the next line at every other one.
fn fit_px(ui: &egui::Ui, text: &str, size: f32) -> String {
    let limit = (ui.available_width().min(card_width(ui)) - 6.0).max(40.0);
    fit_px_at(ui, text, size, limit)
}

/// cut a monospace table cell to the width of its own column. In a fixed-width
/// column every glyph is the same width, so the column's character count is the
/// exact budget, and a long value ends in an ellipsis inside its column instead
/// of running into the next one.
fn fit_col(text: &str, width: usize) -> String {
    if text.chars().count() <= width {
        return text.to_owned();
    }
    let mut out: String = text.chars().take(width.saturating_sub(1)).collect();
    out.push('\u{2026}');
    out
}

/// same cut against a budget the caller measured itself: a row that already
/// drew a label has less room than the card does
fn fit_px_at(ui: &egui::Ui, text: &str, size: f32, limit: f32) -> String {
    let limit = limit.max(40.0);
    if mono_w(ui, text, size) <= limit {
        return text.to_owned();
    }
    let chars: Vec<char> = text.chars().collect();
    let (mut lo, mut hi) = (0usize, chars.len());
    while lo < hi {
        let mid = (lo + hi + 1) / 2;
        let mut cand: String = chars[..mid].iter().collect();
        cand.push('\u{2026}');
        if mono_w(ui, &cand, size) <= limit { lo = mid } else { hi = mid - 1 }
    }
    let mut out: String = chars[..lo].iter().collect();
    out.push('\u{2026}');
    out
}

/// mono line that breaks anywhere: long hex dumps, signatures and rules stay
/// inside their card instead of painting under the next column. The galley is
/// laid out and painted here so the wrap width is exactly what the card gives
/// us - a plain Label allocates the whole available strip and can paint past
/// the card border.
fn wrap_mono(ui: &mut egui::Ui, text: impl AsRef<str>, size: f32, color: Color32) -> egui::Response {
    let box_w = ui.available_width().min(card_width(ui));
    let max_w = (box_w - 6.0).max(40.0);
    let mut job = egui::text::LayoutJob::default();
    job.append(
        text.as_ref(),
        0.0,
        egui::TextFormat { font_id: egui::FontId::monospace(size), color, ..Default::default() },
    );
    job.wrap = egui::text::TextWrapping {
        max_width: max_w,
        break_anywhere: true,
        ..Default::default()
    };
    let galley = ui.fonts(|f| f.layout_job(job));
    let widest = galley.rows.iter().map(|r| r.rect.right()).fold(0.0_f32, f32::max);
    // take only the width the text needs, so a short line in a horizontal row
    // does not push the next widget off the edge
    let used_w = galley.size().x.min(box_w);
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(used_w, galley.size().y), Sense::hover());
    ui.painter().galley(rect.min, galley, color);
    if std::env::var_os("DON_GUI_DEBUG_WRAP").is_some() && widest > max_w + 0.5 {
        eprintln!("wrapdbg over max_w={max_w:.1} widest={widest:.1} box={box_w:.1} x0={:.1}", rect.left());
    }
    resp
}

fn mono_w(ui: &egui::Ui, text: &str, size: f32) -> f32 {
    ui.fonts(|f| f.layout_no_wrap(text.to_owned(), egui::FontId::monospace(size), Color32::WHITE).size().x)
}

fn prop_w(ui: &egui::Ui, text: &str, size: f32) -> f32 {
    ui.fonts(|f| f.layout_no_wrap(text.to_owned(), egui::FontId::proportional(size), Color32::WHITE).size().x)
}

fn mono_cell(ui: &mut egui::Ui, text: &str, size: f32, color: Color32, width: f32) {
    let mut shown = text.to_string();
    if mono_w(ui, &shown, size) > width {
        let chars: Vec<char> = text.chars().collect();
        let (mut lo, mut hi) = (0usize, chars.len());
        while lo < hi {
            let mid = (lo + hi + 1) / 2;
            let mut cand: String = chars[..mid].iter().collect();
            cand.push('\u{2026}');
            if mono_w(ui, &cand, size) <= width {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        shown = chars[..lo].iter().collect::<String>();
        shown.push('\u{2026}');
    }
    let galley = ui.fonts(|f| f.layout_no_wrap(shown, egui::FontId::monospace(size), color));
    let (rect, _) = ui.allocate_exact_size(egui::vec2(width, galley.size().y), Sense::hover());
    ui.painter().galley(rect.min, galley, color);
}

fn push_right(ui: &mut egui::Ui, w: f32) {
    let left = ui.available_width() - w;
    if left > 0.0 {
        ui.add_space(left);
    }
}

/// proportional line wrapped to the space left in the row (for headlines that
/// can be long, such as the verdict level)
fn wrap_prop(ui: &mut egui::Ui, text: impl AsRef<str>, size: f32, color: Color32) -> egui::Response {
    let mut job = egui::text::LayoutJob::default();
    job.append(
        text.as_ref(),
        0.0,
        egui::TextFormat { font_id: egui::FontId::proportional(size), color, ..Default::default() },
    );
    job.wrap = egui::text::TextWrapping {
        max_width: ui.available_width().max(40.0),
        break_anywhere: false,
        ..Default::default()
    };
    ui.label(job)
}

#[allow(dead_code)]
fn group_label(ui: &mut egui::Ui, text: &str) {
    ui.add_space(20.0);
    ui.label(RichText::new(text).size(10.5).color(muted()).strong());
    ui.add_space(2.0);
}

/// thin painted icons (no font glyphs, always render)
fn nav_icon(ui: &mut egui::Ui, kind: &str, color: Color32) {
    let (r, _) = ui.allocate_exact_size(egui::vec2(14.0, 14.0), Sense::hover());
    let p = ui.painter();
    let c = r.center();
    let s = Stroke::new(1.2_f32, color);
    let l = r.left() + 2.0;
    let t = r.top() + 2.0;
    let w = 10.0;
    match kind {
        "diamond" => {
            let pts = vec![egui::pos2(c.x, t), egui::pos2(l + w, c.y), egui::pos2(c.x, t + w), egui::pos2(l, c.y), egui::pos2(c.x, t)];
            p.add(egui::Shape::line(pts, s));
        }
        "bars" => {
            for i in 0..3 {
                let y = t + 1.0 + i as f32 * 4.0;
                p.line_segment([egui::pos2(l, y), egui::pos2(l + w, y)], s);
            }
        }
        "grid" => {
            for i in 0..2 {
                for j in 0..2 {
                    let rr = egui::Rect::from_min_size(egui::pos2(l + j as f32 * 6.0, t + i as f32 * 6.0), egui::vec2(4.0, 4.0));
                    p.rect_stroke(rr, 1.0, s, egui::epaint::StrokeKind::Inside);
                }
            }
        }
        "circle" => { p.circle_stroke(c, 5.0, s); }
        "hex" => {
            let pts: Vec<_> = (0..6).map(|i| {
                let a = std::f32::consts::PI / 3.0 * i as f32 - std::f32::consts::FRAC_PI_2;
                egui::pos2(c.x + 5.0 * a.cos(), c.y + 5.0 * a.sin())
            }).collect();
            p.add(egui::Shape::closed_line(pts, s));
        }
        "nodes" => {
            let a = egui::pos2(l + 1.0, t + 8.0);
            let b = egui::pos2(l + 5.0, t + 1.0);
            let cc = egui::pos2(l + 9.0, t + 8.0);
            p.line_segment([a, b], s);
            p.line_segment([b, cc], s);
            p.line_segment([a, cc], s);
            for pt in [a, b, cc] { p.circle_stroke(pt, 1.8, s); }
        }
        "bolt" => {
            let pts = vec![egui::pos2(l + 6.0, t), egui::pos2(l + 2.0, t + 6.0), egui::pos2(l + 5.5, t + 6.0), egui::pos2(l + 4.0, t + w)];
            p.add(egui::Shape::line(pts, s));
        }
        "shield" => {
            let pts = vec![egui::pos2(c.x, t), egui::pos2(l + w, t + 2.5), egui::pos2(l + w - 1.5, t + 7.0), egui::pos2(c.x, t + w), egui::pos2(l + 1.5, t + 7.0), egui::pos2(l, t + 2.5), egui::pos2(c.x, t)];
            p.add(egui::Shape::line(pts, s));
        }
        "vbars" => {
            for i in 0..3 {
                let x = l + 1.0 + i as f32 * 4.0;
                p.line_segment([egui::pos2(x, t), egui::pos2(x, t + w)], s);
            }
        }
        "home" => {
            let pts = vec![egui::pos2(l, t + 5.0), egui::pos2(c.x, t), egui::pos2(l + w, t + 5.0)];
            p.add(egui::Shape::line(pts, s));
            let body = egui::Rect::from_min_size(egui::pos2(l + 1.5, t + 5.0), egui::vec2(w - 3.0, w - 5.0));
            p.rect_stroke(body, 1.0, s, egui::epaint::StrokeKind::Inside);
        }
        "layers" => {
            for i in 0..3 {
                let y = t + 1.0 + i as f32 * 4.0;
                let pts = vec![egui::pos2(l, y + 2.0), egui::pos2(c.x, y), egui::pos2(l + w, y + 2.0)];
                p.add(egui::Shape::line(pts, s));
            }
        }
        "down" => {
            p.line_segment([egui::pos2(c.x, t), egui::pos2(c.x, t + 6.0)], s);
            let pts = vec![egui::pos2(c.x - 3.0, t + 3.5), egui::pos2(c.x, t + 6.5), egui::pos2(c.x + 3.0, t + 3.5)];
            p.add(egui::Shape::line(pts, s));
            p.line_segment([egui::pos2(l + 1.0, t + w), egui::pos2(l + w - 1.0, t + w)], s);
        }
        "img" => {
            let r2 = egui::Rect::from_min_size(egui::pos2(l, t), egui::vec2(w, w));
            p.rect_stroke(r2, 1.5, s, egui::epaint::StrokeKind::Inside);
            p.circle_stroke(egui::pos2(l + 3.5, t + 3.0), 1.2, s);
            let pts = vec![egui::pos2(l + 1.0, t + w - 1.0), egui::pos2(l + 4.0, t + 6.0), egui::pos2(l + 6.5, t + 8.5), egui::pos2(l + w - 1.0, t + 5.0)];
            p.add(egui::Shape::line(pts, s));
        }
        "gear" => {
            p.circle_stroke(c, 2.6, s);
            for i in 0..8 {
                let a = std::f32::consts::PI / 4.0 * i as f32;
                let d = egui::vec2(a.cos(), a.sin());
                p.line_segment([c + d * 3.6, c + d * 5.2], s);
            }
        }
        "box" => {
            let pts = vec![egui::pos2(c.x, t), egui::pos2(l + w, t + 2.8), egui::pos2(l + w, t + 7.2), egui::pos2(c.x, t + w), egui::pos2(l, t + 7.2), egui::pos2(l, t + 2.8), egui::pos2(c.x, t)];
            p.add(egui::Shape::line(pts, s));
            let pts2 = vec![egui::pos2(l, t + 2.8), egui::pos2(c.x, t + 5.5), egui::pos2(l + w, t + 2.8)];
            p.add(egui::Shape::line(pts2, s));
            p.line_segment([egui::pos2(c.x, t + 5.5), egui::pos2(c.x, t + w)], s);
        }
        "code" => {
            let pts = vec![egui::pos2(l + 3.5, t + 1.0), egui::pos2(l, c.y), egui::pos2(l + 3.5, t + w - 1.0)];
            p.add(egui::Shape::line(pts, s));
            let pts2 = vec![egui::pos2(l + w - 3.5, t + 1.0), egui::pos2(l + w, c.y), egui::pos2(l + w - 3.5, t + w - 1.0)];
            p.add(egui::Shape::line(pts2, s));
        }
        "chip" => {
            let r2 = egui::Rect::from_min_size(egui::pos2(l + 1.5, t + 1.5), egui::vec2(w - 3.0, w - 3.0));
            p.rect_stroke(r2, 1.0, s, egui::epaint::StrokeKind::Inside);
            let r3 = egui::Rect::from_min_size(egui::pos2(l + 4.0, t + 4.0), egui::vec2(w - 8.0, w - 8.0));
            p.rect_stroke(r3, 0.5, s, egui::epaint::StrokeKind::Inside);
        }
        "arrows" => {
            p.line_segment([egui::pos2(l, t + 3.0), egui::pos2(l + w, t + 3.0)], s);
            let pts = vec![egui::pos2(l + w - 3.0, t), egui::pos2(l + w, t + 3.0), egui::pos2(l + w - 3.0, t + 6.0)];
            p.add(egui::Shape::line(pts, s));
            p.line_segment([egui::pos2(l, t + 7.5), egui::pos2(l + w, t + 7.5)], s);
            let pts2 = vec![egui::pos2(l + 3.0, t + 4.5), egui::pos2(l, t + 7.5), egui::pos2(l + 3.0, t + w)];
            p.add(egui::Shape::line(pts2, s));
        }
        "quote" => {
            let q1 = egui::Rect::from_min_size(egui::pos2(l, t + 2.0), egui::vec2(3.6, 3.6));
            p.rect_filled(q1, 1.0, color);
            let q2 = egui::Rect::from_min_size(egui::pos2(l + 5.5, t + 2.0), egui::vec2(3.6, 3.6));
            p.rect_filled(q2, 1.0, color);
        }
        "warn" => {
            let pts = vec![egui::pos2(c.x, t), egui::pos2(l + w, t + w), egui::pos2(l, t + w), egui::pos2(c.x, t)];
            p.add(egui::Shape::line(pts, s));
            p.line_segment([egui::pos2(c.x, t + 3.2), egui::pos2(c.x, t + 6.4)], s);
            p.circle_filled(egui::pos2(c.x, t + 8.2), 0.9, color);
        }
        "mono" => { /* caller draws text */ }
        _ => { p.circle_stroke(c, 4.0, s); }
    }
}

/// top-row metric card: icon tile + muted label + big mono value + sub-label
fn metric_card(ui: &mut egui::Ui, icon: &str, label: &str, value: String, sub: &str, sub_color: Color32) {
    let w = ui.available_width();
    egui::Frame::default()
        .fill(card_bg())
        .stroke(Stroke::new(1.0_f32, border()))
        .corner_radius(10u8)
        .inner_margin(egui::Margin::same(12))
        .show(ui, |ui| {
            ui.set_min_width((w - 26.0).max(60.0));
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(egui::vec2(34.0, 34.0), Sense::hover());
                ui.painter().rect_filled(r, 8.0, ACCENT.gamma_multiply(0.12));
                let inner = r.shrink(9.0);
                let mut child = ui.new_child(egui::UiBuilder::new().max_rect(inner).layout(egui::Layout::centered_and_justified(egui::Direction::LeftToRight)));
                nav_icon(&mut child, icon, ACCENT);
                ui.add_space(4.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new(label).size(10.5).color(muted()).strong());
                    wrap_mono(ui, &value, 15.0, fg());
                    ui.label(RichText::new(sub).size(10.5).color(sub_color));
                });
            });
        });
}

/// thin progress bar (MITRE techniques)
fn thin_bar(ui: &mut egui::Ui, frac: f32, color: Color32) {
    let bar_w = ui.available_width().clamp(60.0, 220.0);
    let (r, _) = ui.allocate_exact_size(egui::vec2(bar_w, 4.0), Sense::hover());
    ui.painter().rect_filled(r, 2.0, border());
    let f = egui::Rect::from_min_size(r.min, egui::vec2(r.width() * frac.clamp(0.0, 1.0), 4.0));
    ui.painter().rect_filled(f, 2.0, color);
}

struct Analysis {
    file: String,
    parsed: pe_info::Parsed,
    hashes: hashes::Hashes,
    fuzzy: String,
    detections: Vec<compiler::Detection>,
    api_hits: Vec<apis::ApiHit>,
    net_imports: Vec<netscan::NetImport>,
    iocs: strings::Iocs,
    endpoints: netscan::EndpointScan,
    classified: classify::Classified,
    packers: Vec<packers::PackerHit>,
    crypto: Vec<crypto::CryptoHit>,
    behaviors: Vec<behavior::Behavior>,
    profile: crate::profile::Profile,
    strings_all: Vec<String>,
    die_db: crate::die_js::DieReport,
    anomalies: Vec<anomaly::Anomaly>,
    stubs: Vec<stub::StubFinding>,
    keys: Vec<keyscan::KeyCandidate>,
    previews: Vec<deobf::DecodePreview>,
    stack_strings: Vec<stackstr::StackString>,
    stack_functions: usize,
    entropy_regions: Vec<entropy::EntropyRegion>,
    api_sites: Vec<(String, Vec<u64>)>,
    die: Option<Vec<die::DieHit>>,
    mitre: Vec<mitre::MitreHit>,
    score: mitre::CapabilityScore,
    verdict: verdict::Verdict,
    strings: Vec<strings::Found>,
    functions: Vec<(u64, String, usize, usize)>,
    pseudo_entry: String,
    fn_names: std::collections::BTreeMap<u64, String>,
    fn_calls: std::collections::BTreeMap<u64, Vec<u64>>,
    /// the argument count each function's body supports, so a call prints what its callee reads
    sigs: std::collections::HashMap<String, usize>,
    /// (callback VA, pseudo-C) for each TLS callback that decodes
    tls_pseudo: Vec<(u64, String)>,
    /// deep stages that were not attempted because the time budget ran out
    skipped_stages: Vec<&'static str>,
}


/// What the analysis worker tells the window while it runs.
enum Progress {
    /// what is running now, stages finished, stages planned
    Stage(&'static str, usize, usize),
    Done(Result<Analysis, String>),
}

/// Once this much time has gone into the deep stages, the rest are skipped instead of
/// attempted. That is the guard that stops a huge or pathological file from keeping the
/// window waiting forever; whatever was skipped is named in the window, never dropped
/// silently.
const DEEP_BUDGET: std::time::Duration = std::time::Duration::from_secs(120);

/// Cancellation and progress for one analysis run.
struct Ctx<'a> {
    tx: Option<&'a mpsc::Sender<Progress>>,
    cancel: Option<&'a std::sync::Arc<std::sync::atomic::AtomicBool>>,
    deadline: Option<std::time::Instant>,
    skipped: Vec<&'static str>,
    done: usize,
    total: usize,
}

impl Ctx<'_> {
    fn cancelled(&self) -> bool {
        self.cancel.map(|c| c.load(std::sync::atomic::Ordering::Relaxed)).unwrap_or(false)
    }
    fn tick(&mut self, label: &'static str) {
        self.done += 1;
        if let Some(tx) = self.tx {
            let _ = tx.send(Progress::Stage(label, self.done, self.total));
        }
    }
    fn over_budget(&self) -> bool {
        self.deadline.map(|d| std::time::Instant::now() >= d).unwrap_or(false)
    }
}

fn analyze(path: &str) -> Result<Analysis, String> {
    analyze_with(path, None, None, None)
}

/// The whole analysis. `cancel` is polled between stages and `deadline` bounds the deep
/// ones; both are optional so the CLI-side callers keep the plain behaviour.
fn analyze_with(
    path: &str,
    tx: Option<&mpsc::Sender<Progress>>,
    cancel: Option<&std::sync::Arc<std::sync::atomic::AtomicBool>>,
    deadline: Option<std::time::Instant>,
) -> Result<Analysis, String> {
    let mut ctx = Ctx { tx, cancel, deadline, skipped: Vec::new(), done: 0, total: 30 };
    // a stage that must run: cancelling stops here, nothing is skipped
    macro_rules! core_stage {
        ($label:expr, $e:expr) => {{
            if ctx.cancelled() { return Err("cancelled".into()); }
            ctx.tick($label);
            $e
        }};
    }
    // a stage that may be skipped once the budget is gone: the window says so
    macro_rules! deep_stage {
        ($label:expr, $e:expr) => {{
            if ctx.cancelled() { return Err("cancelled".into()); }
            ctx.tick($label);
            if ctx.over_budget() {
                ctx.skipped.push($label);
                Default::default()
            } else {
                $e
            }
        }};
    }
    let bytes = core_stage!("reading the file", std::fs::read(path).map_err(|e| format!("cannot read {path}: {e}"))?);
    let p = core_stage!("parsing the headers", pe_info::parse(bytes).map_err(|e| e.to_string())?);
    let all: Vec<pe_info::Import> = p.imports.iter().chain(p.delay_imports.iter()).cloned().collect();
    let s = core_stage!("extracting strings", strings::extract(&p.bytes, 5));
    let shown = core_stage!("extracting display strings", strings::extract(&p.bytes, 6));
    let io = core_stage!("finding indicators", strings::find_iocs(&s));
    let cl = core_stage!("classifying", classify::classify(&s));
    let ni = core_stage!("network imports", netscan::net_imports(&all));
    let ep = core_stage!("placing endpoints", netscan::endpoints_with_io(&p, &s, &io));
    let v = core_stage!("scoring the verdict", verdict::analyze(&p));
    let h = core_stage!("hashing", hashes::compute(&p.bytes, &all, &p.sections));
    let fz = core_stage!("fuzzy hashing", fuzzy::hash(&p.bytes));
    let dets = core_stage!("compiler detection", compiler::detect(&p, &s));
    let hits = core_stage!("api scan", apis::scan(&p.imports, &p.delay_imports));
    let pk = core_stage!("packer detection", packers::detect(&p));
    let cr = core_stage!("crypto constants", crypto::scan(&p));
    let an = core_stage!("anomalies", anomaly::scan(&p));
    let strs: Vec<String> = core_stage!("preparing the deep stages", s.iter().map(|f| f.text.clone()).collect());
    let bh = deep_stage!("behaviour patterns", behavior::scan_parsed(&p, &strs));
    let prof = deep_stage!("behaviour profile", crate::profile::build_with_crypto(&p, &strs, None, &cr));
    let stbs = deep_stage!("stub detection", stub::identify(&p));
    let kcands = deep_stage!("key candidates", keyscan::scan(&p));
    let prevs = deep_stage!("deobfuscation preview", deobf::preview(&p, &kcands));
    let (stacks, stack_functions) = deep_stage!("stack strings", stackstr::scan_counted(&p));
    let er = deep_stage!("entropy regions", entropy::scan(&p));
    let asites = deep_stage!("cross-references", xrefs::api_call_sites(&xrefs::build(&p, 2000), &hits));
    let die_hits = deep_stage!("Detect It Easy database", die::run(path));
    let mh = core_stage!("MITRE mapping", mitre::map(&hits));
    let sc = core_stage!("capability score", mitre::score(&hits));
    let x86 = p.headers.machine.starts_with("x86");
    let (functions, pseudo_entry, tls_pseudo, fn_names, fn_calls, sigs) = if x86 {
        deep_stage!("disassembly", {
            let mut d = disasm::Disassembler::new(&p);
            let funcs = d.discover(2000);
            let meta: Vec<(u64, String, usize, usize)> = funcs
                .iter()
                .map(|f| (f.start, f.name.clone(), f.blocks.len(), f.blocks.iter().map(|b| b.insns.len()).sum()))
                .collect();
            let sigs = pseudo::signatures(&d, &funcs);
            let entry_va = d.base + p.headers.entry_rva as u64;
            let pseudo = funcs
                .iter()
                .find(|f| f.start == entry_va)
                .or(funcs.first())
                .map(|f| pseudo::render_with(&d, f, &sigs))
                .unwrap_or_default();
            let tls_pc: Vec<(u64, String)> = p.tls.as_ref()
                .map(|t| t.callbacks.iter().take(4)
                    .filter(|va| d.is_exec(**va))
                    .map(|va| (*va, pseudo::render_with(&d, &d.decode_function(*va), &sigs)))
                    .collect())
                .unwrap_or_default();
            let calls: std::collections::BTreeMap<u64, Vec<u64>> = funcs.iter().map(|f| (f.start, f.calls.iter().copied().collect())).collect();
            (meta, pseudo, tls_pc, d.names.clone(), calls, sigs)
        })
    } else {
        (Vec::new(), format!("// disassembly supports x86/x64 only; this file is {}", p.headers.machine), Vec::new(), Default::default(), Default::default(), Default::default())
    };
    let die_db = deep_stage!("Detect It Easy scripts", crate::die_js::analyze(&p.bytes, 0));
    Ok(Analysis {
        file: path.to_string(),
        parsed: p,
        hashes: h,
        fuzzy: fz,
        detections: dets,
        api_hits: hits,
        net_imports: ni,
        iocs: io,
        endpoints: ep,
        classified: cl,
        packers: pk,
        crypto: cr,
        behaviors: bh,
        profile: prof,
        strings_all: strs.clone(),
        die_db,
        anomalies: an,
        stubs: stbs,
        keys: kcands,
        previews: prevs,
        stack_strings: stacks,
        stack_functions,
        entropy_regions: er,
        api_sites: asites,
        die: die_hits,
        mitre: mh,
        score: sc,
        verdict: v,
        strings: shown,
        functions,
        pseudo_entry,
        fn_names,
        fn_calls,
        sigs,
        tls_pseudo,
        skipped_stages: ctx.skipped,
    })
}

#[derive(Clone, Copy, PartialEq)]
enum Tab {
    Overview,
    Sections,
    Imports,
    Resources,
    Compiler,
    Packers,
    Profile,
    Network,
    Apis,
    Mitre,
    Strings,
    Functions,
    Pseudo,
    Listing,
    Callgraph,
    Crypto,
    Behavior,
    Anomalies,
    Hex,
    Advanced,
    Live,
    Memory,
    Rules,
    Capa,
    Decode,
    Sandbox,
    Diff,
    Settings,
    Dynamic,
    Vmhandoff,
    Vt,
    Reverse,
    Search,
    Cli,
    Views,
}

impl Tab {
    #[allow(dead_code)]
    const ALL: &'static [Tab] = &[
        Tab::Overview,
        Tab::Sections,
        Tab::Imports,
        Tab::Resources,
        Tab::Compiler,
        Tab::Packers,
        Tab::Profile,
        Tab::Network,
        Tab::Apis,
        Tab::Mitre,
        Tab::Strings,
        Tab::Functions,
        Tab::Pseudo,
        Tab::Listing,
        Tab::Callgraph,
        Tab::Crypto,
        Tab::Behavior,
        Tab::Anomalies,
        Tab::Hex,
        Tab::Advanced,
        Tab::Live,
        Tab::Memory,
        Tab::Rules,
        Tab::Capa,
        Tab::Sandbox,
        Tab::Diff,
        Tab::Settings,
        Tab::Dynamic,
        Tab::Vmhandoff,
        Tab::Vt,
        Tab::Cli,
    ];
    fn label(self) -> &'static str {
        match self {
            Tab::Overview => "Overview",
            Tab::Sections => "Sections",
            Tab::Imports => "Imports",
            Tab::Resources => "Resources",
            Tab::Compiler => "Compiler",
            Tab::Packers => "Packers",
            Tab::Profile => "Profile",
            Tab::Network => "Network IOCs",
            Tab::Apis => "Interesting APIs",
            Tab::Mitre => "MITRE ATT&CK",
            Tab::Strings => "Strings",
            Tab::Functions => "Functions",
            Tab::Pseudo => "Pseudo-C",
            Tab::Listing => "Listing",
            Tab::Callgraph => "Call graph",
            Tab::Crypto => "Crypto",
            Tab::Behavior => "Behavior",
            Tab::Anomalies => "Anomalies",
            Tab::Hex => "Hex",
            Tab::Advanced => "Advanced",
            Tab::Live => "Live",
            Tab::Memory => "Memory",
            Tab::Rules => "Rules",
            Tab::Capa => "Capa",
            Tab::Decode => "Decode",
            Tab::Sandbox => "Sandbox",
            Tab::Diff => "Diff",
            Tab::Settings => "Settings",
            Tab::Dynamic => "Dynamic",
            Tab::Vmhandoff => "VM hand-off",
            Tab::Vt => "VirusTotal",
            Tab::Reverse => "Reverse engineering it",
            Tab::Search => "Search all",
            Tab::Cli => "CLI commands",
            Tab::Views => "Views",
        }
    }

    /// one line under the page name in the rail: what the page is for
    fn purpose(self) -> &'static str {
        match self {
            Tab::Overview => "what this file is, and why Don says so",
            Tab::Sections => "sections, sizes, entropy and flags",
            Tab::Imports => "imported functions grouped by DLL",
            Tab::Resources => "resource tree, version info, manifest",
            Tab::Compiler => "compiler, toolset and .NET IL",
            Tab::Packers => "packer signatures, entry point, unpack",
            Tab::Profile => "every finding, its state and the method behind it",
            Tab::Network => "URLs, hosts, IPs and e-mail found in the file",
            Tab::Apis => "capability APIs with their call sites",
            Tab::Mitre => "ATT&CK techniques the file can perform",
            Tab::Strings => "every string, with the encoding it used",
            Tab::Functions => "functions found by recursive descent",
            Tab::Pseudo => "pseudo-C for one function at a time",
            Tab::Listing => "instructions with the data they name, one function at a time",
            Tab::Callgraph => "who calls this function and what it calls",
            Tab::Crypto => "cipher constants, keys and encoding",
            Tab::Behavior => "what the code asks the system for",
            Tab::Anomalies => "structural oddities and their evidence",
            Tab::Hex => "the raw bytes, page by page",
            Tab::Advanced => "directories, tables and payloads",
            Tab::Live => "processes and modules on this machine",
            Tab::Memory => "memory regions of a running process",
            Tab::Rules => "bundled and YARA rules against this file",
            Tab::Capa => "capa rules against this file",
            Tab::Decode => "layers, decoders and their output",
            Tab::Sandbox => "the interpreter, step by step, nothing run",
            Tab::Diff => "two files side by side",
            Tab::Settings => "AI summary, keys and appearance",
            Tab::Dynamic => "CAPE server on your own machine",
            Tab::Vmhandoff => "a package and checklist for your VM",
            Tab::Vt => "hash lookup on VirusTotal",
            Tab::Reverse => "the built-in decompiler and RetDec",
            Tab::Search => "search every page at once",
            Tab::Cli => "every command, ready to copy",
            Tab::Views => "focused text reports",
        }
    }
}

struct App {
    tab: Tab,
    fn_highlight: Option<u64>,
    path_input: String,
    analysis: Option<Analysis>,
    pending: Option<mpsc::Receiver<Progress>>,
    /// set by the Cancel button; the worker stops at the next stage boundary
    cancel: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// what the worker is doing now, and how far along it is
    progress: Option<(&'static str, usize, usize)>,
    started_at: Option<std::time::Instant>,
    error: Option<String>,
    export_msg: Option<String>,
    /// archive view: (path, report) when the opened file is a ZIP-family archive
    archive: Option<(String, crate::archive::ArchiveReport)>,
    /// selected entry path in the archive view
    archive_sel: Option<String>,
    /// raw bytes of the opened archive (entries re-extracted in memory on click)
    archive_bytes: Option<Vec<u8>>,
    /// per-entry detail text (full triage of the clicked entry)
    archive_detail: Option<(String, String)>,
    palette_open: bool,
    search_q: String,
    fn_sel: Option<u64>,
    ln_sel: Option<u64>,
    ln_cache: Option<(u64, String)>,
    cg_sel: Option<u64>,
    cg_cache: Option<(u64, Vec<(u64, String)>, Vec<(u64, String)>)>,
    cg_draw: Option<((bool, Option<u64>), Vec<(u64, String, usize, usize)>, Vec<(u64, u64)>)>,
    cg_zoom: f32,
    cg_pan: egui::Vec2,
    cg_all: bool,
    fn_hl_applied: Option<u64>,
    fn_filter: String,
    fn_cache: Option<(u64, String)>,
    search_cat: usize,
    re: crate::re_tab::ReTab,
    palette_q: String,
    triage_text: Option<String>,
    batch_dir: Option<PathBuf>,
    batch_rec: bool,
    batch_min: u32,
    batch_iocs: Option<crate::export::FolderIocs>,
    batch_path_input: String,
    triage_explain: bool,
    triage_title: String,
    recent: Vec<String>,
    triage_filter: String,
    has_src_cache: (String, bool),
    report_msg: Option<String>,
    string_filter: String,
    // live view
    procs: Vec<sys::ProcessInfo>,
    conns: Vec<sys::NetConn>,
    conn_filter: String,
    selected_pid: Option<u32>,
    mem_map: Vec<sys::MemRegion>,
    mem_bytes: Option<(u64, Vec<u8>)>,
    mem_error: Option<String>,
    last_live_refresh: std::time::Instant,
    // rules + diff tabs
    rules_path: String,
    rules_dir: String,
    rules_yara: bool,
    rules_yara_out: Option<Result<crate::yara_engine::ScanResult, String>>,
    rules_yara_pending: Option<mpsc::Receiver<Result<crate::yara_engine::ScanResult, String>>>,
    rules_out: Option<Result<(Vec<rules::RuleMatch>, String), String>>,
    rules_pending: Option<mpsc::Receiver<Result<(Vec<rules::RuleMatch>, String), String>>>,
    capa_dir: String,
    capa_out: Option<Result<crate::capa::CapaView, String>>,
    capa_pending: Option<mpsc::Receiver<Result<crate::capa::CapaView, String>>>,
    capa_filter: String,
    decode_out: Option<Result<crate::autodecode::Report, String>>,
    decode_pending: Option<mpsc::Receiver<Result<crate::autodecode::Report, String>>>,
    decode_msg: Option<String>,
    elf: Option<(String, Option<String>, String)>, // (path, header line when the scan has no findings, the module's report text)
    script_extra: Vec<(String, String)>, // cards the triage branch adds under the script panel: (title, text)
    script: Option<(String, crate::script_scan::ScriptReport, Vec<rules::RuleMatch>, bool, String)>, // bool: report came from triage (non-PE container); String: the module's own coverage line
    diff_path: String,
    cmp_a: Option<String>,
    cmp_b: Option<String>,
    // sandbox tab
    emu_steps: String,
    /// answer anti-debug and anti-VM checks as a clean machine (on) or as an
    /// analysed process (off), the same switch `emulate --anti-analysis` has
    emu_patch: bool,
    emu_filter: String,
    emu_cat: String,
    emu_out: Option<Result<emu::EmuReport, String>>,
    emu_pending: Option<mpsc::Receiver<Result<emu::EmuReport, String>>>,
    emu_cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    diff_out: Option<Result<diff::Diff, String>>,
    // settings tab
    hex_offset: usize,
    hex_input: String,
    settings_upx: String,
    settings_diec: String,
    fnexp_msg: std::sync::Arc<std::sync::Mutex<String>>,
    settings_cape_mode: String,
    settings_cape_url: String,
    settings_cape_token: String,
    settings_cape_machine: String,
    dyn_consent: bool,
    dyn_status: std::sync::Arc<std::sync::Mutex<String>>,
    dyn_out: Option<Result<crate::cape_client::DynamicSummary, String>>,
    dyn_pending: Option<mpsc::Receiver<Result<(crate::cape_client::DynamicSummary, Vec<Vec<u8>>), String>>>,
    dyn_task: String,
    dyn_shots: Vec<Vec<u8>>,
    dyn_tex: Vec<egui::TextureHandle>,
    vm_confirm: bool,
    view_cmd: String,
    view_dot: bool,
    view_to: String,
    view_second: String,
    view_dir: String,
    view_batch_dir: String,
    view_batch_html: String,
    view_batch_base: String,
    view_save_path: String,
    view_save_msg: Option<String>,
    view_args: String,
    view_out: Option<Result<String, String>>,
    view_pending: Option<mpsc::Receiver<Result<String, String>>>,
    unpack_out: Option<Result<crate::unpack::UnpackOutput, String>>,
    unpack_pending: Option<mpsc::Receiver<Result<crate::unpack::UnpackOutput, String>>>,
    emu_note: Option<String>,
    ai_provider: String,
    ai_model: String,
    ai_base: String,
    ai_key_input: String,
    ai_msg: Option<(String, bool)>,
    ai_out: Option<Result<String, String>>,
    ai_pending: Option<mpsc::Receiver<Result<String, String>>>,
    vt_key_input: String,
    vt_out: Option<Result<crate::vt::VtReport, String>>,
    vt_pending: Option<mpsc::Receiver<Result<crate::vt::VtReport, String>>>,
    vt_up_pending: Option<mpsc::Receiver<Result<String, String>>>,
    vt_msg: Option<(String, bool)>,
    vt_confirm: bool,
    vt_relations: bool,
    vt_all_vendors: bool,
    vm_msg: Option<(String, bool)>,
    vm_corr_out: Option<Result<String, String>>,
    icon: egui::TextureHandle,
    settings_msg: Option<(String, bool)>,
    resolved_upx: Option<String>,
    resolved_diec: Option<String>,
}

impl App {
    fn new(cc: &eframe::CreationContext, preload: Option<String>, batch: Option<String>) -> Self {
        // bundled fonts: Inter for UI, JetBrains Mono for data
        let mut fonts = egui::FontDefinitions::default();
        fonts.font_data.insert("Inter".into(), egui::FontData::from_static(include_bytes!("../assets/Inter.ttf")).into());
        fonts.font_data.insert("JetBrainsMono".into(), egui::FontData::from_static(include_bytes!("../assets/JetBrainsMono.ttf")).into());
        fonts.families.entry(egui::FontFamily::Proportional).or_default().insert(0, "Inter".into());
        fonts.families.entry(egui::FontFamily::Monospace).or_default().insert(0, "JetBrainsMono".into());
        cc.egui_ctx.set_fonts(fonts);
        // Theme: DON_THEME wins for one run, then the saved choice, then dark.
        if let Ok(v) = std::env::var("DON_THEME") {
            LIGHT.store(v.eq_ignore_ascii_case("light"), std::sync::atomic::Ordering::Relaxed);
        } else if let Some(t) = config::load().theme {
            LIGHT.store(t.eq_ignore_ascii_case("light"), std::sync::atomic::Ordering::Relaxed);
        }
        apply_theme(&cc.egui_ctx);
        let tab = match std::env::var("DON_TAB").as_deref() {
            Ok("sections") => Tab::Sections,
            Ok("imports") => Tab::Imports,
            Ok("resources") => Tab::Resources,
            Ok("compiler") => Tab::Compiler,
            Ok("packers") => Tab::Packers,
            Ok("network") => Tab::Network,
            Ok("apis") => Tab::Apis,
            Ok("mitre") => Tab::Mitre,
            Ok("classify") | Ok("strings") => Tab::Strings,
            Ok("functions") => Tab::Functions,
            Ok("pseudo") => Tab::Pseudo,
            Ok("crypto") => Tab::Crypto,
            Ok("behavior") => Tab::Behavior,
            Ok("anomalies") => Tab::Anomalies,
            Ok("hex") => Tab::Hex,
            Ok("advanced") => Tab::Advanced,
            Ok("live") => Tab::Live,
            Ok("memory") => Tab::Memory,
            Ok("rules") => Tab::Rules,
            Ok("capa") => Tab::Capa,
            Ok("decode") => Tab::Decode,
            Ok("sandbox") => Tab::Sandbox,
            Ok("diff") => Tab::Diff,
            Ok("settings") => Tab::Settings,
            Ok("dynamic") => Tab::Dynamic,
            Ok("virustotal") | Ok("vt") => Tab::Vt,
            Ok("vm-handoff") | Ok("vm-correlate") => Tab::Vmhandoff,
            Ok("reverse") => Tab::Reverse,
            Ok("search") => Tab::Search,
            Ok("cli") => Tab::Cli,
            Ok("views") => Tab::Views,
            _ => Tab::Overview,
        };
        let cfg = config::load();
        let mut app = Self {
            tab,
            fn_highlight: None,
            path_input: String::new(),
            analysis: None,
            pending: None,
            cancel: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            progress: None,
            started_at: None,
            error: None,
            export_msg: None,
            archive: None,
            archive_sel: None,
            archive_bytes: None,
            archive_detail: None,
            palette_open: false,
            search_q: String::new(),
            fn_sel: None,
            ln_sel: None,
            ln_cache: None,
            cg_sel: None,
            cg_cache: None,
            cg_draw: None,
            cg_zoom: 1.0,
            cg_pan: egui::Vec2::ZERO,
            cg_all: true,
            fn_hl_applied: None,
            fn_filter: String::new(),
            fn_cache: None,
            search_cat: 0,
            re: crate::re_tab::ReTab::new(),
            palette_q: String::new(),
            triage_text: std::env::var("DON_BATCH_DIR").ok().map(|d| crate::triage::batch(std::path::Path::new(&d))),
            batch_dir: std::env::var("DON_BATCH_DIR").ok().map(PathBuf::from),
            batch_rec: false,
            batch_min: 0,
            batch_iocs: None,
            batch_path_input: std::env::var("DON_BATCH_DIR").unwrap_or_default(),
            triage_explain: false,
            triage_title: if std::env::var("DON_BATCH_DIR").is_ok() { "Batch triage".to_string() } else { "Triage".to_string() },
            recent: crate::recent::load(),
            triage_filter: std::env::var("DON_FILTER").unwrap_or_default(),
            has_src_cache: (String::new(), false),
            report_msg: None,
            string_filter: String::new(),
            procs: Vec::new(),
            conns: Vec::new(),
            conn_filter: String::new(),
            selected_pid: None,
            mem_map: Vec::new(),
            mem_bytes: None,
            mem_error: None,
            last_live_refresh: std::time::Instant::now() - std::time::Duration::from_secs(3600),
            rules_path: String::new(),
            rules_dir: String::new(),
            rules_yara: false,
            rules_yara_out: None,
            rules_yara_pending: None,
            emu_steps: "1000000".into(),
            emu_patch: true,
            emu_filter: String::new(),
            emu_cat: "all".into(),
            emu_out: None,
            emu_pending: None,
            emu_cancel: None,
            rules_out: None,
            rules_pending: None,
            capa_dir: String::new(),
            capa_out: None,
            capa_pending: None,
            capa_filter: String::new(),
            decode_out: None,
            decode_pending: None,
            decode_msg: None,
            elf: None,
            script_extra: Vec::new(),
            script: None,
            diff_path: String::new(),
            cmp_a: None,
            cmp_b: None,
            diff_out: None,
            hex_offset: 0,
            hex_input: String::new(),
            settings_upx: cfg.upx_path.clone().unwrap_or_default(),
            settings_diec: cfg.diec_path.clone().unwrap_or_default(),
            fnexp_msg: Default::default(),
            settings_cape_mode: cfg.mode().to_string(),
            settings_cape_url: cfg.cape_url.clone().unwrap_or_default(),
            settings_cape_token: cfg.cape_token.clone().unwrap_or_default(),
            settings_cape_machine: cfg.cape_machine.clone().unwrap_or_default(),
            dyn_consent: false,
            dyn_status: Default::default(),
            dyn_out: None,
            dyn_pending: None,
            dyn_task: String::new(),
            dyn_shots: Vec::new(),
            dyn_tex: Vec::new(),
            vm_confirm: false,
            view_cmd: "graph".to_string(),
            view_dot: false,
            view_to: String::new(),
            view_second: String::new(),
            view_dir: String::new(),
            view_batch_dir: String::new(),
            view_batch_html: String::new(),
            view_batch_base: String::new(),
            view_save_path: String::new(),
            view_save_msg: None,
            view_args: String::new(),
            view_out: None,
            view_pending: None,
            unpack_out: None,
            unpack_pending: None,
            emu_note: None,
            ai_provider: "openrouter".to_string(),
            ai_model: String::new(),
            ai_base: String::new(),
            ai_key_input: String::new(),
            ai_msg: None,
            ai_out: None,
            ai_pending: None,
            vt_key_input: String::new(),
            vt_out: None,
            vt_pending: None,
            vt_up_pending: None,
            vt_msg: None,
            vt_confirm: false,
            vt_relations: true,
            vt_all_vendors: false,
            vm_msg: None,
            vm_corr_out: None,
            icon: cc.egui_ctx.load_texture("don-icon", egui::ColorImage::from_rgba_unmultiplied([256, 256], include_bytes!("../assets/icon.rgba")), egui::TextureOptions::LINEAR),
            settings_msg: None,
            resolved_upx: config::find_tool("upx", "DON_UPX", cfg.upx_path.as_deref()),
            resolved_diec: config::find_tool("diec", "DON_DIEC", cfg.diec_path.as_deref()),
        };
        if let Ok(pid) = std::env::var("DON_PID") {
            if let Ok(pid) = pid.parse::<u32>() {
                app.selected_pid = Some(pid);
                app.mem_map = sys::memory_map(pid);
                if let Some(r) = app.mem_map.iter().find(|r| r.perms.contains('r')) {
                    if let Ok(b) = sys::read_memory(pid, r.start, 4096) {
                        app.mem_bytes = Some((r.start, b));
                    }
                }
            }
        }
        if let Some(p) = preload {
            app.start_analysis(PathBuf::from(p));
        }
        if let Some(dir) = batch {
            let d = PathBuf::from(dir);
            if d.is_dir() {
                app.batch_path_input = d.display().to_string();
                app.triage_title = "Batch triage".into();
                app.triage_text = Some(crate::triage::batch_min(&d, app.batch_min));
                app.batch_dir = Some(d);
            }
        }
        // deterministic tab selection for captures/tests: DON_TAB=<tab name prefix>
        if let Ok(t) = std::env::var("DON_TAB") {
            let want = t.to_lowercase();
            for (_, tabs) in GROUPS {
                for cand in *tabs {
                    if cand.label().to_lowercase().starts_with(&want) { app.tab = *cand; }
                }
            }
        }
        app
    }

    fn start_analysis(&mut self, path: PathBuf) {
        let (tx, rx) = mpsc::channel();
        let ps = path.to_string_lossy().to_string();
        let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let worker_cancel = cancel.clone();
        std::thread::spawn(move || {
            let deadline = Some(std::time::Instant::now() + DEEP_BUDGET);
            let res = analyze_with(&ps, Some(&tx), Some(&worker_cancel), deadline);
            let _ = tx.send(Progress::Done(res));
        });
        self.pending = Some(rx);
        self.cancel = cancel;
        self.progress = None;
        self.started_at = Some(std::time::Instant::now());
        self.error = None;
        self.path_input = path.to_string_lossy().to_string();
        self.recent = crate::recent::push(&self.recent, &self.path_input);
        crate::recent::save(&self.recent);
    }

    fn refresh_live(&mut self) {
        self.procs = sys::processes();
        self.conns = sys::connections();
        self.last_live_refresh = std::time::Instant::now();
    }
}


const GROUPS: &[(&str, &[Tab])] = &[
    ("Summary", &[Tab::Overview, Tab::Anomalies, Tab::Behavior, Tab::Mitre]),
    ("Structure", &[Tab::Profile, Tab::Sections, Tab::Imports, Tab::Resources, Tab::Compiler, Tab::Packers, Tab::Decode, Tab::Advanced]),
    ("Code", &[Tab::Functions, Tab::Pseudo, Tab::Listing, Tab::Callgraph, Tab::Apis, Tab::Crypto, Tab::Hex, Tab::Reverse]),
    ("Data", &[Tab::Search, Tab::Strings, Tab::Network, Tab::Rules, Tab::Capa, Tab::Diff]),
    ("Runtime", &[Tab::Sandbox, Tab::Dynamic, Tab::Vmhandoff, Tab::Live, Tab::Memory]),
    ("Settings", &[Tab::Settings]),
    ("CLI", &[Tab::Cli]),
    ("Views", &[Tab::Views]),
    ("VirusTotal", &[Tab::Vt]),
];

fn group_of(t: Tab) -> usize {
    GROUPS.iter().position(|(_, ts)| ts.contains(&t)).unwrap_or(0)
}

fn all_tabs() -> Vec<Tab> {
    GROUPS.iter().flat_map(|(_, ts)| ts.iter().copied()).collect()
}


fn shortest_col(cols: &[egui::Ui]) -> usize {
    let mut k = 0;
    for i in 1..cols.len() {
        if cols[i].min_rect().height() < cols[k].min_rect().height() { k = i; }
    }
    k
}

macro_rules! slot {
    ($cols:ident, |$u:ident| $body:block) => {{
        let k = shortest_col($cols);
        card(&mut $cols[k], |$u| $body);
    }};
}

/// Decode a PNG to (width, height, RGBA bytes) for an egui texture. Only the
/// formats CAPE actually writes are handled: RGB, RGBA, grayscale, gray+alpha.
fn png_to_rgba(bytes: &[u8]) -> Option<(usize, usize, Vec<u8>)> {
    let dec = png::Decoder::new(std::io::Cursor::new(bytes));
    let mut reader = dec.read_info().ok()?;
    let mut buf = vec![0u8; reader.output_buffer_size().ok_or(()).ok()?];
    let info = reader.next_frame(&mut buf).ok()?;
    let (w, h) = (info.width as usize, info.height as usize);
    let px = &buf[..info.buffer_size()];
    let mut rgba = Vec::with_capacity(w * h * 4);
    match info.color_type {
        png::ColorType::Rgba => rgba.extend_from_slice(px),
        png::ColorType::Rgb => {
            for c in px.chunks(3) {
                rgba.extend_from_slice(&[c[0], c[1], c[2], 255]);
            }
        }
        png::ColorType::Grayscale => {
            for &g in px {
                rgba.extend_from_slice(&[g, g, g, 255]);
            }
        }
        png::ColorType::GrayscaleAlpha => {
            for c in px.chunks(2) {
                rgba.extend_from_slice(&[c[0], c[0], c[0], c[1]]);
            }
        }
        png::ColorType::Indexed => return None,
    }
    if rgba.len() < w * h * 4 {
        return None;
    }
    Some((w, h, rgba))
}

/// Order CAPE's flat process list into a tree: each process after its parent,
/// indented one level. Processes whose parent is not in the list start at depth 0.
fn proc_tree(d: &crate::cape_client::DynamicSummary) -> Vec<(usize, &crate::cape_client::Proc)> {
    use std::collections::HashSet;
    fn walk<'a>(
        procs: &'a [crate::cape_client::Proc],
        p: &'a crate::cape_client::Proc,
        depth: usize,
        out: &mut Vec<(usize, &'a crate::cape_client::Proc)>,
        seen: &mut HashSet<i64>,
    ) {
        if depth > 12 || !seen.insert(p.pid) {
            return;
        }
        out.push((depth, p));
        for c in procs.iter().filter(|c| c.parent_pid == p.pid && c.pid != p.pid) {
            walk(procs, c, depth + 1, out, seen);
        }
    }
    let pids: HashSet<i64> = d.processes.iter().map(|p| p.pid).collect();
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for p in d.processes.iter().filter(|p| p.parent_pid == 0 || p.parent_pid == p.pid || !pids.contains(&p.parent_pid)) {
        walk(&d.processes, p, 0, &mut out, &mut seen);
    }
    for p in &d.processes {
        if !seen.contains(&p.pid) {
            walk(&d.processes, p, 0, &mut out, &mut seen);
        }
    }
    out
}

fn verdict_color(level: &str) -> Color32 {
    match level {
        "normal" => GOOD,
        "suspicious" => WARN,
        _ => BAD,
    }
}

fn heading(ui: &mut egui::Ui, text: &str) {
    let inside_card: bool = ui.data(|d| d.get_temp(egui::Id::new("don_in_card")).unwrap_or(false));
    if inside_card {
        ui.label(RichText::new(text).size(13.5).color(fg()).strong());
        ui.add_space(4.0);
        return;
    }
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(egui::vec2(3.0, 15.0), Sense::hover());
        ui.painter().rect_filled(r, 1.5, ACCENT);
        ui.label(RichText::new(text).size(15.0).color(fg()).strong());
    });
    ui.add_space(4.0);
}

pub fn trunc_pub(s: &str, n: usize) -> String { trunc(s, n) }

fn trunc(s: &str, n: usize) -> String {
    if s.chars().count() > n {
        format!("{}\u{2026}", s.chars().take(n).collect::<String>())
    } else {
        s.to_string()
    }
}

fn non_empty(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() { None } else { Some(t.to_string()) }
}

fn kv(ui: &mut egui::Ui, k: &str, v: impl Into<String>) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(format!("{k:<18}")).monospace().color(muted()));
        ui.label(RichText::new(trunc(&v.into(), 44)).monospace().color(fg()));
    });
}

/// kv row with a copy button for the full (untruncated) value.
fn kv_copy(ui: &mut egui::Ui, k: &str, v: &str) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(format!("{k:<18}")).monospace().color(muted()));
        let n = (((ui.available_width() - 70.0) / 7.6) as usize).clamp(12, 64);
        ui.label(RichText::new(trunc(v, n)).monospace().color(fg()));
        if ui.small_button("copy").clicked() {
            ui.ctx().copy_text(v.to_string());
        }
    });
}

/// key/value row used by the PE Header panel: muted key, mono value (cyan if hex)
fn kv2(ui: &mut egui::Ui, k: &str, v: &str) {
    // Two fixed columns so values line up, sized so the longest label in the
    // panel ("Size of Uninitialized Data" shortened to "Uninitialized Data")
    // and a full timestamp both fit without clipping.
    ui.horizontal(|ui| {
        ui.label(RichText::new(format!("{:<20}", trunc(k, 20))).size(11.0).color(muted()));
        let col = if v.starts_with("0x") { ACCENT } else { fg() };
        wrap_mono(ui, &trunc(v, 26), 11.0, col).on_hover_text(v);
    });
}

fn table_header(ui: &mut egui::Ui, cols: &[&str]) {
    ui.horizontal(|ui| {
        for c in cols {
            ui.label(RichText::new(*c).monospace().color(ACCENT).strong());
        }
    });
    ui.separator();
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_rules();
        if self.rules_pending.is_some() { ctx.request_repaint_after(std::time::Duration::from_millis(250)); }
        if let Some(rx) = &self.ai_pending {
            if let Ok(r) = rx.try_recv() { self.ai_out = Some(r); self.ai_pending = None; }
        }
        if self.ai_pending.is_some() { ctx.request_repaint_after(std::time::Duration::from_millis(400)); }
        if let Some(rx) = &self.view_pending {
            if let Ok(r) = rx.try_recv() {
                if r.is_ok() {
                    let stem = self.analysis.as_ref().map(|a| a.file.clone()).unwrap_or_else(|| "don".into());
                    let stem = std::path::Path::new(&stem).file_stem().and_then(|x| x.to_str()).unwrap_or("don").to_string();
                    self.view_save_path = format!("{}-{}.txt", stem, self.view_cmd);
                }
                self.view_save_msg = None;
                self.view_out = Some(r);
                self.view_pending = None;
            }
        }
        if self.view_pending.is_some() { ctx.request_repaint_after(std::time::Duration::from_millis(400)); }
        if let Some(rx) = &self.unpack_pending {
            if let Ok(r) = rx.try_recv() { self.unpack_out = Some(r); self.unpack_pending = None; }
        }
        if self.unpack_pending.is_some() { ctx.request_repaint_after(std::time::Duration::from_millis(400)); }
        // drag-and-drop: analyze a dropped file
        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        if !dropped.is_empty() {
            if self.tab == Tab::Diff {
                for f in &dropped {
                    if let Some(p) = &f.path {
                        let path = p.display().to_string();
                        if self.cmp_a.is_none() {
                            self.cmp_a = Some(path);
                        } else {
                            self.cmp_b = Some(path);
                        }
                    }
                }
                self.diff_out = None;
            } else if let Some(f) = dropped.first() {
                if let Some(p) = &f.path {
                    self.start_analysis(p.clone());
                }
            }
        }
        // hover hint while dragging a file over the window
        let hovering = ctx.input(|i| !i.raw.hovered_files.is_empty());
        if hovering {
            egui::Area::new(egui::Id::new("drop_hint"))
                .order(egui::Order::Foreground)
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                .show(ctx, |ui| {
                    egui::Frame::default()
                        .fill(card_bg())
                        .stroke(Stroke::new(2.0_f32, ACCENT))
                        .corner_radius(12u8)
                        .inner_margin(egui::Margin::same(24))
                        .show(ui, |ui| {
                            ui.label(RichText::new("drop to analyze").color(ACCENT).size(18.0).strong());
                        });
                });
        }
        // collect finished analysis
        if let Some(rx) = &self.pending {
            // progress first, then the result: draining in one go keeps the window
            // showing the newest stage instead of one frame behind
            let mut finished: Option<Result<Analysis, String>> = None;
            while let Ok(msg) = rx.try_recv() {
                match msg {
                    Progress::Stage(label, d, t) => self.progress = Some((label, d, t)),
                    Progress::Done(r) => { finished = Some(r); break; }
                }
            }
            if let Some(res) = finished {
                match res {
                    Ok(a) => {
                        self.elf = None;
                        self.script = None;
                        self.archive = None;
                        self.archive_bytes = None;
                        self.analysis = Some(a);
                        self.hex_offset = 0;
                        self.hex_input.clear();
                        self.error = None;
                        // screenshot hooks: DON_RULES / DON_DIFF pre-fill and auto-run
                        if self.rules_out.is_none() && self.rules_pending.is_none() {
                            if self.tab != Tab::Rules { self.rules_path.clear(); }
                            if let Ok(p) = std::env::var("DON_RULES") {
                                self.rules_path = p;
                            }
                            self.start_rules();
                        }
                        // screenshot hook: sandbox tab auto-runs the emulator
                        if self.tab == Tab::Sandbox && self.emu_out.is_none() && self.emu_pending.is_none() {
                            self.start_emulation();
                        }
                        if self.tab == Tab::Diff && self.diff_out.is_none() {
                            if let Ok(p) = std::env::var("DON_DIFF") {
                                self.cmp_a = self.analysis.as_ref().map(|a| a.file.clone());
                                self.cmp_b = Some(p);
                            }
                        }
                    }
                    Err(e) => {
                        // not a PE: if it is a script / text file, show the static text scan instead of an error
                        let path = self.path_input.clone();
                        self.script_extra = Vec::new();
                        self.elf = None;
                        match std::fs::read(&path) {
                            Ok(b) if crate::elf_scan::is_elf(&b) => {
                                let view = elf_view(&b);
                                self.elf = Some((path, view.0, view.1));
                                self.script = None;
                                self.analysis = None;
                                self.rules_out = None;
                                self.error = None;
                            }
                            Ok(b) if crate::apk_scan::is_apk(&b) || crate::apk_scan::is_dex(&b) => {
                                let rep = crate::apk_scan::scan(&b);
                                let m = rules::match_rules(&crate::apk_scan::unpacked(&b), &rules::default_ruleset(), None).unwrap_or_default();
                                let cov = coverage_line(&rep, &crate::apk_scan::coverage(&b));
                                self.script = Some((path, rep, m, false, cov));
                                self.analysis = None;
                                self.rules_out = None;
                                self.error = None;
                            }
                            Ok(b) if crate::office_scan::is_office(&b) => {
                                let mut rep = crate::office_scan::scan(&b);
                                for (id, n) in crate::office_scan::mitre(&rep) {
                                    rep.findings.push(crate::script_scan::Finding { kind: "MITRE ATT&CK".into(), severity: "info".into(), layer: 0, value: id, note: n });
                                }
                                let m = rules::match_rules(&crate::java_scan::unpacked(&b), &rules::default_ruleset(), None).unwrap_or_default();
                                let cov = coverage_line(&rep, &crate::office_scan::coverage(&b, &rep));
                                self.script = Some((path, rep, m, false, cov));
                                self.analysis = None;
                                self.rules_out = None;
                                self.error = None;
                            }
                            Ok(b) if crate::java_scan::is_java(&b) => {
                                let j = crate::java_scan::scan(&b);
                                let mut findings = j.findings.clone();
                                for (id, n) in &j.mitre {
                                    findings.push(crate::script_scan::Finding { kind: "MITRE ATT&CK".into(), severity: "info".into(), layer: 0, value: id.clone(), note: n.clone() });
                                }
                                for (k, v) in &j.iocs {
                                    findings.push(crate::script_scan::Finding { kind: format!("IOC {k}"), severity: "info".into(), layer: 0, value: v.clone(), note: "string constant inside the archive".into() });
                                }
                                let rep = crate::script_scan::ScriptReport {
                                    file_kind: format!("{}: {} classes, {} entries, {} of {} names look-alike mangled{}", j.file_kind, j.classes, j.entries, j.mangled_names, j.total_names, if j.main_class.is_empty() { String::new() } else { format!(", Main-Class {}", j.main_class) }),
                                    layers: 0, score: j.score, findings,
                                };
                                let m = rules::match_rules(&crate::java_scan::unpacked(&b), &rules::default_ruleset(), None).unwrap_or_default();
                                let cov = java_coverage_line(&j);
                                self.script = Some((path, rep, m, false, cov));
                                self.analysis = None;
                                self.rules_out = None;
                                self.error = None;
                            }
                            Ok(b) if crate::script_scan::looks_like_script(&b) => {
                                let mut rep = crate::script_scan::scan(&b);
                                for (id, n) in crate::script_scan::mitre(&rep) {
                                    rep.findings.push(crate::script_scan::Finding { kind: "MITRE ATT&CK".into(), severity: "info".into(), layer: 0, value: id, note: n });
                                }
                                let m = rules::match_rules(&b, &rules::default_ruleset(), None).unwrap_or_default();
                                let cov = coverage_line(&rep, &crate::script_scan::coverage(b.len(), &rep));
                                self.script = Some((path, rep, m, false, cov));
                                self.analysis = None;
                                self.rules_out = None;
                                self.error = None;
                            }
                            _ => {
                                // any other non-PE (image, archive, disc image, unknown blob):
                                // show its triage as a report instead of a raw parse error
                                match std::fs::read(&path) {
                                    Ok(b) => {
                                        if let Some(ar) = crate::archive::scan_archive(&b, &path) {
                                            self.archive = Some((path.clone(), ar));
                                            self.archive_bytes = Some(b.clone());
                                            self.archive_sel = None;
                                            self.archive_detail = None;
                                        } else {
                                            self.archive = None;
                                            self.archive_bytes = None;
                                        }
                                        let t = crate::triage::triage_named(&b, &std::path::Path::new(&path).file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default());
                                        let rep = crate::triage::to_report(&t);
                                        self.script_extra = triage_extras(&t, &b);
                                        let m = rules::match_rules(&b, &rules::default_ruleset(), None).unwrap_or_default();
                                        self.script = Some((path, rep, m, true, String::new()));
                                        self.analysis = None;
                                        self.rules_out = None;
                                        self.error = None;
                                    }
                                    Err(_) => self.error = Some(e),
                                }
                            }
                        }
                    }
                }
                self.pending = None;
                self.progress = None;
                self.started_at = None;
            } else {
                // a slow repaint is enough: asking for one every frame burned a core
                // that the analysis thread needed
                ctx.request_repaint_after(std::time::Duration::from_millis(120));
            }
        }
        // keep live tabs fresh
        if matches!(self.tab, Tab::Live | Tab::Memory) && self.last_live_refresh.elapsed().as_secs() > 5 {
            self.refresh_live();
        }
        if matches!(self.tab, Tab::Live | Tab::Memory) {
            ctx.request_repaint_after(std::time::Duration::from_secs(5));
        }

        egui::TopBottomPanel::top("top")
            .frame(egui::Frame::default().fill(panel()).inner_margin(egui::Margin::symmetric(12, 6)))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    // left: wordmark + version badge
                    ui.add(egui::Image::new(&self.icon).fit_to_exact_size(egui::vec2(26.0, 26.0)));
                    ui.label(RichText::new("Don").size(17.0).color(fg()).strong());
                    chip(ui, "v1", muted());

                    // center: current file (editable path) in monospace
                    let avail = ui.available_width();
                    let pill_long = avail >= 1500.0;
                    let pill_w = if self.analysis.is_some() { if pill_long { 258.0 } else { 118.0 } } else { 0.0 };
                    let right_w = if self.analysis.is_some() { 940.0 + pill_w } else if self.script.is_some() || self.elf.is_some() { 720.0 } else { 130.0 };
                    let field_w = (avail - right_w - 20.0).max(120.0);
                    ui.allocate_ui_with_layout(
                        egui::vec2(field_w, ui.available_height()),
                        egui::Layout::centered_and_justified(egui::Direction::LeftToRight),
                        |ui| {
                            if self.analysis.is_some() {
                                // mockup: centered basename of the loaded file
                                let base = PathBuf::from(&self.path_input)
                                    .file_name()
                                    .map(|s| s.to_string_lossy().to_string())
                                    .unwrap_or_else(|| self.path_input.clone());
                                wrap_mono(ui, &trunc(&base, ((field_w - 24.0) / 12.0).clamp(6.0, 40.0) as usize), 13.0, fg()).on_hover_text(self.path_input.clone());
                            } else {
                                let mut path = self.path_input.clone();
                                let edit = egui::TextEdit::singleline(&mut path)
                                    .desired_width(field_w - 10.0)
                                    .hint_text("open a PE file\u{2026}")
                                    .font(egui::TextStyle::Monospace)
                                    .frame(false);
                                let r = ui.add(edit);
                                if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                                    self.start_analysis(PathBuf::from(&path));
                                }
                                self.path_input = path;
                            }
                        },
                    );

                    // right: risk pill + export + open button
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.add_space(20.0);
                        if let Some(a) = &self.analysis {
                            let txt = if pill_long { verdict_badge(a) } else { verdict_badge_short(a) };
                            // an opaque verdict is a finding, not a failure: his drawing
                            // shows PROTECTED in amber and that reads correctly - the file
                            // is protected, nothing has been proven about it either way
                            let col = if a.verdict.opaque { WARN } else { verdict_color(a.verdict.level) };
                            pill_outlined(ui, &txt, col);
                            ui.add_space(10.0);
                        }
                        let open = egui::Button::new(RichText::new("Open File").color(ACCENT).strong())
                            .fill(Color32::TRANSPARENT)
                            .stroke(Stroke::new(1.2_f32, ACCENT));
                        if ui.add(open).clicked() {
                            if let Some(p) = rfd::FileDialog::new()
                                .add_filter("PE files", &["exe", "dll", "sys", "scr", "ocx"])
                                .add_filter("Scripts / text", &["hta", "vbs", "vbe", "js", "jse", "ps1", "bat", "cmd", "html", "htm", "wsf", "malz", "jar", "class", "war", "apk", "dex", "zip", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptm", "rtf"])
                                .add_filter("all", &["*"])
                                .pick_file()
                            {
                                self.start_analysis(p);
                            }
                        }
                        {
                            let recent = self.recent.clone();
                            let mut chosen: Option<String> = None;
                            ui.menu_button(RichText::new("Recent").color(fg()), |ui| {
                                if recent.is_empty() { ui.label(RichText::new("no files opened yet").color(muted())); }
                                for r in &recent {
                                    let name = PathBuf::from(r).file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| r.clone());
                                    if ui.button(name).on_hover_text(r.as_str()).clicked() { chosen = Some(r.clone()); ui.close_menu(); }
                                }
                            });
                            if let Some(p) = chosen { self.start_analysis(PathBuf::from(p)); }
                        }
                        {
                            let b = egui::Button::new(RichText::new("Folder").color(fg())).fill(Color32::TRANSPARENT).stroke(Stroke::new(1.0_f32, muted()));
                            if ui.add(b).on_hover_text("triage every file in a folder: one table row per file, nothing is run").clicked() {
                                if let Some(dir) = rfd::FileDialog::new().set_title("choose a folder to triage").pick_folder() {
                                    self.triage_title = "Batch triage".into(); crate::triage::RECURSIVE.store(self.batch_rec, std::sync::atomic::Ordering::Relaxed); self.triage_text = Some(crate::triage::batch_min(&dir, self.batch_min)); self.batch_dir = Some(dir.clone());
                                }
                            }
                        }
                        if self.analysis.is_some() || self.script.is_some() || self.elf.is_some() {
                            {
                                let b = egui::Button::new(RichText::new("Triage").color(ACCENT)).fill(Color32::TRANSPARENT).stroke(Stroke::new(1.0_f32, ACCENT));
                                if ui.add(b).on_hover_text("one-screen summary: type, verdict, top reasons, next commands").clicked() {
                                    let src = PathBuf::from(&self.path_input);
                                    let name = src.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
                                    self.triage_title = "Triage".into();
                                    self.triage_text = Some(match std::fs::read(&src) { Ok(b) => crate::triage::triage_named(&b, &name).replace("don FILE", &format!("don {name}")), Err(e) => format!("cannot read {}: {e}", src.display()) });
                                }
                            }
                            {
                                // Secondary exports share one menu so the bar still fits a 1180 px window.
                                if self.has_src_cache.0 != self.path_input {
                                    let v = std::fs::read(PathBuf::from(&self.path_input)).ok().map(|b| crate::triage::source_text(&b).is_some()).unwrap_or(false);
                                    self.has_src_cache = (self.path_input.clone(), v);
                                }
                                let has_src = self.has_src_cache.1;
                                let mut pick: Option<&'static str> = None;
                                ui.menu_button(RichText::new("Export\u{2026}").color(fg()), |ui| {
                                    if ui.button("Case folder (IOC, STIX, YARA, report)").on_hover_text("save a case folder: IOC, STIX, YARA, summary, report.html and recovered source (the sample itself is not copied)").clicked() { pick = Some("case"); ui.close_menu(); }
                                    if ui.button("YARA rule").on_hover_text("generate a YARA rule from the file's static strings (review before use)").clicked() { pick = Some("yar"); ui.close_menu(); }
                                    if ui.button("STIX 2.1 bundle").on_hover_text("save indicators (hashes, URLs, IPs, domains) as a STIX 2.1 bundle").clicked() { pick = Some("stix.json"); ui.close_menu(); }
                                    if ui.button("IOC JSON").on_hover_text("save indicators as plain JSON").clicked() { pick = Some("ioc.json"); ui.close_menu(); }
                                    if has_src && ui.button("Recovered source").on_hover_text("recovered source: Java decompile, Python bytecode or .NET IL, in a window").clicked() { pick = Some("source"); ui.close_menu(); }
                                });
                                if let Some(k) = pick {
                                    let src = PathBuf::from(&self.path_input);
                                    if k == "source" {
                                        if let Ok(b) = std::fs::read(&src) {
                                            if let Some((title, text)) = crate::triage::source_text(&b) { self.triage_title = title.into(); self.triage_text = Some(text); }
                                        }
                                    } else if k == "case" {
                                        let stem = src.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "don".into());
                                        if let Some(dir) = rfd::FileDialog::new().set_title("choose a parent folder for the case").pick_folder() {
                                            let out = dir.join(format!("{stem}-case"));
                                            self.report_msg = Some(match std::fs::read(&src) {
                                                Ok(bytes) => match crate::export::case(&bytes, &out, &stem) {
                                                    Ok(mut w) => {
                                                        if let Some(Ok(dd)) = &self.diff_out {
                                                            if crate::casereport::write_comparison(&out, dd).is_ok() { w.push("comparison.md".into()); }
                                                        }
                                                        format!("case folder written: {} ({} files)", out.display(), w.len())
                                                    }
                                                    Err(e) => format!("case export failed: {e}"),
                                                },
                                                Err(e) => format!("cannot read {}: {e}", src.display()),
                                            });
                                        }
                                    } else {
                                        let stem = src.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "don".into());
                                        if let Some(out) = rfd::FileDialog::new().set_file_name(format!("{stem}.{k}")).save_file() {
                                            self.report_msg = Some(match std::fs::read(&src) {
                                                Ok(bytes) => {
                                                    let body = match k {
                                                        "yar" => crate::export::yara(&bytes),
                                                        "stix.json" => serde_json::to_string_pretty(&crate::export::stix(&crate::export::collect(&bytes))).unwrap_or_default(),
                                                        _ => serde_json::to_string_pretty(&crate::export::collect(&bytes)).unwrap_or_default(),
                                                    };
                                                    match std::fs::write(&out, body) { Ok(()) => format!("wrote {}", out.display()), Err(e) => format!("export failed: {e}") }
                                                }
                                                Err(e) => format!("export failed: {e}"),
                                            });
                                        }
                                    }
                                }
                            }
                        }
                        if let Some(a) = &self.analysis {
                            let exp = egui::Button::new(RichText::new("Export report").color(fg()))
                                .fill(Color32::TRANSPARENT)
                                .stroke(Stroke::new(1.0_f32, muted()));
                            if ui.add(exp).on_hover_text("save a self-contained HTML, Markdown or JSON report").clicked() {
                                let stem = std::path::Path::new(&a.file)
                                    .file_stem().map(|s| s.to_string_lossy().into_owned())
                                    .unwrap_or_else(|| "don".into());
                                if let Some(out) = rfd::FileDialog::new()
                                    .set_file_name(format!("{stem}-report.html"))
                                    .add_filter("HTML report", &["html"])
                                    .add_filter("Markdown report", &["md"])
                                    .add_filter("JSON report", &["json"])
                                    .save_file()
                                {
                                    let rule_sec = report::scan_bundled(&a.parsed.bytes);
                                    let d = report::ReportData {
                                        path: &a.file, p: &a.parsed, hashes: &a.hashes, verdict: &a.verdict,
                                        compiler: &a.detections, packers: &a.packers, net_imports: &a.net_imports,
                                        iocs: &a.iocs, endpoints: &a.endpoints, mitre: &a.mitre, score: &a.score,
                                        api_hits_checked: a.api_hits.len(), strings_examined: a.strings_all.len(), strings_floor: 5,
                                        stack_strings: &a.stack_strings, stack_functions: a.stack_functions, previews: &a.previews, api_sites: &a.api_sites,
                                        rules: Some(&rule_sec),
                                    };
                                    let is_md = out.extension().map(|e| e == "md").unwrap_or(false);
                                    let dynr = match &self.dyn_out { Some(Ok(x)) if config::load().mode() != "static" => Some(x.clone()), _ => None };
                                    let vtr = match &self.vt_out { Some(Ok(r)) => Some(r.clone()), _ => None };
                                    let rr = crate::ransom::analyze(&a.parsed, &a.strings_all);
                                    let body = if is_md { let t = report::markdown(&d); let t = dynr.as_ref().map(|x| crate::cape_client::append_markdown(&t, x)).unwrap_or(t); crate::die_js::append_markdown(&crate::profile::append_markdown(&t, &a.profile, &rr, vtr.as_ref()), &a.die_db) } else if out.extension().map(|e| e == "json").unwrap_or(false) { let t = report::json(&d); let t = dynr.as_ref().map(|x| crate::cape_client::merge_json(&t, x)).unwrap_or(t); crate::die_js::merge_json(&crate::profile::merge_json(&t, &a.profile, &rr, vtr.as_ref()), &a.die_db) } else { let t = report::html(&d); let t = dynr.as_ref().map(|x| crate::cape_client::append_html(&t, x)).unwrap_or(t); crate::die_js::append_html(&crate::profile::append_html(&t, &a.profile, &rr, vtr.as_ref()), &a.die_db) };
                                    let body = match &self.diff_out {
                                        Some(Ok(dd)) if is_md => report::append_comparison_md(&body, dd),
                                        Some(Ok(dd)) if out.extension().map(|e| e == "json").unwrap_or(false) => report::merge_comparison_json(&body, dd),
                                        Some(Ok(dd)) => report::append_comparison_html(&body, dd),
                                        _ => body,
                                    };
                                    self.report_msg = Some(match std::fs::write(&out, body) {
                                        Ok(()) => format!("wrote {}", out.display()),
                                        Err(e) => format!("export failed: {e}"),
                                    });
                                }
                            }
                            let s = a.score.score;
                            let (label, col) = if s > 50 { ("HIGH RISK", BAD) } else if s > 20 { ("ELEVATED", WARN) } else { ("LOW RISK", GOOD) };
                            pill_outlined(ui, &format!("\u{26a0} API capability: {label}  {s}/100"), col);
                            // second, separate signal: bundled rules (strings/imports). Shown next to the API score so they cannot disagree silently.
                            if let Some(Ok((m, _))) = &self.rules_out {
                                let kg = crate::knowngood::load();
                                let (w, l, skipped) = crate::knowngood::filtered_rule_verdict(m, &crate::knowngood::ignored_rules(&kg));
                                let c2 = if w >= 60 { BAD } else if w >= 30 { WARN } else { GOOD };
                                ui.add_space(10.0);
                                let note = if skipped.is_empty() { String::new() } else { format!("  ({} ignored)", skipped.len()) };
                                pill_outlined(ui, &format!("rules: {l}  {w}/100{note}"), c2);
                                if let Some(an) = &self.analysis {
                                    if let Some(e) = crate::knowngood::file_entry(&kg, &an.hashes.sha256) {
                                        ui.add_space(10.0);
                                        let _ = e; pill_outlined(ui, "known-good", GOOD);
                                    }
                                }
                            }
                            if let Some(Ok(v)) = &self.vt_out {
                                if v.found {
                                    ui.add_space(10.0);
                                    let c = if v.malicious >= 10 { BAD } else if v.malicious > 0 { WARN } else { GOOD };
                                    pill_outlined(ui, &format!("VT {}/{}", v.malicious, v.total), c);
                                }
                            }
                            if let Some(m) = &self.report_msg {
                                ui.label(RichText::new(trunc(m, 48)).size(11.0).color(muted()));
                            }
                        }
                    });
                });
            });

        // keyboard: Ctrl+K quick jump, Ctrl+Left/Right previous/next tab
        let (k_open, k_prev, k_next, k_esc) = ctx.input(|i| (
            i.modifiers.command && i.key_pressed(egui::Key::K),
            i.modifiers.command && i.key_pressed(egui::Key::ArrowLeft),
            i.modifiers.command && i.key_pressed(egui::Key::ArrowRight),
            i.key_pressed(egui::Key::Escape),
        ));
        if k_open { self.palette_open = !self.palette_open; self.palette_q.clear(); }
        if k_esc { self.palette_open = false; }
        // Ctrl+O: open a file without hunting for the button
        if ctx.input(|i| i.modifiers.command && i.key_pressed(egui::Key::O)) {
            if let Some(p) = rfd::FileDialog::new().set_title("open a file").pick_file() {
                self.start_analysis(p);
            }
        }
        let order = all_tabs();
        let cur_i = order.iter().position(|t| *t == self.tab).unwrap_or(0);
        let mut goto: Option<Tab> = None;
        if k_prev { goto = Some(order[(cur_i + order.len() - 1) % order.len()]); }
        if k_next { goto = Some(order[(cur_i + 1) % order.len()]); }

        // left rail, two fixed columns: the nine sections by name, then every
        // page of the open one. Nothing wraps, nothing is icon-only.
        let gsel = group_of(self.tab);
        egui::SidePanel::left("sections")
            .exact_width(152.0)
            .resizable(false)
            .frame(egui::Frame::default().fill(pick((0x08, 0x0d, 0x14), (0xec, 0xf0, 0xf5))).inner_margin(egui::Margin { left: 8, right: 6, top: 14, bottom: 10 }))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.add(egui::Image::new(&self.icon).fit_to_exact_size(egui::vec2(22.0, 22.0)));
                    ui.add_space(1.0);
                    ui.label(RichText::new("Don").size(15.0).color(fg()).strong());
                    ui.add_space(1.0);
                    chip(ui, "v1", muted());
                });
                ui.add_space(12.0);
                for (gi, (name, ts)) in GROUPS.iter().enumerate() {
                    let sel = gi == gsel;
                    let (r, resp) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 32.0), Sense::click());
                    if sel {
                        ui.painter().rect_filled(r, 7.0, FOCUS.gamma_multiply(0.45));
                        ui.painter().rect_filled(egui::Rect::from_min_size(egui::pos2(r.left(), r.top() + 6.0), egui::vec2(2.0, 20.0)), 1.0, FOCUS);
                    } else if resp.hovered() {
                        ui.painter().rect_filled(r, 7.0, border().gamma_multiply(0.35));
                    }
                    let tile = egui::Rect::from_min_size(egui::pos2(r.left() + 10.0, r.center().y - 9.0), egui::vec2(18.0, 18.0));
                    ui.painter().rect_filled(tile, 5.0, if sel { FOCUS } else { border() });
                    let initial = name.chars().next().unwrap_or('?').to_string();
                    ui.painter().text(tile.center(), egui::Align2::CENTER_CENTER, initial, egui::FontId::proportional(10.5), if sel { bg() } else { fg() });
                    ui.painter().text(egui::pos2(tile.right() + 9.0, r.center().y), egui::Align2::LEFT_CENTER, *name, egui::FontId::proportional(12.5), if sel { fg() } else { pick((0xae, 0xb8, 0xc2), (0x3a, 0x44, 0x50)) });
                    if resp.on_hover_text(ts[0].purpose()).clicked() && !sel { goto = Some(ts[0]); }
                    ui.add_space(2.0);
                }
            });
        egui::SidePanel::left("pages")
            .exact_width(148.0)
            .resizable(false)
            .frame(egui::Frame::default().fill(panel()).inner_margin(egui::Margin { left: 8, right: 6, top: 14, bottom: 10 }))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(GROUPS[gsel].0).size(13.5).color(fg()).strong());
                    ui.add_space(2.0);
                    chip(ui, &format!("{}", GROUPS[gsel].1.len()), muted());
                });
                ui.label(RichText::new("every page of this group").size(9.0).color(muted()));
                ui.add_space(10.0);
                for t in GROUPS[gsel].1 {
                    let sel = self.tab == *t;
                    let b = egui::Button::new(if sel { RichText::new(t.label()).color(ACCENT).strong().size(12.0) } else { RichText::new(t.label()).color(fg()).size(12.0) })
                        .fill(if sel { ACCENT.gamma_multiply(0.12) } else { Color32::TRANSPARENT })
                        .stroke(Stroke::NONE)
                        .corner_radius(7u8)
                        .min_size(egui::vec2(ui.available_width(), 25.0));
                    if ui.add(b).on_hover_text(t.purpose()).clicked() && !sel { goto = Some(*t); }
                }
                ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
                    ui.add_space(2.0);
                    if ui.add(egui::Button::new(RichText::new("Ctrl+K  jump to anything").size(10.0).color(muted())).fill(Color32::TRANSPARENT).stroke(Stroke::new(1.0_f32, border()))).clicked() {
                        self.palette_open = true; self.palette_q.clear();
                    }
                });
            });
        if let Some(t) = goto {
            self.tab = t;
            if matches!(t, Tab::Live | Tab::Memory) { self.refresh_live(); }
        }

        egui::TopBottomPanel::bottom("statusbar")
            .exact_height(22.0)
            .frame(egui::Frame::default().fill(panel()).inner_margin(egui::Margin::symmetric(12, 3)))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let st = match &self.analysis { Some(a) => format!("{}  |  {} bytes  |  {}", a.file, a.parsed.headers.file_size, a.parsed.headers.machine), None => match &self.script { Some((p, r, _, _, _)) => format!("{p}  |  {}", r.file_kind), None => match &self.elf { Some((p, _, _)) => p.clone(), None => "no file loaded".to_string() } } };
                    ui.label(RichText::new(trunc(&st, 110)).size(10.5).color(muted()));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(RichText::new("static analysis only: the file is never executed").size(10.5).color(muted()));
                    });
                });
            });

        if self.archive.is_some() {
            let mut open = true;
            let Some((aname, arep)) = self.archive.clone() else { return; };
            egui::Window::new("Archive scan")
                .open(&mut open)
                .anchor(egui::Align2::CENTER_TOP, egui::vec2(0.0, 60.0))
                .default_width(900.0)
                .max_width(1180.0)
                .frame(egui::Frame::default().fill(card_bg()).stroke(Stroke::new(1.5_f32, ACCENT)).corner_radius(10u8).inner_margin(egui::Margin::same(12)))
                .show(ctx, |ui| {
                    ui.set_max_width(1140.0);
                    ui.label(RichText::new(format!("{aname}: {} entries scanned, extracted and scanned in memory only - nothing executed, nothing written to disk", arep.entries_scanned)).color(fg()));
                    let arc_lines = archive_coverage_lines(&arep, self.archive_bytes.as_ref().map(|b| b.len()).unwrap_or(0));
                    wrap_mono(ui, &arc_lines.0, 11.5, muted());
                    wrap_mono(ui, &arc_lines.1, 11.5, muted());
                    let wc = if arep.worst.starts_with("HIGH") { BAD } else if arep.worst.starts_with("SUSPICIOUS") { WARN } else { GOOD };
                    chip(ui, &format!("overall: {}", arep.worst), wc);
                    if !arep.findings.is_empty() {
                        ui.label(RichText::new("findings:").strong().color(fg()));
                        for f in arep.findings.iter().take(12) {
                            ui.label(RichText::new(format!("  ! {f}")).size(11.5).color(muted()));
                        }
                    }
                    ui.separator();
                    ui.label(RichText::new("click a file to see its full analysis:").color(muted()).size(11.5));
                    let mut clicked: Option<String> = None;
                    egui::ScrollArea::vertical().max_height(260.0).show(ui, |ui| {
                        egui::Grid::new("arc-grid").num_columns(4).striped(true).show(ui, |ui| {
                            fn rows(ui: &mut egui::Ui, es: &[crate::archive::ArchiveEntry], depth: usize, clicked: &mut Option<String>, sel: &Option<String>) {
                                for e in es {
                                    let name = format!("{}{}", "  ".repeat(depth), e.path.rsplit(['!','/']).next().unwrap_or(&e.path));
                                    let selected = sel.as_deref() == Some(e.path.as_str());
                                    if ui.selectable_label(selected, RichText::new(name).color(if selected { ACCENT } else { fg() })).clicked() {
                                        *clicked = Some(e.path.clone());
                                    }
                                    wrap_mono(ui, &format!("{}", e.size), 11.5, muted());
                                    ui.label(RichText::new(e.true_type.chars().take(30).collect::<String>()).size(11.5).color(fg()));
                                    let vc = if e.verdict.to_ascii_lowercase().starts_with("high") { BAD } else if e.verdict.to_ascii_lowercase().starts_with("suspicious") { WARN } else if e.verdict.to_ascii_lowercase().starts_with("clean") { GOOD } else { muted() };
                                    ui.label(RichText::new(e.verdict.chars().take(38).collect::<String>()).size(11.5).color(vc));
                                    ui.end_row();
                                    for f in &e.flags {
                                        ui.label("");
                                        ui.label("");
                                        ui.label(RichText::new(format!("! {}", f.chars().take(60).collect::<String>())).size(10.5).color(WARN)).on_hover_text(f);
                                        ui.label("");
                                        ui.end_row();
                                    }
                                    if let Some(c) = &e.children {
                                        rows(ui, &c.entries, depth + 1, clicked, sel);
                                    }
                                }
                            }
                            rows(ui, &arep.entries, 0, &mut clicked, &self.archive_sel);
                        });
                    });
                    if let Some(p) = clicked {
                        self.archive_sel = Some(p.clone());
                        if let Some(b) = &self.archive_bytes {
                            match crate::archive::entry_bytes(b, &p) {
                                Some(eb) => {
                                    let t = crate::triage::triage_named(&eb, &p);
                                    self.archive_detail = Some((p, t));
                                }
                                None => self.archive_detail = Some((p, "could not re-extract this entry".into())),
                            }
                        }
                    }
                    if let Some((dp, dt)) = &self.archive_detail {
                        ui.separator();
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(format!("analysis: {dp}")).strong().color(fg()));
                            if ui.button("Copy").clicked() { ui.ctx().copy_text(dt.clone()); }
                        });
                        egui::ScrollArea::vertical().max_height(300.0).show(ui, |ui| {
                            wrap_mono(ui, &dt, 11.5, fg());
                        });
                    }
                    ui.label(RichText::new("static analysis only: the archive and everything in it was never run").size(10.5).color(muted()));
                });
            if !open {
                self.archive = None;
                self.archive_bytes = None;
                self.archive_detail = None;
                self.archive_sel = None;
            }
        }

        if self.triage_text.is_some() {
            let mut open = true;
            let mut rerun_batch = false;
            let txt = { let t = self.triage_text.clone().unwrap_or_default(); if self.triage_explain && self.triage_title == "Triage" { crate::triage::explain(&t) } else { t } };
            // The report is monospaced lines; a narrow window wraps every line
            // mid-word, so the dialog takes most of the screen width.
            let win_w = (ctx.screen_rect().width() * 0.78).clamp(720.0, 1180.0);
            let win_h = (ctx.screen_rect().height() * 0.72).clamp(320.0, 660.0);
            egui::Window::new(self.triage_title.clone())
                .open(&mut open)
                .anchor(egui::Align2::CENTER_TOP, egui::vec2(0.0, 60.0))
                .default_width(if self.triage_title == "Batch triage" { win_w.max(960.0) } else { win_w })
                .min_width(if self.triage_title == "Batch triage" { win_w.max(960.0) } else { win_w })
                .max_width((ctx.screen_rect().width() - 60.0).max(720.0))
                .resizable(true)
                .frame(egui::Frame::default().fill(card_bg()).stroke(Stroke::new(1.5_f32, ACCENT)).corner_radius(10u8).inner_margin(egui::Margin::same(12)))
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        if ui.button("Copy").on_hover_text("copy the summary text").clicked() { ui.ctx().copy_text(txt.clone()); }
                        if ui.button("Save...").on_hover_text("save the summary as a .txt file").clicked() {
                            if let Some(out) = rfd::FileDialog::new().set_file_name("don-output.txt").add_filter("text", &["txt"]).save_file() {
                                let _ = std::fs::write(&out, &txt);
                            }
                        }
                        if self.triage_title == "Triage" {
                            boxed_checkbox(ui, &mut self.triage_explain, "explain").on_hover_text("add a plain-language meaning line under each known reason");
                            if ui.button("Save JSON...").on_hover_text("save this summary as a .json file (same as triage --json; includes meanings when explain is on)").clicked() {
                                if let Some(out) = rfd::FileDialog::new().set_file_name("don-triage.json").add_filter("json", &["json"]).save_file() {
                                    let raw = self.triage_text.clone().unwrap_or_default();
                                    let _ = std::fs::write(&out, crate::triage::triage_json(&raw, self.triage_explain));
                                }
                            }
                            if ui.button("Save Markdown...").on_hover_text("save this summary as a .md report (field table, reasons, next steps; with meanings when explain is on)").clicked() {
                                if let Some(out) = rfd::FileDialog::new().set_file_name("don-triage.md").add_filter("markdown", &["md"]).save_file() {
                                    let raw = self.triage_text.clone().unwrap_or_default();
                                    let body = if self.triage_explain { crate::triage::explain(&raw) } else { raw };
                                    let _ = std::fs::write(&out, crate::triage::triage_md(&body, self.triage_explain));
                                }
                            }
                        }
                    });
                    if self.triage_title == "Batch triage" {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("folder").color(muted()).size(12.0));
                            ui.add(egui::TextEdit::singleline(&mut self.batch_path_input).desired_width(360.0).hint_text("path to a folder of samples"));
                            if ui.button("Triage").on_hover_text("triage every file in this folder: one row per file, nothing is run").clicked() {
                                let d = PathBuf::from(self.batch_path_input.trim());
                                if d.is_dir() {
                                    crate::triage::RECURSIVE.store(self.batch_rec, std::sync::atomic::Ordering::Relaxed);
                                    self.triage_text = Some(crate::triage::batch_min(&d, self.batch_min));
                                    self.batch_dir = Some(d);
                                    self.batch_iocs = None;
                                }
                            }
                            if ui.button("Pick...").clicked() {
                                if let Some(p) = rfd::FileDialog::new().set_title("choose a folder to triage").pick_folder() {
                                    self.batch_path_input = p.display().to_string();
                                }
                            }
                            boxed_checkbox(ui, &mut self.batch_rec, "include sub-folders").on_hover_text("also triage files inside sub-folders (depth 8, at most 5000 files)").changed().then(|| rerun_batch = true);
                            ui.label(RichText::new("min score").color(muted()).size(12.0));
                            if ui.add(egui::DragValue::new(&mut self.batch_min).range(0..=100).speed(1)).on_hover_text("show only files whose score is at least this value").changed() { rerun_batch = true; }
                        });
                        if let Some(dir) = self.batch_dir.clone() {
                            ui.horizontal(|ui| {
                                if ui.button("Save CSV...").on_hover_text("save this table as a .csv file (file, type, verdict, score, sha256) for Excel").clicked() {
                                    if let Some(out) = rfd::FileDialog::new().set_file_name("don-batch.csv").add_filter("csv", &["csv"]).save_file() {
                                        let _ = std::fs::write(&out, crate::triage::batch_csv_min(&dir, self.batch_min));
                                    }
                                }
                                if ui.button("Save Markdown...").on_hover_text("save this table as a .md report (one row per file: name, type, verdict, score, sha256)").clicked() {
                                    if let Some(out) = rfd::FileDialog::new().set_file_name("don-batch.md").add_filter("markdown", &["md"]).save_file() {
                                        let _ = std::fs::write(&out, crate::triage::batch_md(&dir, self.batch_min));
                                    }
                                }
                                if ui.button("Collect indicators").on_hover_text("read every file in the folder and roll up its URLs, IPs, domains and emails, deduplicated with the number of files each appears in").clicked() {
                                    self.batch_iocs = Some(crate::export::folder_iocs(&dir).unwrap_or_default());
                                }
                            });
                            let ioc = self.batch_iocs.as_ref().map(|f| {
                                let mut lines: Vec<String> = Vec::new();
                                for (kind, list) in [("url", &f.urls), ("ipv4", &f.ips), ("domain", &f.domains), ("email", &f.emails)] {
                                    for (v, n) in list.iter().take(3) {
                                        lines.push(format!("{kind}  {v}  [{n}]"));
                                    }
                                }
                                (
                                    format!("folder indicators: {} url(s), {} ipv4, {} domain(s), {} email(s) across {} file(s)", f.urls.len(), f.ips.len(), f.domains.len(), f.emails.len(), f.files.len()),
                                    lines,
                                    crate::export::folder_iocs_csv(f),
                                    crate::export::folder_iocs_json(f),
                                )
                            });
                            if let Some((summary, lines, csv, json)) = ioc {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(summary).color(muted()).size(12.0));
                                    if ui.button("Save IOC CSV...").on_hover_text("kind,value,files - one row per indicator").clicked() {
                                        if let Some(out) = rfd::FileDialog::new().set_file_name("don-iocs.csv").add_filter("csv", &["csv"]).save_file() {
                                            let _ = std::fs::write(&out, &csv);
                                        }
                                    }
                                    if ui.button("Save IOC JSON...").on_hover_text("the full set, with every file's own record").clicked() {
                                        if let Some(out) = rfd::FileDialog::new().set_file_name("don-iocs.json").add_filter("json", &["json"]).save_file() {
                                            let _ = std::fs::write(&out, &json);
                                        }
                                    }
                                });
                                for l in lines {
                                    ui.label(RichText::new(l).size(11.5));
                                }
                            }
                        }
                    }
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("filter").color(muted()).size(12.0));
                        ui.add(egui::TextEdit::singleline(&mut self.triage_filter).desired_width(240.0).hint_text("show only lines containing..."));
                    });
                    let shown: String = if self.triage_filter.trim().is_empty() {
                        txt.clone()
                    } else {
                        crate::triage::filter_lines(&txt, &self.triage_filter)
                    };
                    // wrap_mono wraps to the card width kept in a temp value; inside
                    // this dialog the text should use the dialog's width instead.
                    let prev_cw = ui.data(|d| d.get_temp::<f32>(egui::Id::new("don_card_w")));
                    ui.data_mut(|d| d.insert_temp(egui::Id::new("don_card_w"), win_w - 44.0));
                    egui::ScrollArea::vertical().max_height(win_h).show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        if shown.lines().count() <= 200 {
                            ui.spacing_mut().item_spacing.y = 1.0;
                            for l in shown.lines() {
                                let c = triage_line_color(l).unwrap_or_else(fg);
                                wrap_mono(ui, &if l.is_empty() { " " } else { l }, 12.5, c);
                            }
                        } else {
                            wrap_mono(ui, &shown, 12.5, fg());
                        }
                    });
                    match prev_cw {
                        Some(p) => ui.data_mut(|d| d.insert_temp(egui::Id::new("don_card_w"), p)),
                        None => ui.data_mut(|d| d.remove::<f32>(egui::Id::new("don_card_w"))),
                    }
                });
            if rerun_batch { if let Some(dir) = self.batch_dir.clone() { crate::triage::RECURSIVE.store(self.batch_rec, std::sync::atomic::Ordering::Relaxed); self.triage_text = Some(crate::triage::batch_min(&dir, self.batch_min)); } }
            if !open { self.triage_text = None; self.triage_filter.clear(); }
        }
        if self.palette_open {
            egui::Window::new("jump to")
                .title_bar(false)
                .anchor(egui::Align2::CENTER_TOP, egui::vec2(0.0, 80.0))
                .fixed_size(egui::vec2(430.0, 390.0))
                .frame(egui::Frame::default().fill(card_bg()).stroke(Stroke::new(1.5_f32, ACCENT)).corner_radius(10u8).inner_margin(egui::Margin::same(10)))
                .show(ctx, |ui| {
                    let r = ui.add(egui::TextEdit::singleline(&mut self.palette_q).hint_text("type a tab name, Enter to go").desired_width(f32::INFINITY));
                    r.request_focus();
                    let q = self.palette_q.to_lowercase();
                    let hits: Vec<Tab> = all_tabs().into_iter().filter(|t| q.is_empty() || t.label().to_lowercase().contains(&q)).collect();
                    let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
                    let mut pick: Option<Tab> = if enter { hits.first().copied() } else { None };
                    egui::ScrollArea::vertical().max_height(210.0).show(ui, |ui| {
                        for t in &hits {
                            let txt = format!("{}  ({})", t.label(), GROUPS[group_of(*t)].0);
                            if ui.selectable_label(false, txt).on_hover_text(t.purpose()).clicked() { pick = Some(*t); }
                        }
                    });
                    let mut act: Option<u8> = None;
                    let shown: Vec<(&str, u8)> = [("open a file", 0u8), ("triage the loaded file", 1), ("settings", 2)]
                        .into_iter()
                        .filter(|(l, _)| q.is_empty() || l.to_lowercase().contains(&q))
                        .collect();
                    if !shown.is_empty() {
                        ui.add_space(6.0);
                        ui.label(RichText::new("ACTIONS").size(10.0).color(muted()).strong());
                        for (l, k) in shown {
                            if ui.selectable_label(false, l).clicked() { act = Some(k); }
                        }
                    }
                    if let Some(k) = act {
                        self.palette_open = false;
                        match k {
                            0 => {
                                if let Some(p) = rfd::FileDialog::new().set_title("open a file").pick_file() { self.start_analysis(p); }
                            }
                            1 => {
                                let src = std::path::PathBuf::from(&self.path_input);
                                let name = src.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
                                self.triage_title = "Triage".into();
                                self.triage_text = Some(match std::fs::read(&src) {
                                    Ok(b) => crate::triage::triage_named(&b, &name).replace("don FILE", &format!("don {name}")),
                                    Err(e) => format!("cannot read {}: {e}", src.display()),
                                });
                            }
                            _ => { self.tab = Tab::Settings; }
                        }
                    }
                    if let Some(t) = pick {
                        self.tab = t;
                        self.palette_open = false;
                        if matches!(t, Tab::Live | Tab::Memory) { self.refresh_live(); }
                    }
                });
        }

        egui::CentralPanel::default()
            // right gutter keeps the scroll bar off the last card's text
            .frame(egui::Frame::default().fill(bg()).inner_margin(egui::Margin { left: 12, right: 24, top: 12, bottom: 12 }))
            .show(ctx, |ui| {
            if self.pending.is_some() {
                ui.centered_and_justified(|ui| {
                    ui.vertical_centered(|ui| {
                        let (label, done, total) = self.progress.unwrap_or(("starting", 0, 0));
                        ui.label(RichText::new(format!("analyzing… {label}")).size(16.0).color(ACCENT));
                        if total > 0 {
                            ui.add(egui::ProgressBar::new(done as f32 / total as f32)
                                .desired_width(320.0)
                                .text(format!("{done}/{total}")));
                        }
                        if let Some(t0) = self.started_at {
                            ui.label(RichText::new(format!("{:.1}s", t0.elapsed().as_secs_f32())).color(ACCENT));
                        }
                        ui.add_space(8.0);
                        if ui.button("Cancel").clicked() {
                            self.cancel.store(true, std::sync::atomic::Ordering::Relaxed);
                        }
                    });
                });
                return;
            }
            if let Some(e) = &self.error {
                if e == "cancelled" {
                    ui.label(RichText::new("analysis cancelled").color(ACCENT));
                } else {
                    ui.label(RichText::new(format!("error: {e}")).color(BAD));
                }
            }
            // never let a skipped deep stage look like "nothing found"
            if let Some(a) = &self.analysis {
                if !a.skipped_stages.is_empty() {
                    ui.label(RichText::new(format!(
                        "deep stages skipped (time budget): {} - those tabs are incomplete",
                        a.skipped_stages.join(", ")
                    )).color(BAD));
                }
            }
            if self.analysis.is_none() && self.script.is_some() && !matches!(self.tab, Tab::Settings | Tab::Cli) {
                if let Some((path, rep, m, tri, cov)) = &self.script { tab_script(ui, path, rep, m, *tri, cov, &self.script_extra); }
                return;
            }
            if self.analysis.is_none() && self.elf.is_some() && !matches!(self.tab, Tab::Settings | Tab::Cli) {
                if let Some((_, head, text)) = &self.elf { tab_elf(ui, head.as_deref(), text); }
                return;
            }
            match self.tab {
                Tab::Live => self.tab_live(ui),
                Tab::Memory => self.tab_memory(ui),
                Tab::Rules => self.tab_rules(ui),
                Tab::Capa => self.tab_capa(ui),
                Tab::Decode => self.tab_decode(ui),
                Tab::Sandbox => self.tab_sandbox(ui),
                Tab::Diff => self.tab_diff(ui),
                Tab::Settings => self.tab_settings(ui),
                Tab::Cli => self.tab_cli(ui),
                Tab::Views => self.tab_views(ui),
                Tab::Dynamic => self.tab_dynamic(ui),
                Tab::Vmhandoff => self.tab_vmhandoff(ui),
                Tab::Vt => self.tab_vt(ui),
                Tab::Reverse => { let f = self.analysis.as_ref().map(|a| a.file.clone()).unwrap_or_default(); self.re.ui(ui, &f) }
                Tab::Hex => self.tab_hex(ui),
                _ => {
                    let Some(a) = &self.analysis else {
                        // Empty state: say what to do, offer the action, and show the
                        // files that were opened before, so the window is never a blank
                        // screen with one line of small text in the middle.
                        let mut open: Option<String> = None;
                        let pad = (ui.available_height() * 0.18).max(24.0);
                        ui.add_space(pad);
                        ui.vertical_centered(|ui| {
                          egui::Frame::default()
                            .fill(card_bg())
                            .stroke(Stroke::new(1.0_f32, border()))
                            .corner_radius(12u8)
                            .inner_margin(egui::Margin::symmetric(34, 26))
                            .show(ui, |ui| {
                            ui.set_min_width(430.0);
                        ui.vertical_centered(|ui| {
                            ui.label(RichText::new("Nothing loaded yet").size(20.0).color(fg()).strong());
                            ui.add_space(6.0);
                            ui.label(RichText::new("Open a Windows program (.exe, .dll, .sys), an archive, or a script (.hta, .vbs, .js, .ps1, .bat).").size(13.0).color(muted()));
                            ui.label(RichText::new("You can also drag a file onto this window, or press Ctrl+O.").size(13.0).color(muted()));
                            ui.add_space(14.0);
                            if ui.add(egui::Button::new(RichText::new("Open a file...").size(15.0).color(Color32::BLACK)).fill(ACCENT)).clicked() {
                                if let Some(p) = rfd::FileDialog::new().set_title("open a file").pick_file() {
                                    open = Some(p.to_string_lossy().to_string());
                                }
                            }
                        });
                        if !self.recent.is_empty() {
                            ui.add_space(18.0);
                            ui.separator();
                            ui.add_space(8.0);
                            ui.vertical_centered(|ui| {
                                ui.label(RichText::new("Recent").size(13.0).color(muted()).strong());
                                ui.add_space(6.0);
                                for r in self.recent.iter().take(8) {
                                    let name = std::path::Path::new(r).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| r.clone());
                                    if ui.add(egui::Button::new(RichText::new(format!("  {name}  ")).size(13.0)).frame(false)).on_hover_text(r).clicked() {
                                        open = Some(r.clone());
                                    }
                                }
                            });
                        }
                        });
                        });
                        if let Some(p) = open {
                            self.start_analysis(std::path::PathBuf::from(p));
                        }
                        return;
                    };
                    match self.tab {
                        Tab::Overview => tab_overview(ui, a),
                        Tab::Sections => tab_sections(ui, a),
                        Tab::Imports => tab_imports(ui, a),
                        Tab::Resources => tab_resources(ui, a),
                        Tab::Compiler => tab_compiler(ui, a),
                        Tab::Packers => tab_packers(ui, a, &mut self.export_msg, &mut self.unpack_pending, &mut self.unpack_out),
                        Tab::Profile => tab_profile(ui, a),
                        Tab::Network => tab_network(ui, a),
                        Tab::Apis => tab_apis(ui, a, &mut self.tab, &mut self.fn_highlight),
                        Tab::Mitre => tab_mitre(ui, a),
                        Tab::Strings => tab_strings(ui, a, &mut self.string_filter),
                        Tab::Functions | Tab::Pseudo => {
                            if self.fn_highlight.is_some() && self.fn_hl_applied != self.fn_highlight {
                                self.fn_hl_applied = self.fn_highlight;
                                self.fn_sel = None;
                            }
                            // a toolbar card, so the button sits on the same surface as
                            // everything else instead of floating on the page background
                            card(ui, |ui| {
                            ui.horizontal(|ui| {
                                let busy = self.fnexp_msg.lock().unwrap().starts_with("exporting");
                                // the card body is a justified layout, so the button needs its own
                                // left-to-right row or it stretches across the whole card
                                let btn = ui.add_enabled_ui(!busy, |ui| ui.horizontal(|ui| ui.add_sized([230.0, 26.0], egui::Button::new("Export all functions\u{2026}"))).inner).inner.on_hover_text("write every function as pseudo-C into a folder you pick: one .c per function, all_functions.c and index.txt");
                                if btn.clicked() {
                                    if let Some(dir) = rfd::FileDialog::new().set_title("Choose a folder for the exported pseudo-C").pick_folder() {
                                        let msg = self.fnexp_msg.clone();
                                        *msg.lock().unwrap() = "exporting\u{2026}".into();
                                        let bytes = a.parsed.bytes.clone();
                                        std::thread::spawn(move || {
                                            let r = crate::pe_info::parse(bytes).map_err(|e| e.to_string())
                                                .and_then(|p| crate::export_fn::export_all(&p, &dir, 5000).map_err(|e| e.to_string()));
                                            *msg.lock().unwrap() = match r {
                                                Ok(s) => format!("exported {} functions to {}", s.functions, s.dir),
                                                Err(e) => format!("export failed: {e}"),
                                            };
                                        });
                                    }
                                }
                                let m = self.fnexp_msg.lock().unwrap().clone();
                                if !m.is_empty() { ui.label(RichText::new(trunc(&m, 110)).size(11.5).color(if m.starts_with("export failed") { BAD } else { GOOD })); }
                                if m.starts_with("exporting") { ui.ctx().request_repaint_after(std::time::Duration::from_millis(300)); }
                            });
                            });
                            tab_functions(ui, a, self.fn_highlight, &mut self.fn_sel, &mut self.fn_filter, &mut self.fn_cache)
                        }
                        Tab::Listing => tab_listing(ui, a, &mut self.ln_sel, &mut self.ln_cache),
                        Tab::Callgraph => tab_callgraph(ui, a, &mut self.cg_sel, &mut self.cg_cache, &mut self.cg_draw, &mut self.cg_zoom, &mut self.cg_pan, &mut self.cg_all),
                        Tab::Crypto => tab_crypto(ui, a),
                        Tab::Behavior => tab_behavior(ui, a),
                        Tab::Anomalies => tab_anomalies(ui, a),
                        Tab::Advanced => tab_advanced(ui, a),
                        Tab::Search => tab_search(ui, a, &mut self.search_q, &mut self.search_cat, &mut self.tab),
                        _ => {}
                    }
                }
            }
        });
    }
}

fn tab_overview(ui: &mut egui::Ui, a: &Analysis) {
    egui::ScrollArea::vertical().show(ui, |ui| {
        let cw = ui.available_width();
        // top row: 4 metric cards
        let h = &a.parsed.headers;
        let compiler = a.detections.first().map(|d| d.toolchain.split('/').next().unwrap_or("?").trim().to_string()).unwrap_or_else(|| "unknown".into());
        let size_kb = h.file_size as f64 / 1024.0;
        let arch_sub: &str = if h.bits == 64 { "PE32+" } else { "PE32" };
        let (ent_sub, ent_col) = if h.file_entropy > 7.0 {
            ("High (possible packing)", WARN)
        } else if h.file_entropy > 6.0 {
            ("Elevated", WARN)
        } else {
            ("Normal", muted())
        };
        let cards: [(&str, &str, String, String, Color32); 4] = [
            ("bars", "FILE SIZE", format!("{size_kb:.1} KB"), format!("{} bytes", h.file_size), muted()),
            ("grid", "ARCHITECTURE", h.machine.clone(), arch_sub.to_string(), muted()),
            ("hex", "COMPILER", compiler, format!("linker {}", h.linker_version), muted()),
            ("vbars", "AVG ENTROPY", format!("{:.2}", h.file_entropy), ent_sub.to_string(), ent_col),
        ];
        {
            let avail = cw;
            let (cols, qw) = if avail >= 760.0 { (4usize, (avail - 4.0 * 14.0) / 4.0) } else { (2usize, (avail - 8.0) / 2.0) };
            for row in cards.chunks(cols) {
                ui.horizontal(|ui| {
                    for (icon, label, value, sub, sub_col) in row {
                        ui.vertical(|ui| {
                            ui.set_width(qw);
                            metric_card(ui, icon, label, value.clone(), sub, *sub_col);
                        });
                        ui.add_space(8.0);
                    }
                });
            }
        }
        ui.add_space(8.0);

        // middle: header + hashes (right column lives in the side panel)
        ui.columns(3, |cols| {
            let ui = &mut cols[0];
            ui.vertical(|ui| {
                ui.set_max_width(ui.available_width());
                card(ui, |ui| {
                    ui.horizontal(|ui| {
                        card_title(ui, "bars", "PE Header", None);
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.add_space(20.0);
                            wrap_mono(ui, &format!("ImageBase: {:#x}", h.image_base), 11.5, ACCENT);
                        });
                    });
                    let dos_ascii = format!("{}{}", (h.dos_magic & 0xff) as u8 as char, (h.dos_magic >> 8) as u8 as char);
                    let entry_va = h.image_base + h.entry_rva as u64;
                    let boc_va = h.image_base + h.base_of_code;
                    let ncols = 1usize;
                    ui.columns(ncols, |c| {
                        kv2(&mut c[0], "DOS Signature", &dos_ascii);
                        kv2(&mut c[0], "PE Signature", "PE\\0\\0");
                        kv2(&mut c[0], "Machine", &h.machine);
                        kv2(&mut c[0], "Number of Sections", &h.num_sections.to_string());
                        kv2(&mut c[0], "Time Date Stamp", &h.timestamp_utc);
                        kv2(&mut c[0], "Symbol Table Pointer", &format!("{:#010x}", h.pointer_to_symbol_table));
                        kv2(&mut c[0], "Number of Symbols", &h.number_of_symbols.to_string());
                        kv2(&mut c[0], "Optional Header Size", &format!("{:#06x}", h.size_of_optional_header));
                        let r = (ncols - 1).min(1);
                        kv2(&mut c[r], "Magic", &format!("{} (0x{:03X})", arch_sub, h.magic));
                        kv2(&mut c[r], "Linker Version", &h.linker_version);
                        kv2(&mut c[r], "Size of Code", &format!("{:#010x}", h.size_of_code));
                        kv2(&mut c[r], "Initialized Data", &format!("{:#010x}", h.size_of_initialized_data));
                        kv2(&mut c[r], "Uninitialized Data", &format!("{:#010x}", h.size_of_uninitialized_data));
                        kv2(&mut c[r], "Entry Point", &format!("{:#x}", entry_va));
                        kv2(&mut c[r], "Base of Code", &format!("{:#x}", boc_va));
                        kv2(&mut c[r], "Image Size", &format!("{:#010x}", h.size_of_image));
                        kv2(&mut c[r], "Subsystem", &h.subsystem);
                    });
                    ui.horizontal(|ui| {
                        let lab = format!("{:<24}", "Characteristics");
                        let lw = prop_w(ui, &lab, 11.0);
                        ui.label(RichText::new(lab).size(11.0).color(muted()));
                        let rem = (card_width(ui) - lw - 8.0).max(40.0);
                        wrap_mono(ui, &fit_px_at(ui, &format!("({})", h.characteristics.join(" | ")), 11.0, rem), 11.0, fg());
                    });
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(format!("{:<24}", "Dll Characteristics")).size(11.0).color(muted()));
                        wrap_mono(ui, &trunc(&format!("({})", h.dll_characteristics.join(" | ")), 44), 11.0, fg());
                    });
                    ui.label(RichText::new("compile timestamps are forgeable").size(10.5).italics().color(muted()));
                });
            });
                    overview_right_column(&mut cols[1], a);
            tab_overview_bottom(&mut cols[2], a, cw);
            cols[2].add_space(6.0);
            ov_hashes(&mut cols[2], a);
        });
    });
}

fn overview_right_column(ui: &mut egui::Ui, a: &Analysis) {
            ui.vertical(|ui| {
                ui.set_max_width(ui.available_width());
                {
                    let (txt, col) = (a.verdict.level.to_uppercase(), verdict_color(a.verdict.level));
                    card_styled(ui, col, |ui| {
                        ui.horizontal(|ui| {
                            nav_icon(ui, "warn", col);
                            ui.label(RichText::new("Why this verdict").size(13.5).color(col).strong());
                        });
                        ui.add_space(4.0);
                        // long levels ("ENCRYPTED / NOT STATICALLY RESOLVABLE") used to
                        // run under the next column: shrink to fit, wrap as a fallback
                        let head_sz = if txt.chars().count() > 26 { 12.5 } else if txt.chars().count() > 18 { 14.5 } else { 17.0 };
                        {
                            // a score is not a paragraph: it never wraps, and it sits on
                            // its own line under the level, so a long level can neither
                            // run into it nor squeeze it into the last few pixels
                            let score = format!("{}/100", a.verdict.score);
                            let g = ui.fonts(|f| f.layout_no_wrap(score, egui::FontId::monospace(16.0), col));
                            let gw = g.size().x;
                            let row_w = card_width(ui);
                            let mut job = egui::text::LayoutJob::default();
                            job.append(&txt, 0.0, egui::TextFormat { font_id: egui::FontId::proportional(head_sz), color: col, ..Default::default() });
                            job.wrap = egui::text::TextWrapping { max_width: (row_w - 6.0).max(60.0), break_anywhere: false, ..Default::default() };
                            ui.label(job);
                            ui.horizontal(|ui| {
                                ui.add_space((row_w - gw - 6.0).max(0.0));
                                let (rect, _) = ui.allocate_exact_size(g.size(), Sense::hover());
                                ui.painter().galley(rect.min, g, col);
                            });
                        }
                        ui.horizontal(|ui| {
                            if a.parsed.headers.is_dotnet { chip(ui, ".NET", ACCENT); }
                            if a.parsed.certs.is_empty() { chip(ui, "unsigned", muted()); } else { chip(ui, "cert table*", WARN); }
                        });
                        for r in a.verdict.reasons.iter().take(3) {
                            wrap_mono(ui, &fit_px(ui, r, 11.0), 11.0, muted());
                        }
                        {
                            // the threat assessment: one band, how sure, and the
                            // offsets that pulled the score down
                            let t = &a.verdict.threat;
                            ui.add_space(6.0);
                            {
                                let tc = verdict_color(t.level);
                                let mut items: Vec<(String, Color32)> = vec![
                                    (format!("threat: {} {}/100", t.level, t.score), tc),
                                    (format!("{} confidence", t.confidence), muted()),
                                ];
                                if t.behaviours > 0 {
                                    items.push((format!("{} behaviour(s)", t.behaviours), ACCENT2));
                                }
                                // a chip is one piece: measure it and start a new row rather
                                // than let the row cut the last one at the card edge
                                let row_w = (card_width(ui) - 4.0).max(60.0);
                                let mut row: Vec<(String, Color32)> = Vec::new();
                                let mut used = 0.0_f32;
                                for it in items {
                                    let w = prop_w(ui, &it.0, 11.5) + 22.0;
                                    if !row.is_empty() && used + w > row_w {
                                        ui.horizontal(|ui| { for (t, c) in row.drain(..) { chip(ui, &t, c); ui.add_space(2.0); } });
                                        used = 0.0;
                                    }
                                    used += w;
                                    row.push(it);
                                }
                                if !row.is_empty() {
                                    ui.horizontal(|ui| { for (t, c) in row.drain(..) { chip(ui, &t, c); ui.add_space(2.0); } });
                                }
                            }
                            for b in t.benign_signals.iter().take(2) {
                                wrap_mono(ui, &fit_px(ui, b, 11.0), 11.0, GOOD);
                            }
                            for c in t.caveats.iter().take(2) {
                                wrap_mono(ui, &fit_px(ui, c, 11.0), 11.0, WARN);
                            }
                        }
                    });
                }
                ui.add_space(6.0);
                card(ui, |ui| {
                    card_title(ui, "box", "Detected Packers", Some(a.packers.len()));
                    if a.packers.is_empty() {
                        ui.label(RichText::new("none").color(GOOD).size(12.0));
                    }
                    for (i, pk) in a.packers.iter().take(4).enumerate() {
                        ui.horizontal(|ui| {
                            wrap_mono(ui, &format!("{}.", i + 1), 11.0, muted());
                            ui.label(RichText::new(trunc(&pk.name, 18)).color(fg()).size(12.0).strong());
                            ui.label(RichText::new(format!("({})", trunc(&pk.kind, 10))).size(10.5).color(muted()));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.add_space(20.0);
                                let (lab, col) = if pk.confidence == "high" { ("CONFIRMED", WARN) } else { ("POSSIBLE", muted()) };
                                chip(ui, lab, col);
                            });
                        });
                    }
                });
                ui.add_space(6.0);
                card(ui, |ui| {
                    card_title(ui, "shield", "Top MITRE Techniques", Some(a.mitre.len()));
                    if a.mitre.is_empty() {
                        ui.label(RichText::new("none").color(GOOD).size(12.0));
                    }
                    let maxn = a.mitre.iter().map(|m| m.apis.len()).max().unwrap_or(1).max(1);
                    for m in a.mitre.iter().take(5) {
                        let pct = ((m.apis.len() as f32 / maxn as f32) * 100.0) as u32;
                        ui.horizontal(|ui| {
                            wrap_mono(ui, &&m.technique, 11.0, ACCENT);
                            // use the room that is actually left, minus the score column
                            let n = (((ui.available_width() - 62.0) / 5.8) as usize).clamp(12, 64);
                            ui.label(RichText::new(trunc(&m.name, n)).color(fg()).size(11.0));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.add_space(20.0);
                                wrap_mono(ui, &format!("{pct}%"), 10.5, muted());
                            });
                        });
                        thin_bar(ui, (m.apis.len() as f32 / maxn as f32).min(1.0), ACCENT);
                        ui.add_space(3.0);
                    }
                });
                ui.add_space(6.0);
                card(ui, |ui| {
                    // In a Go or Rust build, package paths are not hosts (see triage).
                    let runtime_lang = a.detections.first().map(|d| d.toolchain.contains("Go") || d.toolchain.contains("Rust")).unwrap_or(false);
                    let host_domains: Vec<&String> = a.iocs.domains.iter().filter(|d| !(runtime_lang && crate::triage::looks_like_package_path(d))).collect();
                    let total = a.iocs.urls.len() + a.iocs.ips.len() + host_domains.len();
                    card_title(ui, "nodes", "Network IOCs", Some(total));
                    let mut shown = 0;
                    for u in a.iocs.urls.iter().take(3) {
                        ui.horizontal(|ui| {
                            nav_icon(ui, "circle", ACCENT);
                            wrap_mono(ui, &trunc(u, 24), 11.0, ACCENT);
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.add_space(20.0);
                                chip(ui, "suspicious", WARN);
                            });
                        });
                        shown += 1;
                    }
                    for ip in a.iocs.ips.iter().take(3 - shown) {
                        ui.horizontal(|ui| {
                            nav_icon(ui, "circle", ACCENT);
                            wrap_mono(ui, &trunc(ip, 24), 11.0, ACCENT);
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.add_space(20.0);
                                chip(ui, "suspicious", WARN);
                            });
                        });
                        shown += 1;
                    }
                    // the card counts domains too, so it has to list them
                    for d in host_domains.iter().take(3usize.saturating_sub(shown)) {
                        ui.horizontal(|ui| {
                            nav_icon(ui, "circle", ACCENT);
                            wrap_mono(ui, &trunc(d, 24), 11.0, ACCENT);
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.add_space(20.0);
                                chip(ui, "host", WARN);
                            });
                        });
                        shown += 1;
                    }
                    if shown == 0 {
                        ui.label(RichText::new("none found in strings").color(GOOD).size(12.0));
                    }
                });
            });
}

fn tab_overview_bottom(ui: &mut egui::Ui, a: &Analysis, cw: f32) {
    let _ = cw;
    // bottom: previews of interesting strings + APIs (stacked full width)
    card(ui, |ui| {
        let interesting: Vec<&String> = a.classified.registry_keys.iter()
            .chain(a.classified.file_paths.iter())
            .chain(a.classified.user_agents.iter())
            .chain(a.classified.crypto_addresses.iter())
            .take(7).collect();
        card_title(ui, "quote", "Interesting Strings", Some(interesting.len()));
        ui.horizontal(|ui| {
            ui.label(RichText::new("#").size(10.5).color(muted()));
            ui.label(RichText::new("String").size(10.5).color(muted()));
            let hw = prop_w(ui, "Location", 10.5);
            push_right(ui, hw);
            ui.label(RichText::new("Location").size(10.5).color(muted()));
        });
        if interesting.is_empty() {
            ui.label(RichText::new("nothing classified as interesting").color(muted()).size(12.0));
        }
        for (i, s) in interesting.iter().enumerate() {
            let loc = a.strings.iter().find(|f| &f.text == *s)
                .map(|f| {
                    let sec = a.parsed.sections.iter()
                        .find(|sec| f.offset >= sec.raw_offset as usize && f.offset < (sec.raw_offset + sec.raw_size) as usize)
                        .map(|sec| sec.name.clone())
                        .unwrap_or_else(|| "-".into());
                    format!("{}:{:#x}", sec, f.offset)
                })
                .unwrap_or_else(|| "-".into());
            ui.horizontal(|ui| {
                mono_cell(ui, &(i + 1).to_string(), 11.0, muted(), 14.0);
                let loc_w = mono_w(ui, &loc, 10.5);
                let s_w = (ui.available_width() - loc_w - 16.0).max(60.0);
                mono_cell(ui, s, 11.0, fg(), s_w);
                push_right(ui, loc_w);
                mono_cell(ui, &loc, 10.5, muted(), loc_w);
            });
        }
    });
    ui.add_space(6.0);
    card(ui, |ui| {
        let notable: Vec<&apis::ApiHit> = a.api_hits.iter().filter(|h| !h.common).collect();
        let common_n = a.api_hits.len() - notable.len();
        card_title(ui, "gear", "Interesting APIs", Some(notable.len()));
        ui.horizontal(|ui| {
            ui.label(RichText::new("#").size(10.5).color(muted()));
            ui.label(RichText::new("API").size(10.5).color(muted()));
            let hw = prop_w(ui, "Category", 10.5);
            push_right(ui, hw);
            ui.label(RichText::new("Category").size(10.5).color(muted()));
        });
        if a.api_hits.is_empty() {
            ui.label(RichText::new("no interesting imports").color(muted()).size(12.0));
        }
        for (i, ap) in notable.iter().take(7).enumerate() {
            ui.horizontal(|ui| {
                mono_cell(ui, &(i + 1).to_string(), 11.0, muted(), 14.0);
                let cat = ap.category;
                let chip_w = prop_w(ui, cat, 11.5) + 22.0;
                let name_w = (ui.available_width() - chip_w - 8.0).max(60.0);
                mono_cell(ui, &ap.function, 11.0, fg(), name_w);
                push_right(ui, chip_w);
                chip(ui, cat, ACCENT);
            });
        }
        if common_n > 0 {
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!(
                    "+{common_n} common-capability import(s) (present in most executables, low signal on their own)"
                ))
                .size(11.0)
                .color(muted()),
            );
        }
    });
}

fn tab_sections(ui: &mut egui::Ui, a: &Analysis) {
    egui::ScrollArea::vertical().show(ui, |ui| {
        card(ui, |ui| {
        heading(ui, "Sections");
        table_header(ui, &["name                vaddr       vsize       raw_off     raw_size    flag entropy"]);
        for s in &a.parsed.sections {
            let compressed_debug = s.name.starts_with(".zdebug") || s.name.starts_with(".debug");
            let normal_row = Color32::from_rgb(0xc9, 0xd4, 0xe3);
            let col = if s.writable && s.executable { BAD } else if s.entropy > 7.2 && !compressed_debug { WARN } else { normal_row };
            let bar_col = if col == normal_row { Color32::from_rgb(0x6f, 0x8f, 0xb8) } else { col };
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!(
                        "{:<20}{:#011x} {:#011x} {:#011x} {:#011x} {:<4} {:.3}",
                        fit_col(&s.name, 20), s.virtual_address, s.virtual_size, s.raw_offset, s.raw_size, s.flags, s.entropy
                    ))
                    .monospace()
                    .color(col),
                );
                thin_bar(ui, (s.entropy as f32 / 8.0).clamp(0.0, 1.0), bar_col);
            });
        }
        ui.add_space(6.0);
        ui.label(RichText::new("red = writable+executable, orange = very high entropy (packed?); compressed debug sections (.zdebug_*) are normal and not coloured").size(11.0).color(Color32::from_rgb(0x6a, 0x77, 0x88)));
        });
        ui.add_space(6.0);
        card(ui, |ui| {
        heading(ui, "High-entropy regions");
        if a.entropy_regions.is_empty() {
            ui.label(RichText::new("no 256-byte window above entropy 7.0 - no packed/encrypted blobs found").color(muted()).size(12.0));
        } else {
            ui.label(RichText::new("where the high-entropy data actually lives (256-byte sliding window)").color(muted()).size(11.5));
            for r in &a.entropy_regions {
                let sec = r.section.clone().unwrap_or_else(|| "(outside sections)".into());
                wrap_mono(ui, &format!("{:#09x} .. {:#09x}  peak {:.2}  {}", r.offset, r.offset + r.size, r.peak, sec), 12.0, WARN);
            }
        }
        });
        ui.add_space(6.0);
        card(ui, |ui| {
        heading(ui, "Section hashes (SHA-256 of raw bytes)");
        ui.label(RichText::new("compare section hashes across samples to see what changed; sections with no raw bytes (e.g. UPX0) have none").color(muted()).size(11.5));
        for sh in &a.hashes.sections {
            match &sh.sha256 {
                Some(h) => wrap_mono(ui, &format!("{:<10}{}", sh.name, h), 12.0, fg()),
                None => wrap_mono(ui, &format!("{:<10}(no raw bytes)", sh.name), 12.0, muted()),
            };
        }
        });
    });
}

fn tab_imports(ui: &mut egui::Ui, a: &Analysis) {
    // group by DLL, then deal the groups into 3 columns by line count so the page is wide instead of long
    fn group<'a>(v: &'a [pe_info::Import]) -> Vec<(String, Vec<String>)> {
        let mut out: Vec<(String, Vec<String>)> = Vec::new();
        for i in v {
            let nm = ordinals::display_name(&i.dll, &i.name, i.ordinal);
            match out.last_mut() {
                Some((d, l)) if *d == i.dll => l.push(nm),
                _ => out.push((i.dll.clone(), vec![nm])),
            }
        }
        out
    }
    let mut blocks: Vec<(String, Color32, Vec<String>)> = Vec::new();
    for (d, l) in group(&a.parsed.imports) { blocks.push((d, ACCENT, l)); }
    for (d, l) in group(&a.parsed.delay_imports) { blocks.push((format!("{d}  (delay-load)"), WARN, l)); }
    if !a.parsed.exports.is_empty() {
        blocks.push(("EXPORTS".into(), GOOD, a.parsed.exports.iter().take(300).map(|e| format!("{:#010x}  {}", e.rva, e.name.clone().unwrap_or("<ordinal>".into()))).collect()));
    }
    let total: usize = a.parsed.imports.len() + a.parsed.delay_imports.len();
    ui.horizontal(|ui| {
        heading(ui, "Imports");
        ui.label(RichText::new(format!("{} functions from {} DLLs, {} exports", total, blocks.iter().filter(|b| b.1 != GOOD).count(), a.parsed.exports.len())).size(11.5).color(muted()));
    });
    const NC: usize = 3;
    let mut cols: Vec<Vec<usize>> = vec![Vec::new(); NC];
    let mut load = [0usize; NC];
    for (i, b) in blocks.iter().enumerate() {
        let k = (0..NC).min_by_key(|k| load[*k]).unwrap();
        cols[k].push(i);
        load[k] += b.2.len() + 2;
    }
    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
        ui.columns(NC, |uis| {
            for (k, ids) in cols.iter().enumerate() {
                for &i in ids {
                    let (d, col, l) = &blocks[i];
                    card(&mut uis[k], |ui| {
                        ui.label(RichText::new(trunc(d, 38)).monospace().color(*col).strong());
                        for n in l {
                            ui.label(RichText::new(trunc(n, 44)).monospace().size(12.0));
                        }
                    });
                    uis[k].add_space(4.0);
                }
            }
        });
    });
}

fn tab_resources(ui: &mut egui::Ui, a: &Analysis) {
    egui::ScrollArea::vertical().show(ui, |ui| {
        ui.columns(2, |cols| {
        slot!(cols, |ui| {
        heading(ui, "Resource tree");
        for r in &a.parsed.resources {
            ui.label(RichText::new(format!("{:<12} id {:<6} lang {:<5} {:>8} bytes", fit_col(&r.type_name, 12), r.id, r.lang, r.size)).monospace().size(12.5));
        }
        if let Some(vi) = &a.parsed.version_info {
            heading(ui, "Version info");
            if let Some(fv) = &vi.fixed_file_version {
                kv(ui, "file version (fixed)", fv);
            }
            if let Some(pv) = &vi.fixed_product_version {
                kv(ui, "product version (fixed)", pv);
            }
            if !vi.file_flags.is_empty() {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("file flags").color(muted()).size(12.5));
                    chip(ui, &vi.file_flags.join(", "), WARN);
                });
            }
            if !vi.file_os.is_empty() {
                kv(ui, "target os", &vi.file_os);
            }
            if !vi.file_type.is_empty() {
                kv(ui, "file type", &vi.file_type);
            }
            // a string version that disagrees with the fixed field is a classic fake-info sign
            let mismatch = vi.strings.iter().any(|(k, v)|
                (k == "FileVersion" && vi.fixed_file_version.as_ref().is_some_and(|f| !v.contains(f.as_str())))
                || (k == "ProductVersion" && vi.fixed_product_version.as_ref().is_some_and(|f| !v.contains(f.as_str()))));
            if mismatch {
                ui.label(RichText::new("version strings disagree with the fixed version fields - the display info may be faked").color(WARN).size(12.0));
            }
            for (k, v) in &vi.strings {
                kv(ui, k, v);
            }
        }
        });
        slot!(cols, |ui| {
        if let Some(mi) = &a.parsed.manifest_info {
            heading(ui, "Manifest (interpreted)");
            if let Some(lvl) = &mi.requested_level {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("requested execution level").color(muted()).size(12.5));
                    let col = if lvl == "requireAdministrator" { BAD } else if lvl == "highestAvailable" { WARN } else { GOOD };
                    chip(ui, lvl, col);
                    if lvl == "requireAdministrator" {
                        ui.label(RichText::new("asks for elevation at startup").color(WARN).size(11.5));
                    }
                });
            }
            if let Some(u) = &mi.ui_access {
                kv(ui, "uiAccess", u);
            }
            if let Some(ae) = &mi.auto_elevate {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("autoElevate").color(muted()).size(12.5));
                    chip(ui, ae, if ae == "true" { WARN } else { GOOD });
                });
            }
            if let Some(d) = &mi.dpi_aware {
                kv(ui, "dpi awareness", d);
            }
            if !mi.supported_os.is_empty() {
                kv(ui, "declared supported os", &mi.supported_os.join(", "));
            }
            kv(ui, "common controls v6", if mi.common_controls { "yes" } else { "no" });
        }
        if let Some(m) = &a.parsed.manifest {
            egui::CollapsingHeader::new(RichText::new("raw manifest XML").size(12.5))
                .id_salt("manifest-raw")
                .show(ui, |ui| {
                    ui.label(RichText::new(m).monospace().size(11.5));
                });
        }
        });
        slot!(cols, |ui| {
        heading(ui, "TLS / relocs / cert / overlay");
        match &a.parsed.tls {
            Some(t) if !t.callbacks.is_empty() => {
                for (i, c) in t.callbacks.iter().enumerate() {
                    ui.label(RichText::new(format!("TLS callback {i} @ {c:#x} (runs BEFORE entry point)")).monospace().color(WARN));
                    if let Some((_, code)) = a.tls_pseudo.iter().find(|(va, _)| va == c) {
                        egui::CollapsingHeader::new(RichText::new("decoded pseudo-C").size(12.0))
                            .id_salt(format!("tls-{c:#x}"))
                            .show(ui, |ui| {
                                ui.label(RichText::new(code).monospace().size(11.5));
                            });
                    }
                }
            }
            _ => { ui.label("no TLS callbacks"); }
        };
        if let Some(r) = &a.parsed.relocs {
            ui.label(format!("relocations: {} blocks, {} entries{}", r.blocks, r.entries, if r.relocs_stripped { " (STRIPPED: no ASLR)" } else { "" }));
        }
        for c in &a.parsed.certs {
            ui.label(format!("cert @ {:#x}: {} bytes, {}", c.file_offset, c.length, c.cert_type));
        }
        match &a.parsed.overlay {
            Some(o) => ui.label(RichText::new(format!("overlay: {} bytes @ {:#x}, entropy {:.2}", o.size, o.offset, o.entropy)).color(WARN)),
            None => ui.label("no overlay"),
        };
        });
        });
    });
}

fn tab_compiler(ui: &mut egui::Ui, a: &Analysis) {
    egui::ScrollArea::vertical().show(ui, |ui| {
        ui.columns(2, |cols| {
        slot!(cols, |ui| {
        heading(ui, "Compiler / toolchain detections");
        if a.parsed.clr.is_some() {
            ui.add_space(4.0);
            card(ui, |ui| {
                card_title(ui, "file", ".NET method bodies (IL, pseudo-C#)", None);
                let id = egui::Id::new(("ilsrc", a.file.clone()));
                let (src, il_cov): (String, String) = ui.data_mut(|d| d.get_temp_mut_or_insert_with(id, || {
                    let t = crate::dotnet_il::render(&a.parsed, false);
                    let cov = il_coverage_line(&t);
                    let t = if t.len() > 150_000 { t[..t.char_indices().take_while(|(i, _)| *i < 150_000).last().map(|x| x.0).unwrap_or(0)].to_string() } else { t };
                    (t, cov)
                }).clone());
                wrap_mono(ui, &il_cov, 11.5, muted());
                ui.label(RichText::new("method bodies are read as CIL and shown as approximate C#. Same output from the CLI: don FILE il (add --raw for the opcode listing).").size(11.5).color(muted()));
                egui::ScrollArea::both().id_salt("ilsrc_scroll").max_height(300.0).show(ui, |ui| {
                    wrap_mono(ui, &src, 11.5, fg());
                });
            });
            ui.add_space(6.0);
        }
        for d in &a.detections {
            let col = match d.confidence {
                "high" => GOOD,
                "medium" => WARN,
                _ => Color32::from_rgb(0x8a, 0x97, 0xa8),
            };
            ui.label(RichText::new(format!("{}  [{} confidence]", d.toolchain, d.confidence)).color(col).size(14.0).strong());
            for e in &d.evidence {
                ui.label(RichText::new(format!("    - {e}")).monospace().size(12.0));
            }
        }
        if !a.parsed.rich.is_empty() {
            heading(ui, "Rich header (MSVC tool usage)");
            for r in &a.parsed.rich {
                ui.label(RichText::new(format!("{:<32} build {:<7} x{}", fit_col(&r.tool, 32), r.build, r.count)).monospace().size(12.0));
            }
        }
        });
        slot!(cols, |ui| {
        heading(ui, "Detect It Easy CLI (optional cross-check)");
        match &a.die {
            Some(hits) if !hits.is_empty() => {
                for h in hits {
                    let label = if h.version.is_empty() { h.name.clone() } else { format!("{} ({})", h.name, h.version) };
                    let suffix = if h.info.is_empty() { String::new() } else { format!(" [{}]", h.info) };
                    wrap_mono(ui, &format!("{}: {}{}", h.kind, label, suffix), 12.0, fg());
                }
            }
            Some(_) => { ui.label(RichText::new("diec: no detections").color(muted()).size(12.0)); }
            None => { ui.label(RichText::new("optional: the real DIE command-line tool (diec) is not set up. Not needed, the DIE database above is built in. Settings tab can point at diec for a cross-check.").color(muted()).size(12.0)); }
        }
        });
        });
    });
}

fn is_noise_url(u: &str) -> bool {
    let l = u.to_lowercase();
    const HOSTS: &[&str] = &["digicert.", "symantec.", "thawte.", "verisign.", "globalsign.", "sectigo.", "comodo", "entrust.", "w3.org", "schemas.microsoft.", "schemas.openxmlformats", "microsoft.com/pki", "crl.", "ocsp.", "ts-aia.", "ts-crl.", "ts-ocsp.", "xml.org", "purl.org", "apache.org/licenses", "mozilla.org/MPL"];
    HOSTS.iter().any(|h| l.contains(&h.to_lowercase())) || l.ends_with(".crl") || l.ends_with(".crt") || l.contains(".crl") || l.contains(".crt")
}

fn url_category(u: &str) -> &'static str {
    let l = u.to_lowercase();
    if l.contains("paypal") || l.contains("patreon") || l.contains("ko-fi") || l.contains("buymeacoffee") || l.contains("donate") { "Payment / donation" }
    else if l.contains("github") || l.contains("gitlab") || l.contains("bitbucket") || l.contains("pastebin") || l.contains("raw.githubusercontent") { "Code hosting / paste" }
    else if l.contains("steam") || l.contains("discord") || l.contains("telegram") || l.contains("twitter") || l.contains("youtube") || l.contains("facebook") || l.contains("reddit") { "Social / gaming" }
    else if l.contains("api.") || l.contains("/api/") { "APIs" }
    else if l.contains("verify") { "Needs verification" }
    else { "Other" }
}

fn tab_network(ui: &mut egui::Ui, a: &Analysis) {
    let noise_id = egui::Id::new("net_show_noise");
    let mut show_noise: bool = ui.data(|d| d.get_temp(noise_id)).unwrap_or(false);
    let (noise, good): (Vec<&String>, Vec<&String>) = a.iocs.urls.iter().partition(|u| is_noise_url(u));
    ui.horizontal(|ui| {
        heading(ui, "Network IOCs");
        chip(ui, &format!("{} interesting URLs", good.len()), ACCENT);
        chip(ui, &format!("{} IPs", a.iocs.ips.len()), ACCENT);
        chip(ui, &format!("{} domains", a.iocs.domains.len()), ACCENT);
        chip(ui, &format!("{} emails", a.iocs.emails.len()), ACCENT);
        chip(ui, &format!("{} cert/CRL/OCSP/schema (hidden by default)", noise.len()), muted());
        boxed_checkbox(ui, &mut show_noise, "show noise");
    });
    ui.data_mut(|d| d.insert_temp(noise_id, show_noise));
    ui.label(RichText::new("static analysis cannot see strings built or decrypted at runtime; an empty list does not prove the file is clean").size(10.5).italics().color(muted()));
    ui.add_space(4.0);
    let h = ui.available_height();
    let ncols = if show_noise { 3 } else { 2 };
    ui.columns(ncols, |c| {
        // column 0: interesting URLs by category
        egui::ScrollArea::vertical().id_salt("net_c0").max_height(h).auto_shrink([false, false]).show(&mut c[0], |ui| {
            let mut cats: Vec<(&str, Vec<&String>)> = Vec::new();
            for u in &good {
                let k = url_category(u);
                match cats.iter_mut().find(|(n, _)| *n == k) { Some((_, v)) => v.push(u), None => cats.push((k, vec![u])) }
            }
            const ORDER: &[&str] = &["Payment / donation", "Code hosting / paste", "Social / gaming", "APIs", "Needs verification", "Other"];
            cats.sort_by_key(|(n, _)| ORDER.iter().position(|o| o == n).unwrap_or(99));
            if cats.is_empty() { card(ui, |ui| { ui.label(RichText::new("no URLs outside certificate/schema noise").color(GOOD)); }); }
            for (name, v) in cats {
                card(ui, |ui| {
                    ui.horizontal(|ui| { chip(ui, &v.len().to_string(), ACCENT); ui.label(RichText::new(name).strong().color(fg())); });
                    for u in v {
                        ui.horizontal(|ui| {
                            wrap_mono(ui, &trunc(u, if show_noise { 44 } else { 70 }), 11.5, WARN).on_hover_text(u.as_str());
                            if ui.small_button("copy").clicked() { ui.ctx().copy_text(u.to_string()); }
                        });
                    }
                });
                ui.add_space(4.0);
            }
        });
        // column 1: imports, IPs, domains, emails
        egui::ScrollArea::vertical().id_salt("net_c1").max_height(h).auto_shrink([false, false]).show(&mut c[1], |ui| {
            card(ui, |ui| {
                heading(ui, "Network imports (static)");
                if a.net_imports.is_empty() { ui.label(RichText::new("none").color(muted())); }
                for n in &a.net_imports {
                    ui.label(RichText::new(format!("{} {} [{}]", n.dll, n.function, n.category)).monospace().size(11.5));
                }
            });
            ui.add_space(4.0);
            card(ui, |ui| {
                heading(ui, &format!("Endpoints by region ({})", a.endpoints.endpoints.len()));
                wrap_mono(ui, &crate::netscan::coverage(&a.endpoints), 11.0, muted());
                for e in a.endpoints.endpoints.iter().take(40) {
                    wrap_mono(ui, &format!("{}{}", e.value, e.encoding_label()), 11.5, BAD);
                    ui.label(RichText::new(&e.regions).color(muted()).size(10.5));
                }
                let regs: Vec<String> = a.endpoints.regions.iter().map(|(n, sz, ex)| format!("{n} {sz} bytes{}", if *ex { " (executable)" } else { "" })).collect();
                let line = if regs.is_empty() { "none (no section table)".to_string() } else { regs.join(", ") };
                ui.label(RichText::new(format!("regions read: {line}")).color(muted()).size(10.5));
            });
            for (title, v) in [("IP addresses", &a.iocs.ips), ("Domains", &a.iocs.domains), ("Emails", &a.iocs.emails)] {
                ui.add_space(4.0);
                card(ui, |ui| {
                    let shown = v.iter().filter(|x| show_noise || !is_noise_url(x)).count();
                    heading(ui, &if shown == v.len() { format!("{title} ({})", v.len()) } else { format!("{title} ({shown} of {}, rest is cert/schema noise)", v.len()) });
                    if v.is_empty() { ui.label(RichText::new("none").color(muted())); }
                    for x in v {
                        let noisy = is_noise_url(x);
                        if noisy && !show_noise { continue; }
                        let col = if x.contains("verify") { WARN } else if noisy { muted() } else { BAD };
                        wrap_mono(ui, &trunc(x, 70), 11.5, col);
                    }
                });
            }
        });
        // column 2 (only when "show noise"): infrastructure URLs
        if show_noise {
            egui::ScrollArea::vertical().id_salt("net_c2").max_height(h).auto_shrink([false, false]).show(&mut c[2], |ui| {
                card(ui, |ui| {
                    heading(ui, &format!("Certificate / CRL / OCSP / schema ({})", noise.len()));
                    for u in &noise { wrap_mono(ui, &trunc(u, 70), 11.0, muted()); }
                });
            });
        }
    });
}

/// Locate the bundled `don` CLI (sibling of the running exe, or DON_CLI) and run one command,
/// returning its combined output. Static analysis only - the CLI never executes the sample.
fn run_cli_view(file: &str, cmd: &str, args: &[String]) -> Result<String, String> {
    let exe = std::env::var_os("DON_CLI").map(std::path::PathBuf::from).or_else(|| {
        let me = std::env::current_exe().ok()?;
        let dir = me.parent()?;
        let name = if cfg!(windows) { "don.exe" } else { "don" };
        let p = dir.join(name);
        p.exists().then_some(p)
    });
    let Some(exe) = exe else { return Err("the don command-line binary was not found next to don-gui (or set DON_CLI). The packaged release ships both.".into()); };
    let mut c = std::process::Command::new(exe);
    c.arg(file).arg(cmd).args(args);
    let out = c.output().map_err(|e| format!("could not start don: {e}"))?;
    let mut text = String::from_utf8_lossy(&out.stdout).to_string();
    if out.status.success() && cmd == "batch" {
        let err = String::from_utf8_lossy(&out.stderr).to_string();
        if !err.trim().is_empty() { text.push_str(&format!("\n{}", err.trim())); }
    }
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).to_string();
        if !err.is_empty() { text.push_str(&format!("\n[stderr] {err}")); }
        if text.trim().is_empty() { return Err(format!("don exited with {}", out.status)); }
    }
    Ok(text)
}

/// Shorten a note at a clause boundary so a shortened note always ends on a
/// whole thought: it drops the trailing clauses rather than slicing through a
/// value, and it never cuts inside a bracket. A note that fits is printed whole.
fn clause_note(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut depth = 0i32;
    let mut last_within: Option<usize> = None;
    let mut first_after: Option<usize> = None;
    for (i, ch) in s.char_indices() {
        let end = if ch == '(' {
            depth += 1;
            continue;
        } else if ch == ')' {
            depth -= 1;
            if depth > 0 {
                continue;
            }
            i + 1
        } else if (ch == ',' || ch == ';') && depth <= 0 {
            i
        } else {
            continue;
        };
        let n = s[..end].chars().count();
        if n <= max {
            last_within = Some(end);
        } else if first_after.is_none() {
            first_after = Some(end);
        }
    }
    let trim = |i: usize| s[..i].trim_end_matches([',', ';']).trim_end().to_string();
    // the boundary nearest the limit wins, so a long clause is preferred over a
    // short one that happens to sit just under it
    let within = last_within.map(|i| (s[..i].chars().count(), i));
    let after = first_after
        .map(|i| (s[..i].chars().count(), i))
        .filter(|(n, _)| *n <= max * 2);
    match (within, after) {
        (_, Some((_, i))) => return trim(i),
        (Some((_, i)), None) => return trim(i),
        (None, None) => {}
    }
    let head: String = s.chars().take(max).collect();
    match head.rfind(' ') {
        Some(i) if i > 20 => format!("{} ...", head[..i].trim_end()),
        _ => format!("{head} ..."),
    }
}

/// One sentence at the top of the Unpack panel saying what was and was not
/// recovered. The engines decide what happened; this only states it before the
/// detail lines, so a reader who never scrolls still learns whether the file
/// they are looking at was unpacked, and why not when it was not.
fn unpack_verdict(text: &str, files: &[(String, usize)], rebuilt_pe: bool) -> (&'static str, Color32, String) {
    let static_note = text
        .lines()
        .find_map(|l| {
            l.strip_prefix("static recovery produced no file: ")
                .or_else(|| l.strip_prefix("static recovery recovered nothing: "))
        })
        .map(|s| s.trim().to_string());
    let note = static_note
        .map(|s| format!(" The static pass recovered nothing first: {}", clause_note(&s, 150)))
        .unwrap_or_default();
    if files.is_empty() {
        ("NOT UNPACKED", BAD, format!("No image was written.{note}"))
    } else if rebuilt_pe {
        ("UNPACKED", GOOD, format!("A rebuilt PE was written next to the original.{note}"))
    } else {
        (
            "MEMORY IMAGE ONLY",
            WARN,
            format!("A file was written next to the original, but the run did not hand over to a rebuilt PE.{note}"),
        )
    }
}

fn tab_packers(ui: &mut egui::Ui, a: &Analysis, export_msg: &mut Option<String>, unpack_pending: &mut Option<mpsc::Receiver<Result<crate::unpack::UnpackOutput, String>>>, unpack_out: &mut Option<Result<crate::unpack::UnpackOutput, String>>) {
    egui::ScrollArea::vertical().show(ui, |ui| {
        ui.columns(2, |cols| {
        slot!(cols, |ui| {
            heading(ui, "Unpack");
            ui.label(RichText::new("Writes a new file next to the original named <name>_unpacked<ext> and leaves the original untouched. Built-in engines first (UPX, MPRESS, ASPack, packrec), then the emulator, which interprets the stub and rebuilds a PE from the image it produced. Nothing is ever executed on your computer. When nothing is recovered, no file is written and the reason is shown here.").color(muted()).size(12.0));
            ui.add_space(4.0);
            let busy = unpack_pending.is_some();
            ui.horizontal(|ui| {
                if ui.add_enabled(!busy, egui::Button::new(RichText::new("Unpack").size(15.0).strong())).on_hover_text("unpack the loaded file and write <name>_unpacked next to it").clicked() {
                    let file = a.file.clone();
                    let (tx, rx) = mpsc::channel();
                    std::thread::spawn(move || { let _ = tx.send(crate::unpack::unpack_for_gui_output(&file)); });
                    *unpack_pending = Some(rx);
                    *unpack_out = None;
                }
                if ui.add_enabled(!busy, egui::Button::new("Unpack with the emulator only")).on_hover_text("skip the static engines and go straight to the interpreted sandbox").clicked() {
                    let file = a.file.clone();
                    let (tx, rx) = mpsc::channel();
                    std::thread::spawn(move || { let _ = tx.send(crate::unpack::unpack_emu_for_gui_output(&file)); });
                    *unpack_pending = Some(rx);
                    *unpack_out = None;
                }
                if busy {
                    ui.spinner();
                    ui.label(RichText::new("working - the emulator can take a minute").color(muted()).size(11.5));
                }
            });
            ui.add_space(8.0);
            if let Some(res) = &*unpack_out {
                let (text, files, rebuilt_pe) = match res {
                    Ok(o) => (o.text.as_str(), o.files.as_slice(), o.rebuilt_pe),
                    Err(e) => (e.as_str(), &[] as &[(String, usize)], false),
                };
                let (word, col, sentence) = unpack_verdict(text, files, rebuilt_pe);
                egui::Frame::default()
                    .fill(col.gamma_multiply(0.07))
                    .stroke(Stroke::new(1.0_f32, col.gamma_multiply(0.45)))
                    .corner_radius(6u8)
                    .inner_margin(egui::Margin::symmetric(10, 8))
                    .show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            chip(ui, word, col);
                            ui.label(RichText::new(sentence).color(fg()).size(12.5));
                        });
                    });
                ui.add_space(6.0);
                match res {
                    Ok(m) => {
                        for (i, line) in m.text.lines().enumerate() {
                            wrap_mono(ui, &line, 12.0, if i == 0 { GOOD } else { fg() });
                        }
                    }
                    Err(e) => {
                        for (i, line) in e.lines().enumerate() {
                            wrap_mono(ui, &line, 12.0, if i == 0 { BAD } else { muted() });
                        }
                    }
                }
            }
        });
        if a.packers.is_empty() {
            slot!(cols, |ui| {
                ui.horizontal(|ui| {
                    chip(ui, "clean", GOOD);
                    ui.label(RichText::new("no packer/protector signatures or heuristics matched").color(fg()));
                });
            });
        }
        for h in &a.packers {
            slot!(cols, |ui| {
                ui.horizontal(|ui| {
                    chip(ui, &h.kind, WARN);
                    ui.label(RichText::new(&h.name).color(fg()).size(14.0).strong());
                    ui.label(RichText::new(format!("{} confidence", h.confidence)).color(muted()).size(11.5));
                });
                for e in &h.evidence {
                    wrap_mono(ui, &format!("    - {e}"), 12.0, muted());
                }
            });
        }
        slot!(cols, |ui| {
            heading(ui, "Detect It Easy database");
            if a.die_db.results.is_empty() {
                ui.label(RichText::new("no detections").color(muted()));
            }
            if let Some(e) = &a.die_db.entry {
                wrap_mono(ui, &format!("entry point (stub on packed files): file offset {:#x}, RVA {:#x}, section {}", e.ep_offset, e.ep_rva, e.ep_section), 11.5, fg());
                if e.overlay_size > 0 {
                    wrap_mono(ui, &format!("overlay: file offset {:#x}, {} bytes", e.overlay_offset, e.overlay_size), 11.5, muted());
                }
            }
            for d in &a.die_db.results {
                ui.horizontal(|ui| {
                    chip(ui, &d.kind, WARN);
                    let mut t = d.name.clone();
                    if !d.version.is_empty() { t.push_str(&format!(" {}", d.version)); }
                    if !d.options.is_empty() { t.push_str(&format!(" ({})", d.options)); }
                    ui.label(RichText::new(t).color(fg()).strong());
                });
                wrap_mono(ui, &format!("    rule: {}", d.script), 11.5, muted());
                for e in &d.evidence {
                    wrap_mono(ui, &format!("    - {e}"), 11.5, muted());
                }
            }
            ui.label(RichText::new(format!("{} of {} DIE scripts ran", a.die_db.scripts_ran, a.die_db.scripts_total)).color(muted()).size(11.5));
        });
        if !a.stubs.is_empty() {
            slot!(cols, |ui| {
                heading(ui, "stub section analysis");
                for f in &a.stubs {
                    ui.horizontal(|ui| {
                        let col = if f.role == "likely stub/loader" { WARN } else if f.role == "likely packed payload" { BAD } else { muted() };
                        chip(ui, &f.role, col);
                        let label = stub::section_label(&f.section);
                        wrap_mono(ui, &label, 12.5, fg());
                    });
                    for e in &f.evidence {
                        wrap_mono(ui, &format!("    - {e}"), 12.0, muted());
                    }
                }
            });
        }
        if !a.keys.is_empty() {
            slot!(cols, |ui| {
                heading(ui, "decode-key candidates");
                ui.label(RichText::new("heuristic hints for triage - NOT verified keys").color(muted()).size(11.5));
                ui.add_space(4.0);
                for c in &a.keys {
                    let col = if c.confidence == "high" { BAD } else { WARN };
                    ui.horizontal(|ui| {
                        chip(ui, &c.confidence, col);
                        wrap_mono(ui, &format!("{} {}", c.va, c.instruction), 12.0, fg());
                        if c.in_loop {
                            ui.label(RichText::new("in-loop").color(muted()).size(11.5));
                        }
                    });
                    wrap_mono(ui, &format!("    key {} - {}", c.key, c.note), 12.0, muted());
                }
            });
        }
        if !a.previews.is_empty() {
            slot!(cols, |ui| {
                heading(ui, "decode preview (static)");
                ui.label(RichText::new("key candidates applied to file bytes without executing anything - keys are unverified, so decoded output can be garbage. A triage aid, not proof of content.").color(muted()).size(11.5));
                ui.add_space(4.0);
                for pv in &a.previews {
                    let col = if pv.confidence == "high" { BAD } else if pv.confidence == "speculative" { muted() } else { WARN };
                    ui.horizontal(|ui| {
                        chip(ui, &pv.confidence, col);
                        wrap_mono(ui, &format!("{} key {} on {}", pv.op, pv.key, pv.scope), 12.0, fg());
                    });
                    wrap_mono(ui, &format!("    {} new plausible string(s) - {}", pv.new_count, pv.note), 11.5, muted());
                    if ui.button("export decoded bytes").clicked() {
                        *export_msg = match deobf::render_bytes(&a.parsed, pv) {
                            Some(bytes) => {
                                let name = format!("don-decoded-{}-{}.bin", pv.op, pv.key.trim_start_matches("0x"));
                                match rfd::FileDialog::new().set_file_name(&name).save_file() {
                                    Some(path) => match std::fs::write(&path, &bytes) {
                                        Ok(()) => Some(format!("saved {} decoded bytes to {}", bytes.len(), path.display())),
                                        Err(e) => Some(format!("save failed: {e}")),
                                    },
                                    None => None,
                                }
                            }
                            None => Some("cannot regenerate decoded bytes for this preview".into()),
                        };
                    }
                    for s in &pv.strings {
                        ui.horizontal(|ui| {
                            wrap_mono(ui, &format!("      {}  {}", s.va, s.text), 12.5, GOOD);
                            if s.encoding == "utf16le" {
                                wrap_mono(ui, &"utf16", 10.5, muted());
                            }
                        });
                    }
                    if pv.new_count > pv.strings.len() {
                        wrap_mono(ui, &format!("      ... and {} more", pv.new_count - pv.strings.len()), 11.5, muted());
                    }
                    ui.add_space(6.0);
                }
                if let Some(m) = export_msg {
                    ui.label(RichText::new(m.as_str()).color(ACCENT).size(12.0));
                }
            });
        }
        slot!(cols, |ui| {
            heading(ui, "Detect It Easy CLI (optional cross-check)");
            match &a.die {
                Some(hits) => {
                    let pk: Vec<_> = hits.iter().filter(|h| h.kind.contains("packer") || h.kind.contains("protector") || h.kind.contains("cryptor") || h.kind.contains("sfx")).collect();
                    if pk.is_empty() {
                        ui.label(RichText::new("diec: no packer/protector detections").color(muted()).size(12.0));
                    }
                    for h in pk {
                        let label = if h.version.is_empty() { h.name.clone() } else { format!("{} ({})", h.name, h.version) };
                        wrap_mono(ui, &format!("{}: {}", h.kind, label), 12.0, WARN);
                    }
                }
                None => { ui.label(RichText::new("optional: the real DIE command-line tool (diec) is not set up. Not needed, the DIE database above is built in. Settings tab can point at diec for a cross-check.").color(muted()).size(12.0)); }
            }
        });
        });
    });
}

fn grouped(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn state_word(st: pe_info::Presence) -> &'static str {
    match st {
        pe_info::Presence::Present => "PRESENT",
        pe_info::Presence::Unreadable => "UNREADABLE",
        pe_info::Presence::Absent => "ABSENT",
    }
}

fn state_color(st: pe_info::Presence) -> Color32 {
    match st {
        pe_info::Presence::Present => GOOD,
        pe_info::Presence::Unreadable => WARN,
        pe_info::Presence::Absent => muted(),
    }
}

fn stat_cell(ui: &mut egui::Ui, value: &str, caption: &str, w: f32, col: Color32) {
    egui::Frame::default()
        .fill(card_bg())
        .stroke(Stroke::new(1.0_f32, border()))
        .corner_radius(8u8)
        .inner_margin(egui::Margin::symmetric(10, 8))
        .show(ui, |ui| {
            ui.set_min_width((w - 22.0).max(80.0));
            wrap_mono(ui, value, 17.0, col);
            ui.label(RichText::new(caption).size(9.5).color(muted()).strong());
        });
}

fn verdict_badge(a: &Analysis) -> String {
    if a.verdict.opaque {
        let protector = a.packers.iter().any(|h| h.kind.to_lowercase().contains("protector"));
        if protector {
            "PROTECTED - NOT STATICALLY RESOLVABLE".to_string()
        } else {
            "ENCRYPTED - NOT STATICALLY RESOLVABLE".to_string()
        }
    } else {
        a.verdict.level.to_uppercase()
    }
}

fn verdict_badge_short(a: &Analysis) -> String {
    if a.verdict.opaque {
        "PROTECTED".to_string()
    } else {
        a.verdict.level.to_uppercase()
    }
}

fn wrap_cell(ui: &mut egui::Ui, text: &str, size: f32, color: Color32, width: f32) {
    ui.allocate_ui_with_layout(egui::vec2(width, 0.0), egui::Layout::top_down(egui::Align::Min), |ui| {
        ui.set_max_width(width);
        ui.add(egui::Label::new(RichText::new(text).size(size).color(color)).wrap());
    });
}

fn tab_profile(ui: &mut egui::Ui, a: &Analysis) {
    let panel_w = ui.available_width();
    // The scroll area's inner ui can report a strip wider than the panel it sits
    // in, and every width on this page came from that number, so the rail's last
    // card was drawn past the window edge however narrow the rail was made. Clamp
    // to the panel's own right edge instead of trusting the inner width.
    let panel_right = ui.ctx().available_rect().right();
    egui::ScrollArea::vertical().show(ui, |ui| {
        let p = &a.profile;
        let cw = ui
            .available_width()
            .min(panel_w - 4.0)
            .min((panel_right - ui.cursor().left() - 6.0).max(320.0))
            .max(320.0);
        if std::env::var_os("DON_GUI_DEBUG_LAYOUT").is_some() {
            eprintln!(
                "laydbg panel_w={:.1} inner_w={:.1} panel_right={:.1} cursor_x={:.1} cw={:.1} clip={:?} max={:?}",
                panel_w,
                ui.available_width(),
                panel_right,
                ui.cursor().left(),
                cw,
                ui.clip_rect(),
                ui.max_rect()
            );
        }
        group_label(ui, "PACKING");
        let (title, kind) = match a.packers.first() {
            Some(h) => (h.name.clone(), h.kind.clone()),
            None => match p.type_guesses.first() {
                Some(g) => (g.label.clone(), format!("{} confidence", g.confidence)),
                None => ("no type guess".to_string(), String::new()),
            },
        };
        ui.horizontal(|ui| {
            ui.label(RichText::new(title).size(24.0).strong().color(fg()));
            if !kind.is_empty() {
                ui.label(RichText::new(kind).size(13.0).color(muted()));
            }
        });
        let para = match (&a.packers.first(), &p.packing) {
            (Some(h), Some(fact)) => format!("{} {fact}", h.evidence.first().cloned().unwrap_or_default()),
            (Some(h), None) => h.evidence.join(" "),
            (None, Some(fact)) => format!("no protector signature matched. {fact}"),
            (None, None) => "no protector signature matched and no section shows a reason for the code to be missing".to_string(),
        };
        ui.label(RichText::new(para).size(12.5).color(muted()));
        ui.add_space(10.0);
        let cells: [(String, &str, Color32); 4] = [
            (
                if p.blank_named_sections == 0 { "no candidates".to_string() } else { format!("{} of {}", p.decoded_sections, p.blank_named_sections) },
                "SECTIONS DECODED",
                if p.blank_named_sections == 0 || p.decode_attempted { muted() } else { WARN },
            ),
            (format!("0x{:x}", p.reserved_virtual_bytes), "FILLED AT RUN TIME", fg()),
            (format!("0x{:x}", a.parsed.headers.entry_rva), if p.entry_section_on_disk { "ENTRY POINT" } else { "ENTRY, INSIDE STUB" }, if p.entry_section_on_disk { fg() } else { WARN }),
            (format!("{} B", grouped(p.blank_named_bytes)), "ENCRYPTED ORIGINALS", fg()),
        ];
        let per_row = if cw >= 900.0 { 4usize } else { 2usize };
        let cell_w = ((cw - 10.0 * (per_row as f32 - 1.0)) / per_row as f32).max(120.0);
        for row in cells.chunks(per_row) {
            ui.horizontal(|ui| {
                for (v, cap, col) in row {
                    stat_cell(ui, v, cap, cell_w, *col);
                    ui.add_space(10.0);
                }
            });
            ui.add_space(6.0);
        }

        let mut rows: Vec<(String, pe_info::Presence, String, String)> = Vec::new();
        match a.packers.first() {
            Some(h) => rows.push((
                "Protector signature".to_string(),
                pe_info::Presence::Present,
                format!("{} - section {}", h.name, h.evidence.first().cloned().unwrap_or_default()),
                "section names plus signature scan".to_string(),
            )),
            None => rows.push((
                "Protector signature".to_string(),
                pe_info::Presence::Absent,
                "no protector signature matched".to_string(),
                "section names plus signature scan".to_string(),
            )),
        }
        for f in &p.findings {
            rows.push((f.name.clone(), f.state, f.evidence.clone(), f.method.clone()));
        }
        let n_present = rows.iter().filter(|r| r.1 == pe_info::Presence::Present).count();
        let n_unreadable = rows.iter().filter(|r| r.1 == pe_info::Presence::Unreadable).count();
        let n_absent = rows.iter().filter(|r| r.1 == pe_info::Presence::Absent).count();

        let wide = cw >= 1120.0;
        if wide {
            // The rail takes the width the drawing gives it and the table takes
            // the rest. Before, the rail was only what was left over and its own
            // content then pushed it wider than the window, which is what clipped
            // the entropy numbers off the right edge at every window size. Each
            // column is now clipped to its own width as well, so a row that is a
            // few pixels too long cannot paint under the next column again.
            let right_w = 320.0_f32.min((cw - 420.0).max(260.0));
            let left_w = (cw - right_w - 14.0).max(400.0);
            ui.horizontal_top(|ui| {
                let clip_bottom = ui.clip_rect().bottom();
                ui.vertical(|ui| {
                    ui.set_width(left_w);
                    ui.set_max_width(left_w);
                    let x0 = ui.cursor().min.x;
                    let r = egui::Rect::from_min_max(ui.cursor().min, egui::pos2(x0 + left_w, clip_bottom));
                    ui.set_clip_rect(r.intersect(ui.clip_rect()));
                    profile_left(ui, a, &rows, left_w);
                });
                ui.add_space(14.0);
                ui.vertical(|ui| {
                    ui.set_width(right_w);
                    ui.set_max_width(right_w);
                    let x0 = ui.cursor().min.x;
                    let r = egui::Rect::from_min_max(ui.cursor().min, egui::pos2(x0 + right_w, clip_bottom));
                    ui.set_clip_rect(r.intersect(ui.clip_rect()));
                    profile_right(ui, a, n_present, n_unreadable, n_absent, right_w);
                });
            });
        } else {
            profile_left(ui, a, &rows, cw);
            ui.add_space(10.0);
            let rw = cw.min(640.0);
            ui.vertical(|ui| {
                ui.set_width(rw);
                profile_right(ui, a, n_present, n_unreadable, n_absent, rw);
            });
        }
    });
}

fn profile_left(ui: &mut egui::Ui, a: &Analysis, rows: &[(String, pe_info::Presence, String, String)], w: f32) {
    let p = &a.profile;
    card(ui, |ui| {
        let w = w.min(ui.available_width());
        let w_state = 106.0;
        let w_name = (w * 0.22).max(96.0);
        let w_method = (w * 0.20).max(96.0);
        let w_ev = (w - w_name - w_state - w_method - 40.0).max(80.0);
        ui.horizontal(|ui| {
            mono_cell(ui, "FINDING", 10.5, ACCENT, w_name);
            mono_cell(ui, "STATE", 10.5, ACCENT, w_state);
            wrap_cell(ui, "EVIDENCE", 10.5, ACCENT, w_ev);
            wrap_cell(ui, "METHOD", 10.5, ACCENT, w_method);
        });
        ui.add_space(4.0);
        for (name, st, ev, method) in rows {
            ui.horizontal_top(|ui| {
                wrap_cell(ui, name, 11.5, fg(), w_name);
                let (r, _) = ui.allocate_exact_size(egui::vec2(w_state, 18.0), Sense::hover());
                let mut ch = ui.new_child(egui::UiBuilder::new().max_rect(r).layout(egui::Layout::left_to_right(egui::Align::Center)));
                chip(&mut ch, state_word(*st), state_color(*st));
                wrap_cell(ui, ev, 11.0, muted(), w_ev);
                wrap_cell(ui, method, 10.0, muted().gamma_multiply(0.85), w_method);
            });
            ui.add_space(4.0);
        }
    });
    ui.add_space(8.0);
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new("NEXT").size(9.5).color(muted()).strong());
        let base = a.file.rsplit(|c| c == '/' || c == '\\').next().unwrap_or("FILE").to_string();
        for cmd in [format!("don {base} sections"), format!("don {base} imports"), format!("don {base} unpack --emu")] {
            let b = egui::Button::new(RichText::new(&cmd).monospace().size(10.5).color(fg()))
                .fill(card_bg())
                .stroke(Stroke::new(1.0_f32, border()));
            if ui.add(b).on_hover_text("click to copy").clicked() {
                ui.ctx().copy_text(cmd.clone());
            }
        }
    });
    ui.add_space(10.0);
    let (bt, bc, btext) = if p.packing.is_some() {
        (
            "STATE - NO STATIC RECOVERY POSSIBLE".to_string(),
            WARN,
            format!(
                "{} of {} section(s) hold bytes on disk and the rest reserve space with nothing to read. Nothing above was decoded, and nothing in this file was run.",
                p.sections_on_disk, p.sections_total
            ),
        )
    } else if !p.structure_read {
        ("STATE - THE SECTION TABLE WAS NOT READ".to_string(), muted(), "nothing about the sections was measured, so nothing here is a statement about the code".to_string())
    } else {
        ("STATE - THE CODE IS READABLE IN THIS FILE".to_string(), GOOD, format!("{} of {} section(s) hold bytes on disk and none of them shows a reason for the code to be missing. Nothing in this file was run.", p.sections_on_disk, p.sections_total))
    };
    card_styled(ui, bc, |ui| {
        ui.label(RichText::new(bt).size(11.5).strong().color(bc));
        ui.label(RichText::new(btext).size(12.0).color(fg()));
    });
    ui.add_space(6.0);
    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
        ui.label(RichText::new("NOTHING IN THIS FILE WAS EXECUTED - EVERY LINE FROM THE BYTES").size(9.5).color(muted()));
    });
}

fn profile_right(ui: &mut egui::Ui, a: &Analysis, n_present: usize, n_unreadable: usize, n_absent: usize, w: f32) {
    let p = &a.profile;
    // the rail has three cards to fit in the window's height at 940, so it runs
    // on tighter spacing than the rest of the page
    ui.spacing_mut().item_spacing.y = 2.0;
    card(ui, |ui| {
        ui.set_max_width((w - 40.0).max(120.0));
        ui.label(RichText::new("THIS FILE - FROM THE OLD OVERVIEW CARDS").size(9.5).color(muted()).strong());
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            for (n, word, cap, col) in [
                (n_present, "present", "read from the file", GOOD),
                (n_unreadable, "unreadable", "there, not decodable", WARN),
                (n_absent, "absent", "checked, none found", muted()),
            ] {
                ui.vertical(|ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(n.to_string()).size(18.0).strong().color(col));
                        ui.label(RichText::new(word).size(11.0).color(fg()));
                    });
                    ui.label(RichText::new(cap).size(9.0).color(muted()));
                });
                ui.add_space(10.0);
            }
        });
        ui.add_space(6.0);
        let h = &a.parsed.headers;
        let arch = if h.bits == 64 { "PE32+" } else { "PE32" };
        let sha = a.hashes.sha256.clone();
        let short = if sha.len() > 16 { format!("{}{}{}", &sha[..8], "\u{2026}", &sha[sha.len() - 6..]) } else { sha };
        wrap_cell(ui, &format!("{arch}, {}, {} B, entropy {:.3}", h.machine, grouped(h.file_size as u64), h.file_entropy), 10.5, muted(), (w - 40.0).max(120.0));
        wrap_cell(ui, &format!("sha256 {short}"), 10.5, muted(), (w - 40.0).max(120.0));
        let comp = a.detections.first().map(|d| d.toolchain.clone()).unwrap_or_else(|| "unknown".into());
        wrap_cell(ui, &format!("{} sections, {} imports, {comp}", p.sections_total, a.parsed.imports.len()), 10.5, muted(), (w - 40.0).max(120.0));
    });
    ui.add_space(6.0);
    card(ui, |ui| {
        ui.set_max_width((w - 40.0).max(120.0));
        card_title(ui, "vbars", "SECTION MAP", Some(p.sections.len()));
        for (i, s) in p.sections.iter().enumerate() {
            ui.horizontal(|ui| {
                let nm = if s.name.trim().is_empty() { format!("(blank #{})", i + 1) } else { s.name.clone() };
                mono_cell(ui, &nm, 11.0, fg(), 74.0);
                if s.no_bytes_on_disk {
                    mono_cell(ui, "0 B", 10.5, muted(), 32.0);
                    wrap_cell(ui, "nothing on disk", 9.5, muted(), (w - 150.0).max(60.0));
                } else {
                    let col = if s.high_entropy { WARN } else if s.entropy >= 4.0 { GOOD } else { muted() };
                    let bw = (ui.available_width() - 44.0).max(30.0);
                    let (r, _) = ui.allocate_exact_size(egui::vec2(bw, 4.0), Sense::hover());
                    ui.painter().rect_filled(r, 2.0, border());
                    let frac = (s.entropy / 8.0).clamp(0.0, 1.0) as f32;
                    let fill = egui::Rect::from_min_size(r.min, egui::vec2(r.width() * frac, 4.0));
                    ui.painter().rect_filled(fill, 2.0, col);
                    mono_cell(ui, &format!("{:.2}", s.entropy), 10.5, fg(), 38.0);
                }
            });
        }
        ui.add_space(4.0);
        wrap_cell(ui, "bars are entropy over the bytes on disk; a section with nothing on disk has nothing to measure", 9.5, muted(), (w - 40.0).max(120.0));
    });
    ui.add_space(6.0);
    card(ui, |ui| {
        ui.set_max_width((w - 40.0).max(120.0));
        card_title(ui, "info", "NOT ATTEMPTED", Some(p.not_attempted.len()));
        for n in &p.not_attempted {
            ui.label(RichText::new(format!("- {}", n.what)).size(11.5).color(fg()).strong());
            wrap_cell(ui, &n.why, 10.0, muted(), (w - 52.0).max(100.0));
            ui.add_space(3.0);
        }
    });
}

fn tab_mitre(ui: &mut egui::Ui, a: &Analysis) {
    egui::ScrollArea::vertical().show(ui, |ui| {
        ui.columns(2, |cols| {
        slot!(cols, |ui| {
            heading(ui, "Capability score");
            let col = if a.score.score > 30 { BAD } else if a.score.score > 10 { WARN } else { GOOD };
            ui.horizontal(|ui| {
                chip(ui, &a.score.level, col);
                let frac = (a.score.score as f32 / 100.0).clamp(0.0, 1.0);
                let (r, _) = ui.allocate_exact_size(egui::vec2(220.0, 10.0), Sense::hover());
                ui.painter().rect_filled(r, 5.0, border());
                let fill = egui::Rect::from_min_size(r.min, egui::vec2(220.0 * frac, 10.0));
                ui.painter().rect_filled(fill, 5.0, col);
                ui.label(RichText::new(format!("{}/100", a.score.score)).color(fg()).size(13.0).strong());
            });
            ui.label(RichText::new("imports suggest capabilities; they do not prove behavior").size(11.0).italics().color(muted()));
        });
        if !a.behaviors.is_empty() {
            slot!(cols, |ui| {
                heading(ui, "From behaviour");
                for b in a.behaviors.iter().take(10) {
                    ui.horizontal(|ui| {
                        if let Some((id, _)) = crate::report::technique_for(b.category) {
                            chip(ui, id, ACCENT2);
                        }
                        ui.label(RichText::new(b.name).color(fg()).size(12.5));
                    });
                    ui.label(RichText::new(format!("    {} - {} confidence", b.category, b.confidence)).size(11.0).color(muted()));
                }
                ui.label(RichText::new("behaviours are what the static scan can show the code asks for, not proof it ran").size(11.0).italics().color(muted()));
            });
        }
        for m in &a.mitre {
            slot!(cols, |ui| {
                ui.horizontal(|ui| {
                    chip(ui, &m.technique, ACCENT2);
                    ui.label(RichText::new(&m.name).color(fg()).size(13.5).strong());
                });
                for ap in m.apis.iter().take(8) {
                    wrap_mono(ui, &format!("    - {ap}"), 12.0, muted());
                }
                if m.apis.len() > 8 {
                    ui.label(RichText::new(format!("    ... +{} more", m.apis.len() - 8)).size(11.0).color(muted()));
                }
            });
        }
        });
    });
}

fn tab_apis(ui: &mut egui::Ui, a: &Analysis, tab: &mut Tab, fn_highlight: &mut Option<u64>) {
    egui::ScrollArea::vertical().show(ui, |ui| {
        card(ui, |ui| {
        heading(ui, "Interesting APIs");
        let (notable, common): (Vec<&apis::ApiHit>, Vec<&apis::ApiHit>) =
            a.api_hits.iter().partition(|h| !h.common);
        let mut cur = "";
        for h in &notable {
            if h.category != cur {
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    chip(ui, h.category, WARN);
                });
                cur = h.category;
            }
            ui.label(RichText::new(format!("{:<36}{}", format!("{}!{}", h.dll, h.function), h.why)).monospace().size(12.5));
            if let Some((_, sites)) = a.api_sites.iter().find(|(n, _)| n.eq_ignore_ascii_case(&format!("{}!{}", h.dll, h.function))) {
                let list: Vec<String> = sites.iter().take(8).map(|s| format!("{s:#x}")).collect();
                let resp = wrap_mono(ui, &format!("    <- {} call site(s): {}{}  (click to open in Functions)", sites.len(), list.join(", "), if sites.len() > 8 { " ..." } else { "" }), 11.5, ACCENT);
                if ui.interact(resp.rect, resp.id, egui::Sense::click()).clicked() {
                    *fn_highlight = Some(sites[0]);
                    *tab = Tab::Functions;
                }
            }
        }
        if a.api_hits.is_empty() {
            ui.label("no interesting API imports");
        }
        if !common.is_empty() {
            ui.add_space(10.0);
            heading(ui, "Common capability (low signal)");
            ui.label(
                RichText::new(
                    "Present in most modern executables: the program can do this, which says little about the file on its own.",
                )
                .size(11.5)
                .color(muted()),
            );
            let mut cur2 = "";
            for h in &common {
                if h.category != cur2 {
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        chip(ui, h.category, muted());
                    });
                    cur2 = h.category;
                }
                ui.label(
                    RichText::new(format!("{:<36}{}", format!("{}!{}", h.dll, h.function), h.why))
                        .monospace()
                        .size(12.5)
                        .color(muted()),
                );
            }
        }
        });
    });
}

fn tab_strings(ui: &mut egui::Ui, a: &Analysis, filter: &mut String) {
    let c = &a.classified;
    let groups: [(&str, &Vec<String>); 10] = [
        ("registry keys", &c.registry_keys),
        ("file paths", &c.file_paths),
        ("mutexes / events", &c.mutexes),
        ("user-agents", &c.user_agents),
        ("HTTP headers", &c.http_headers),
        ("emails", &c.emails),
        ("crypto addresses", &c.crypto_addresses),
        ("GUIDs", &c.guids),
        ("base64-looking blobs", &c.base64_blobs),
        ("hex blobs (keys? hashes?)", &c.hex_blobs),
    ];
    let has_side = groups.iter().any(|(_, v)| !v.is_empty()) || !a.stack_strings.is_empty() || !c.rot13_decoded.is_empty();
    let full_h = ui.available_height();
    let left_w = if has_side { (ui.available_width() * 0.36).clamp(260.0, 520.0) } else { 0.0 };
    ui.horizontal_top(|ui| {
        if has_side {
            ui.allocate_ui_with_layout(egui::vec2(left_w, full_h), egui::Layout::top_down(egui::Align::Min), |ui| {
                ui.set_width(left_w);
                egui::ScrollArea::vertical().id_salt("str_side").auto_shrink([false, false]).show(ui, |ui| {
                    if groups.iter().any(|(_, v)| !v.is_empty()) {
                        card(ui, |ui| {
                            heading(ui, "Classified strings");
                            if !c.rot13_decoded.is_empty() {
                                ui.horizontal(|ui| {
                                    chip(ui, &format!("{}", c.rot13_decoded.len()), WARN);
                                    ui.label(RichText::new("ROT13-hidden indicators").color(fg()).size(12.5).strong());
                                });
                                for (orig, dec) in c.rot13_decoded.iter().take(10) {
                                    wrap_mono(ui, &format!("{} -> {}", orig, dec), 11.5, muted());
                                }
                            }
                            for (name, v) in groups {
                                if v.is_empty() { continue; }
                                ui.horizontal(|ui| {
                                    chip(ui, &format!("{}", v.len()), ACCENT);
                                    ui.label(RichText::new(name).color(fg()).size(12.5).strong());
                                });
                                for s in v.iter().take(6) {
                                    wrap_mono(ui, &trunc(s, 58), 11.5, muted());
                                }
                                if v.len() > 6 {
                                    ui.label(RichText::new(format!("   \u{2026} +{} more (use the filter)", v.len() - 6)).size(10.5).color(muted()));
                                }
                                ui.add_space(3.0);
                            }
                        });
                        ui.add_space(6.0);
                    }
                    if !a.stack_strings.is_empty() {
                        card(ui, |ui| {
                            heading(ui, "Stack strings (heuristic)");
                            ui.label(RichText::new("assembled on the stack by immediate-to-memory movs, recovered statically, nothing executed. Ordinary compiler code does this too: hits are leads, not proof.").color(muted()).size(11.0));
                            ui.add_space(4.0);
                            for s in a.stack_strings.iter().take(64) {
                                wrap_mono(ui, &format!("{} ({} movs)", s.va, s.writes), 10.5, muted());
                                wrap_mono(ui, &trunc(&s.text, 60), 12.0, GOOD);
                            }
                            if a.stack_strings.len() > 64 {
                                ui.label(RichText::new(format!("... and {} more", a.stack_strings.len() - 64)).size(11.0).color(muted()));
                            }
                        });
                    }
                });
            });
            ui.add_space(6.0);
        }
        ui.vertical(|ui| {
            card(ui, |ui| {
                ui.horizontal(|ui| {
                    heading(ui, "All strings");
                    ui.label("filter:");
                    ui.add(egui::TextEdit::singleline(filter).desired_width(220.0).hint_text("type to search"));
                    if !filter.is_empty() && ui.small_button("clear").clicked() { filter.clear(); }
                });
                let all_id = egui::Id::new("str_show_all");
                let mut show_all: bool = ui.data(|d| d.get_temp(all_id)).unwrap_or(false);
                boxed_checkbox(ui, &mut show_all, "show all (including byte runs that are not words)");
                ui.data_mut(|d| d.insert_temp(all_id, show_all));
                let f = filter.to_lowercase();
                let found: Vec<&strings::Found> = a.strings.iter().filter(|s| s.text.chars().count() >= STRINGS_MIN).collect();
                let hidden = if show_all { 0 } else { found.iter().filter(|s| !wordlike(&s.text)).count() };
                let rows: Vec<&strings::Found> = found.iter().copied().filter(|s| (show_all || wordlike(&s.text)) && (f.is_empty() || s.text.to_lowercase().contains(&f))).collect();
                ui.label(RichText::new(strings_count_line(rows.len(), found.len(), hidden)).size(11.0).color(muted()));
                wrap_mono(ui, &strings_coverage_line(found.len(), a.parsed.bytes.len()), 11.0, muted());
                table_header(ui, &["offset     section   enc    string"]);
                let rh = 16.0;
                let h = (ui.available_height() - 24.0).max(120.0);
                egui::ScrollArea::vertical().id_salt("str_rows").max_height(h).auto_shrink([false, false]).show_rows(ui, rh, rows.len(), |ui, range| {
                    for s in &rows[range] {
                        let sec = a.parsed.sections.iter()
                            .find(|sec| s.offset >= sec.raw_offset as usize && s.offset < (sec.raw_offset + sec.raw_size) as usize)
                            .map(|sec| sec.name.clone())
                            .unwrap_or_else(|| "-".into());
                        ui.label(RichText::new(format!("{:#08x} {:<9} {:<6} {}", s.offset, fit_col(&sec, 9), s.encoding, trunc(&s.text, 200))).monospace().size(12.0));
                    }
                });
            });
        });
    });
}

impl App {
    fn tab_live(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            heading(ui, "Live network connections");
            if ui.button("⟳ refresh").clicked() {
                self.refresh_live();
            }
            ui.label(RichText::new(format!("updated {}s ago", self.last_live_refresh.elapsed().as_secs())).size(11.0).color(Color32::from_rgb(0x6a, 0x77, 0x88)));
        });
        ui.label(RichText::new("running processes on THIS machine — the analyzed file was never executed").size(11.0).italics().color(Color32::from_rgb(0x6a, 0x77, 0x88)));
        ui.horizontal(|ui| {
            ui.label("filter:");
            ui.text_edit_singleline(&mut self.conn_filter);
        });
        ui.separator();
        let f = self.conn_filter.to_lowercase();
        egui::ScrollArea::vertical().show(ui, |ui| {
            card(ui, |ui| {
            egui::Grid::new("conns").striped(true).show(ui, |ui| {
                for c in ["pid", "process", "proto", "local", "remote", "state"] {
                    ui.label(RichText::new(c).color(ACCENT).strong().monospace());
                }
                ui.end_row();
                for c in self.conns.iter().filter(|c| {
                    f.is_empty()
                        || c.process.to_lowercase().contains(&f)
                        || c.local.contains(&f)
                        || c.remote.contains(&f)
                        || c.state.to_lowercase().contains(&f)
                }) {
                    let pid_txt = RichText::new(c.pid.to_string()).monospace();
                    if ui.add(egui::Label::new(pid_txt).sense(Sense::click())).on_hover_text("click to inspect memory").clicked() {
                        self.selected_pid = Some(c.pid);
                        self.mem_map = sys::memory_map(c.pid);
                        self.mem_bytes = None;
                        self.mem_error = None;
                        self.tab = Tab::Memory;
                    }
                    ui.label(RichText::new(&c.process).monospace());
                    ui.label(RichText::new(&c.protocol).monospace());
                    ui.label(RichText::new(&c.local).monospace());
                    ui.label(RichText::new(&c.remote).monospace().color(if c.remote.starts_with('*') || c.remote.ends_with(":0") { Color32::from_rgb(0x6a, 0x77, 0x88) } else { WARN }));
                    let col = match c.state.as_str() {
                        "ESTABLISHED" => GOOD,
                        "LISTEN" => ACCENT,
                        "-" => Color32::from_rgb(0x6a, 0x77, 0x88),
                        _ => WARN,
                    };
                    ui.label(RichText::new(&c.state).monospace().color(col));
                    ui.end_row();
                }
            });
            });
        });
    }

    fn poll_rules(&mut self) {
        if let Some(rx) = &self.rules_pending {
            if let Ok(r) = rx.try_recv() {
                self.rules_out = Some(r);
                self.rules_pending = None;
            }
        }
    }

    /// Automatic payload decode: the same engine as `don FILE decode`, run on
    /// demand so the window never guesses a scheme on its own.
    fn tab_decode(&mut self, ui: &mut egui::Ui) {
        if let Some(rx) = &self.decode_pending {
            match rx.try_recv() {
                Ok(r) => {
                    self.decode_out = Some(r);
                    self.decode_pending = None;
                }
                Err(mpsc::TryRecvError::Empty) => {
                    ui.ctx().request_repaint_after(std::time::Duration::from_millis(200));
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.decode_out = Some(Err("the decode run stopped unexpectedly".into()));
                    self.decode_pending = None;
                }
            }
        }
        ui.horizontal(|ui| {
            heading(ui, "Decode payload");
            let busy = self.decode_pending.is_some();
            let can_run = self.analysis.is_some();
            if ui
                .add_enabled(can_run && !busy, egui::Button::new("try to decode"))
                .on_hover_text("compression, base64/hex, XOR, RC4, AES, ChaCha20 and TEA family, layer after layer")
                .clicked()
            {
                if let Some(a) = &self.analysis {
                    let path = std::path::PathBuf::from(&a.file);
                    let (tx, rx) = mpsc::channel();
                    std::thread::spawn(move || {
                        let r = std::fs::read(&path)
                            .map_err(|e| format!("cannot read {}: {e}", path.display()))
                            .and_then(|bytes| {
                                let parsed = crate::pe_info::parse(bytes.clone()).ok();
                                Ok(crate::autodecode::decode_file(&bytes, parsed.as_ref()))
                            });
                        let _ = tx.send(r);
                    });
                    self.decode_pending = Some(rx);
                    self.decode_out = None;
                    self.decode_msg = None;
                }
            }
            if busy {
                ui.spinner();
                ui.label(RichText::new("trying the schemes, bounded in time").size(11.0).color(muted()));
            }
        });
        ui.add_space(6.0);
        if let Some(m) = &self.decode_msg {
            ui.label(RichText::new(m).color(GOOD));
            ui.add_space(4.0);
        }
        match &self.decode_out {
            None => {
                ui.label(
                    RichText::new(if self.analysis.is_some() {
                        "try to decode an encrypted or compressed payload inside this file"
                    } else {
                        "open a file first"
                    })
                    .color(muted()),
                );
            }
            Some(Err(e)) => {
                ui.label(RichText::new(format!("decode: {e}")).color(BAD));
            }
            Some(Ok(r)) if r.layers.is_empty() => {
                ui.horizontal(|ui| {
                    chip(ui, "nothing decoded", muted());
                    ui.label(RichText::new("no scheme produced readable output from any region").color(fg()));
                });
                if let Some(g) = &r.gave_up {
                    ui.label(RichText::new(format!("({g})")).size(11.5).color(muted()));
                }
            }
            Some(Ok(r)) => {
                let bytes = crate::autodecode::last_bytes(r);
                ui.horizontal(|ui| {
                    chip(ui, &format!("{} layer(s)", r.layers.len()), ACCENT);
                    ui.label(RichText::new(format!("from {}", r.region)).color(fg()));
                    if let Some(b) = &bytes {
                        if ui.button("save recovered bytes\u{2026}").clicked() {
                            if let Some(p) = rfd::FileDialog::new().set_file_name("recovered.bin").save_file() {
                                self.decode_msg = Some(match std::fs::write(&p, b) {
                                    Ok(_) => format!("wrote {} byte(s) to {}", b.len(), p.display()),
                                    Err(e) => format!("could not write {}: {e}", p.display()),
                                });
                            }
                        }
                    }
                });
                ui.add_space(4.0);
                for (i, l) in r.layers.iter().enumerate() {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(format!("layer {}", i + 1)).strong().color(ACCENT));
                        ui.label(RichText::new(&l.method).color(fg()));
                        if !l.key.is_empty() {
                            wrap_mono(ui, &format!("key {}", l.key), 11.5, muted());
                        }
                        ui.label(
                            RichText::new(format!("{} -> {} bytes, confidence {}", l.in_len, l.out_len, l.score))
                                .size(11.5)
                                .color(muted()),
                        );
                    });
                }
                if let Some(a) = &r.artifact {
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        chip(ui, a.kind, GOOD);
                        ui.label(RichText::new(format!("{} bytes", a.size)).color(fg()));
                    });
                    if !a.sha_hint.is_empty() {
                        ui.label(RichText::new(&a.sha_hint).size(11.5).color(muted()));
                    }
                    if !a.indicators.is_empty() {
                        ui.add_space(4.0);
                        ui.label(RichText::new("indicators").size(12.0).color(muted()));
                        for i in &a.indicators {
                            wrap_mono(ui, &format!("    - {i}"), 11.5, fg());
                        }
                    }
                }
                ui.add_space(6.0);
                ui.label(
                    RichText::new("decoded in memory and re-read statically; nothing was executed")
                        .size(11.0)
                        .color(muted()),
                );
            }
        }
    }

    /// Capa rules: run the vendored rule set (or a folder the user picks) over
    /// the opened file and list what matched. The rule engine is in crate::capa.
    fn tab_capa(&mut self, ui: &mut egui::Ui) {
        if let Some(rx) = &self.capa_pending {
            match rx.try_recv() {
                Ok(r) => {
                    self.capa_out = Some(r);
                    self.capa_pending = None;
                }
                Err(mpsc::TryRecvError::Empty) => {
                    ui.ctx().request_repaint_after(std::time::Duration::from_millis(200));
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.capa_out = Some(Err("capa run stopped unexpectedly".into()));
                    self.capa_pending = None;
                }
            }
        }
        ui.horizontal(|ui| {
            heading(ui, "Capa");
            let busy = self.capa_pending.is_some();
            let can_run = self.analysis.is_some();
            if ui
                .add_enabled(can_run && !busy, egui::Button::new("run capa"))
                .on_hover_text("match the capa rule set against this file")
                .clicked()
            {
                if let Some(a) = &self.analysis {
                    let path = std::path::PathBuf::from(&a.file);
                    let dir = if self.capa_dir.trim().is_empty() {
                        None
                    } else {
                        Some(std::path::PathBuf::from(self.capa_dir.clone()))
                    };
                    let (tx, rx) = mpsc::channel();
                    std::thread::spawn(move || {
                        let _ = tx.send(crate::capa::run(&path, dir.as_deref()));
                    });
                    self.capa_pending = Some(rx);
                    self.capa_out = None;
                }
            }
            if busy {
                ui.spinner();
            }
            if ui
                .button("choose rules folder\u{2026}")
                .on_hover_text("a folder of capa .yml rules, subfolders included")
                .clicked()
            {
                if let Some(d) = rfd::FileDialog::new().set_title("choose a folder of capa rules").pick_folder() {
                    self.capa_dir = d.display().to_string();
                    self.capa_out = None;
                }
            }
            if !self.capa_dir.is_empty() {
                if ui.small_button("use bundled rules").clicked() {
                    self.capa_dir.clear();
                    self.capa_out = None;
                }
                ui.label(RichText::new(&self.capa_dir).size(11.0).color(Color32::from_rgb(0x6a, 0x77, 0x88)))
                    .on_hover_text(&self.capa_dir);
            } else {
                ui.label(RichText::new("bundled rule set").size(11.0).color(Color32::from_rgb(0x6a, 0x77, 0x88)));
            }
        });
        ui.add_space(6.0);

        match &self.capa_out {
            None => {
                card(ui, |ui| {
                    ui.label(
                        RichText::new(if self.analysis.is_some() {
                            "run the rule set to see which behaviours the file carries"
                        } else {
                            "open a Windows program first"
                        })
                        .color(Color32::from_rgb(0x6a, 0x77, 0x88)),
                    );
                });
            }
            Some(Err(e)) => {
                ui.label(RichText::new(format!("capa: {e}")).color(BAD));
            }
            Some(Ok(v)) => {
                let n = v.hits.len();
                let summary = format!(
                    "{} rule(s) matched out of {} loaded{}",
                    n,
                    v.loaded,
                    if v.skipped.is_empty() { String::new() } else { format!(", {} skipped", v.skipped.len()) }
                );
                ui.label(RichText::new(summary).strong().color(if n > 0 { fg() } else { Color32::from_rgb(0x6a, 0x77, 0x88) }));
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label("filter:");
                    ui.add(egui::TextEdit::singleline(&mut self.capa_filter).desired_width(220.0).hint_text("rule name, namespace, description"));
                });
                ui.add_space(4.0);
                let q = self.capa_filter.to_lowercase();
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                    let mut shown = 0usize;
                    for h in &v.hits {
                        let hay = format!("{} {} {}", h.name, h.namespace, h.description).to_lowercase();
                        if !q.is_empty() && !hay.contains(&q) {
                            continue;
                        }
                        shown += 1;
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new(&h.name).strong().color(ACCENT));
                            ui.label(RichText::new(format!("{} / {}", h.namespace, h.scope)).size(11.0).color(Color32::from_rgb(0x6a, 0x77, 0x88)));
                        });
                        if !h.description.is_empty() {
                            ui.label(RichText::new(&h.description).size(12.0));
                        }
                        if !h.mbc.is_empty() {
                            ui.label(RichText::new(format!("MBC: {}", h.mbc.join(", "))).size(11.0).color(Color32::from_rgb(0x8a, 0x94, 0xa6)));
                        }
                        ui.add_space(6.0);
                    }
                    if shown == 0 {
                        ui.label(RichText::new("no rule matched").color(Color32::from_rgb(0x6a, 0x77, 0x88)));
                    }
                });
            }
        }
    }

    fn tab_rules(&mut self, ui: &mut egui::Ui) {
        self.poll_rules();
        if let Some(rx) = &self.rules_yara_pending {
            if let Ok(r) = rx.try_recv() {
                self.rules_yara_out = Some(r);
                self.rules_yara_pending = None;
            }
        }
        if self.rules_yara_pending.is_some() { ui.ctx().request_repaint_after(std::time::Duration::from_millis(200)); }
        if self.rules_pending.is_some() {
            ui.ctx().request_repaint_after(std::time::Duration::from_millis(200));
        }
        ui.horizontal(|ui| {
            heading(ui, "Rules (YARA)");
            if ui.button("choose .yar/.rules file\u{2026}").clicked() {
                if let Some(p) = rfd::FileDialog::new()
                    .add_filter("rules", &["yar", "rules", "txt"])
                    .pick_file()
                {
                    self.rules_path = p.display().to_string();
                    self.rules_out = None;
                }
            }
            if !self.rules_path.is_empty() {
                if ui.small_button("use default set").clicked() {
                    self.rules_path.clear();
                    self.rules_out = None;
                }
                ui.label(RichText::new(&self.rules_path).size(11.0).color(Color32::from_rgb(0x6a, 0x77, 0x88)));
            }
            if ui.button("choose rules folder\u{2026}").on_hover_text("every .yar / .yara file under the folder, subfolders included").clicked() {
                if let Some(d) = rfd::FileDialog::new().set_title("choose a folder of .yar / .yara rules").pick_folder() {
                    self.rules_dir = d.display().to_string();
                    self.rules_yara = true;
                    self.rules_out = None;
                    self.rules_yara_out = None;
                }
            }
            if !self.rules_dir.is_empty() {
                if ui.small_button("clear folder").clicked() {
                    self.rules_dir.clear();
                    self.rules_yara_out = None;
                }
                ui.label(RichText::new(&self.rules_dir).size(11.0).color(Color32::from_rgb(0x6a, 0x77, 0x88))).on_hover_text(&self.rules_dir);
            }
            if boxed_checkbox(ui, &mut self.rules_yara, "full YARA engine")
                .on_hover_text("compile the rules with yara-x (the real YARA language) instead of the built-in subset matcher")
                .changed()
            {
                self.rules_out = None;
                self.rules_yara_out = None;
            }
            let running = self.rules_pending.is_some();
            if ui.add_enabled(!running, egui::Button::new("\u{25b6}  run")).clicked() {
                self.rules_out = None;
                self.start_rules();
            }
            if running {
                ui.label(RichText::new("scanning...").size(11.0).color(muted()));
            }
        });
        let note = if self.rules_yara || !self.rules_dir.is_empty() {
            "full YARA engine (yara-x): the real YARA language, including the pe/hash/math modules. A rule file that fails to compile is listed and skipped; the rest still run."
        } else {
            "own engine, YARA subset: text/nocase/wide, hex ??, regex-lite (. .* \\xNN); conditions: any/all/N of, and/or/not, filesize, pe.imports, pe.number_of_sections. Hits are byte/import matches - heuristics, not proof."
        };
        ui.label(RichText::new(note).size(11.0).italics().color(Color32::from_rgb(0x6a, 0x77, 0x88)));
        if self.rules_yara || !self.rules_dir.is_empty() {
            egui::ScrollArea::vertical().show(ui, |ui| {
                card(ui, |ui| {
                    match &self.rules_yara_out {
                        None if self.rules_yara_pending.is_some() => {
                            ui.label("compiling the rules and scanning - this runs off the UI thread; results appear here");
                        }
                        None => {
                            let what = if self.rules_dir.is_empty() { "the bundled ruleset".to_string() } else { format!("every rule file under {}", self.rules_dir) };
                            ui.label(format!("press run - {what} is compiled once, then run against this file"));
                        }
                        Some(Err(e)) => { ui.label(RichText::new(format!("error: {e}")).color(BAD)); }
                        Some(Ok(r)) => {
                            let head = if r.matches.is_empty() {
                                format!("no rule matched - {} rule(s) from {} file(s)", r.rule_count, r.files)
                            } else {
                                format!("{} rule(s) matched - {} rule(s) loaded from {} file(s)", r.matches.len(), r.rule_count, r.files)
                            };
                            ui.label(RichText::new(head).size(14.0).color(if r.matches.is_empty() { GOOD } else { fg() }).strong());
                            ui.label(RichText::new(&r.origin).size(11.0).color(muted()));
                            ui.add_space(6.0);
                            for m in &r.matches {
                                let scol = match m.severity.to_ascii_lowercase().as_str() {
                                    "critical" | "high" => BAD,
                                    "medium" | "moderate" => WARN,
                                    "low" => ACCENT,
                                    _ => muted(),
                                };
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(format!("[{}]", m.severity)).color(scol).size(12.0).strong());
                                    ui.label(RichText::new(&m.rule).size(14.0).strong());
                                    ui.label(RichText::new(&m.namespace).size(11.0).color(muted()));
                                });
                                if !m.description.is_empty() {
                                    ui.label(RichText::new(&m.description).size(12.0).color(muted()));
                                }
                                if !m.tags.is_empty() {
                                    ui.label(RichText::new(format!("tags: {}", m.tags.join(", "))).size(11.0).color(muted()));
                                }
                                for sh in m.strings.iter().take(6) {
                                    ui.label(RichText::new(format!("    {} at {:#x}: {}", sh.id, sh.offset, sh.data)).monospace().size(11.5));
                                }
                                if m.strings.len() > 6 {
                                    ui.label(RichText::new(format!("    ... {} more match(es)", m.strings.len() - 6)).size(11.0).color(muted()));
                                }
                                ui.add_space(6.0);
                            }
                            if !r.errors.is_empty() {
                                ui.add_space(6.0);
                                ui.label(RichText::new(format!("{} rule file(s) did not compile:", r.errors.len())).size(12.0).color(WARN).strong());
                                for e in &r.errors {
                                    ui.label(RichText::new(e).size(11.5).color(muted()));
                                }
                            }
                        }
                    }
                });
            });
            return;
        }
        egui::ScrollArea::vertical().show(ui, |ui| {
            card(ui, |ui| {
            match &self.rules_out {
                None if self.rules_pending.is_some() => { ui.label("scanning - this runs off the UI thread; results appear here"); }
                None => { ui.label("press run - with no file chosen, the default ruleset runs (bundled heuristics + 2600+ community rules, attribution kept)"); }
                Some(Err(e)) => { ui.label(RichText::new(format!("error: {e}")).color(BAD)); }
                Some(Ok((ms, origin))) => {
                    let (w, label) = rules::verdict(ms);
                    let col = match label { "high" => BAD, "suspicious" => WARN, "low" => ACCENT, _ => GOOD };
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(format!("verdict: {label}")).size(15.0).color(col).strong());
                        ui.label(RichText::new(format!("weight {w}/100 - heuristic, from {} match(es) against {origin}", ms.len())).size(11.5).color(muted()));
                    });
                    ui.add_space(6.0);
                    if ms.is_empty() {
                        ui.label(RichText::new("no rules matched").color(GOOD));
                    }
                    for m in ms {
                        let scol = match m.severity.as_str() { "high" => BAD, "warn" => WARN, _ => ACCENT };
                        ui.label(RichText::new(format!("[{}] {}  (+{} weight)", m.severity, m.rule, m.weight)).color(scol).size(14.0));
                        if !m.description.is_empty() {
                            ui.label(RichText::new(format!("    {}", m.description)).size(12.0).color(muted()));
                        }
                        for s in &m.matched_strings {
                            ui.label(RichText::new(format!("    - matched string id: ${s}")).monospace().size(12.0));
                        }
                        ui.add_space(6.0);
                    }
                }
            }
            });
        });
    }

    fn start_rules_yara(&mut self) {
        let Some(a) = &self.analysis else {
            self.rules_yara_out = Some(Err("open a file first".into()));
            return;
        };
        let file = a.file.clone();
        let dir = self.rules_dir.clone();
        let single = self.rules_path.clone();
        self.rules_yara_out = None;
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let engine = if !dir.is_empty() {
                crate::yara_engine::load_dir(std::path::Path::new(&dir))
            } else if !single.is_empty() {
                match std::fs::read_to_string(&single) {
                    Ok(t) => crate::yara_engine::load_source(&single, &t),
                    Err(e) => Err(e.to_string()),
                }
            } else {
                crate::yara_engine::load_source("bundled", &rules::default_ruleset())
            };
            let r = engine.and_then(|e| crate::yara_engine::scan_path(&e, std::path::Path::new(&file)));
            let _ = tx.send(r);
        });
        self.rules_yara_pending = Some(rx);
    }

    fn start_rules(&mut self) {
        if self.rules_yara || !self.rules_dir.is_empty() {
            self.start_rules_yara();
            return;
        }
        let Some(a) = &self.analysis else {
            self.rules_out = Some(Err("open a file first".into()));
            return;
        };
        let file = a.file.clone();
        let (text, origin) = if self.rules_path.is_empty() {
            (rules::default_ruleset(), "default ruleset: bundled heuristics + community (signature-base DRL-1.1, Elastic 2.0)".to_string())
        } else {
            match std::fs::read_to_string(&self.rules_path) {
                Ok(t) => (t, self.rules_path.clone()),
                Err(e) => {
                    self.rules_out = Some(Err(e.to_string()));
                    return;
                }
            }
        };
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let r = std::fs::read(&file)
                .map_err(|e| e.to_string())
                .and_then(|b| pe_info::parse(b).map_err(|e| e.to_string()))
                .and_then(|p| rules::match_rules(&p.bytes, &text, Some(&p)).map(|m| (m, origin)));
            let _ = tx.send(r);
        });
        self.rules_pending = Some(rx);
    }

    fn start_emulation(&mut self) {
        let Some(a) = &self.analysis else {
            self.emu_out = Some(Err("open a file first".into()));
            return;
        };
        let file = a.file.clone();
        const EMU_STEPS_CAP: u64 = 2_000_000_000;
        let raw = self.emu_steps.trim().replace(['_', ',', ' '], "");
        let (steps, note) = match raw.parse::<u64>() {
            Ok(n) if n > EMU_STEPS_CAP => (EMU_STEPS_CAP, Some(format!("the steps field asked for {n}; capped at {EMU_STEPS_CAP} so a runaway run cannot hang the window"))),
            Ok(0) => (1_000_000, Some("the steps field was 0, which would stop before the first instruction; using 1000000".to_string())),
            Ok(n) => (n, None),
            Err(_) => (1_000_000, Some(format!("the steps field {:?} is not a number; using 1000000", self.emu_steps))),
        };
        self.emu_note = note;
        let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        self.emu_cancel = Some(cancel.clone());
        let patches = self.emu_patch;
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let r = std::fs::read(&file)
                .map_err(|e| e.to_string())
                .and_then(|b| pe_info::parse(b).map_err(|e| e.to_string()))
                .and_then(|p| emu::Emu::load(&p, steps))
                .map(|e| e.with_anti_analysis(patches))
                .map(|mut e| { e.set_cancel(cancel); e.run() });
            let _ = tx.send(r);
        });
        self.emu_pending = Some(rx);
    }

    fn tab_sandbox(&mut self, ui: &mut egui::Ui) {
        // collect a finished run
        if let Some(rx) = &self.emu_pending {
            if let Ok(r) = rx.try_recv() {
                self.emu_out = Some(r);
                self.emu_pending = None;
            }
        }
        if self.emu_pending.is_some() {
            ui.ctx().request_repaint_after(std::time::Duration::from_millis(200));
        }
        ui.horizontal(|ui| {
            heading(ui, "Sandbox (mini VM)");
            ui.label(RichText::new("steps:").size(12.0).color(muted()));
            ui.add(egui::TextEdit::singleline(&mut self.emu_steps).desired_width(90.0));
            ui.checkbox(&mut self.emu_patch, "anti-analysis patches")
                .on_hover_text("on: every anti-debug and anti-VM check is answered the way a clean machine answers, so a sample that detects analysis still runs. off: the analysed-process answers, so the report shows the checks firing. The report names every check either way.");
            let running = self.emu_pending.is_some();
            if ui.add_enabled(!running, egui::Button::new(if running { "running\u{2026}" } else { "\u{25b6}  emulate" })).clicked() {
                self.emu_out = None;
                self.start_emulation();
            }
            let unpacking = self.unpack_pending.is_some();
            if ui.add_enabled(!unpacking && !running, egui::Button::new(RichText::new("Unpack").strong())).on_hover_text("unpack this file and write <name>_unpacked next to it - same path as the Packers tab").clicked() {
                if let Some(a) = &self.analysis {
                    let file = a.file.clone();
                    let (tx, rx) = mpsc::channel();
                    std::thread::spawn(move || { let _ = tx.send(crate::unpack::unpack_for_gui_output(&file)); });
                    self.unpack_pending = Some(rx);
                    self.unpack_out = None;
                }
            }
            if unpacking {
                ui.spinner();
            }
            if running {
                if ui.button("\u{25a0} stop").clicked() {
                    if let Some(c) = &self.emu_cancel {
                        c.store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                }
            }
        });
        if let Some(n) = &self.emu_note {
            ui.label(RichText::new(n.as_str()).size(11.5).color(WARN));
        }
        if let Some(Ok(m)) = &self.unpack_out {
            for (i, line) in m.text.lines().enumerate() {
                wrap_mono(ui, &line, 12.0, if i == 0 { GOOD } else { fg() });
            }
        }
        if let Some(Err(e)) = &self.unpack_out {
            for (i, line) in e.lines().enumerate() {
                wrap_mono(ui, &line, 12.0, if i == 0 { BAD } else { muted() });
            }
        }
        ui.label(RichText::new("interpreted instruction-by-instruction in software - the sample NEVER executes natively. Files, registry, network and processes are ALL fake, in-memory decoys (fake browser logins, wallet.dat, passwords.txt). Coverage is a subset: unsupported instructions stop the run and are reported. This is observation, not a safety guarantee for arbitrary malware - use a real VM for real samples.").size(11.0).italics().color(WARN));
        egui::ScrollArea::vertical().show(ui, |ui| {
            match &self.emu_out {
                None => {
                    if self.emu_pending.is_some() {
                        ui.label("emulating\u{2026}");
                    } else {
                        ui.label("press emulate");
                    }
                }
                Some(Err(e)) => { ui.label(RichText::new(format!("error: {e}")).color(BAD)); }
                Some(Ok(r)) => {
                    card(ui, |ui| {
                        card_title(ui, "chip", "Outcome", None);
                        ui.label(RichText::new(format!("stopped: {}", r.stop_reason)).color(ACCENT));
                        let dlls: std::collections::HashSet<&str> = r.api_calls.iter().map(|c| c.dll.as_str()).collect();
                        ui.label(RichText::new(format!("coverage: {} API calls across {} DLLs | {} file ops | {} registry ops | {} network attempts | {} mutex(es) | {} process events | {} unsupported (coverage limits) | {} chain(s)", r.api_calls.len(), dlls.len(), r.files.len(), r.registry.len(), r.network.len(), r.mutexes.len(), r.processes.len(), r.unsupported.len(), r.chains.len())).size(11.0).color(muted()));
                        for s in &r.summary {
                            let col = if s.contains("STEALER") || s.contains("persistence") || s.contains("unpacking") { WARN } else { fg() };
                            ui.label(RichText::new(s).size(12.5).color(col));
                        }
                    });
                    if !r.anti_analysis.is_empty() {
                        card(ui, |ui| {
                            card_title(ui, "shield", if r.anti_analysis_patched { "Anti-analysis checks (answered as a clean machine)" } else { "Anti-analysis checks (answered as an analysed process)" }, Some(r.anti_analysis.len()));
                            for h in &r.anti_analysis {
                                let col = match h.modelled {
                                    crate::antianalysis::Modelled::Yes => fg(),
                                    crate::antianalysis::Modelled::NotMeasured => WARN,
                                };
                                wrap_mono(ui, &format!("[{}] {}: {} -> {} [{}]", h.step, h.id, h.check, h.returned, h.modelled.label()), 11.5, col);
                            }
                            ui.label(RichText::new("not measured means the emulator cannot produce this value: it is a gap, not a pass. `don <file> anti-analysis` runs the file both ways and compares them.").size(11.0).italics().color(muted()));
                        });
                    }
                    if !r.chains.is_empty() {
                        card(ui, |ui| {
                            card_title(ui, "warn", "Behavior chains (multi-step patterns)", Some(r.chains.len()));
                            for c in &r.chains {
                                wrap_mono(ui, &c, 11.5, BAD);
                            }
                        });
                    }
                    if !r.watchdog.is_empty() {
                        card(ui, |ui| {
                            card_title(ui, "shield", "Watchdog - everything the program asked the OS for, in order", Some(r.watchdog.len()));
                            for e in r.watchdog.iter().take(200) {
                                let col = match e.kind {
                                    crate::watchdog::Kind::File => Color32::from_rgb(0x58, 0xa6, 0xff),
                                    crate::watchdog::Kind::Registry => ACCENT2,
                                    crate::watchdog::Kind::Network => ACCENT,
                                    crate::watchdog::Kind::Process | crate::watchdog::Kind::Thread => BAD,
                                    crate::watchdog::Kind::Memory => WARN,
                                    _ => GOOD,
                                };
                                ui.horizontal(|ui| {
                                    wrap_mono(ui, &format!("{:<8}", e.kind.label()), 11.0, col);
                                    let mut line = format!("[{}] {}", e.step, e.op);
                                    if !e.target.is_empty() {
                                        line.push_str("  ");
                                        line.push_str(&e.target);
                                    }
                                    if !e.detail.is_empty() {
                                        line.push_str("  ");
                                        line.push_str(&e.detail);
                                    }
                                    ui.label(RichText::new(line).monospace().size(11.5));
                                });
                            }
                            if r.watchdog.len() > 200 {
                                ui.label(RichText::new(format!("\u{2026} {} more", r.watchdog.len() - 200)).color(muted()));
                            }
                            if r.watchdog_dropped > 0 {
                                ui.label(RichText::new(format!("{} events dropped past the cap", r.watchdog_dropped)).color(muted()));
                            }
                        });
                    }
                    if !r.unpack_events.is_empty() {
                        card(ui, |ui| {
                            card_title(ui, "warn", "Unpacking / decoding in memory", Some(r.unpack_events.len()));
                            for e in &r.unpack_events {
                                wrap_mono(ui, &e, 11.5, WARN);
                            }
                        });
                    }
                    if !r.mem_events.is_empty() {
                        card(ui, |ui| {
                            card_title(ui, "grid", "Memory activity", Some(r.mem_events.len()));
                            for e in r.mem_events.iter().take(80) {
                                ui.label(RichText::new(format!("{:<14} {:#012x} {:>8} bytes  {}", fit_col(&e.op, 14), e.addr, e.size, e.detail)).monospace().size(11.5));
                            }
                            if r.mem_events.len() > 80 {
                                ui.label(RichText::new(format!("\u{2026} {} more", r.mem_events.len() - 80)).color(muted()));
                            }
                        });
                    }
                    if !r.files.is_empty() {
                        card(ui, |ui| {
                            card_title(ui, "down", "Fake filesystem activity", Some(r.files.len()));
                            for f in &r.files {
                                let bait = f.detail.contains("BAIT") || f.detail.contains("STEALER");
                                wrap_mono(ui, &format!("{:<12} {} {}", fit_col(&f.op, 12), f.path, f.detail), 11.5, if bait { BAD } else { fg() });
                            }
                        });
                    }
                    if !r.registry.is_empty() {
                        card(ui, |ui| {
                            card_title(ui, "gear", "Fake registry activity", Some(r.registry.len()));
                            for e in &r.registry {
                                let run = e.key.contains("CurrentVersion\\Run");
                                wrap_mono(ui, &format!("{:<18} {} {}", fit_col(&e.op, 18), e.key, e.detail), 11.5, if run { WARN } else { fg() });
                            }
                        });
                    }
                    if !r.network.is_empty() {
                        card(ui, |ui| {
                            card_title(ui, "nodes", "Network attempts (fake - nothing left the machine)", Some(r.network.len()));
                            for e in &r.network {
                                wrap_mono(ui, &format!("{:<14} {} {}", fit_col(&e.op, 14), e.target, e.detail), 11.5, ACCENT);
                            }
                        });
                    }
                    if !r.processes.is_empty() {
                        card(ui, |ui| {
                            card_title(ui, "warn", "Process / injection primitives (fake)", Some(r.processes.len()));
                            for e in &r.processes {
                                wrap_mono(ui, &e, 11.5, WARN);
                            }
                        });
                    }
                    if !r.mutexes.is_empty() {
                        card(ui, |ui| {
                            card_title(ui, "shield", "Mutexes", Some(r.mutexes.len()));
                            for m in &r.mutexes {
                                ui.label(RichText::new(m).monospace().size(11.5));
                            }
                        });
                    }
                    card(ui, |ui| {
                        card_title(ui, "quote", "API trace", Some(r.api_calls.len()));
                        ui.horizontal_wrapped(|ui| {
                            for (k, _) in API_CATS {
                                let on = self.emu_cat == *k;
                                if ui.selectable_label(on, *k).clicked() {
                                    self.emu_cat = (*k).to_string();
                                }
                            }
                            ui.add(egui::TextEdit::singleline(&mut self.emu_filter).hint_text("filter text").desired_width(140.0));
                        });
                        let ft = self.emu_filter.to_lowercase();
                        let mut shown = 0usize;
                        for c in &r.api_calls {
                            let cat = api_category(&c.name);
                            if self.emu_cat != "all" && self.emu_cat != cat {
                                continue;
                            }
                            let line = format!("[{}] {}!{}({}) -> {}", c.step, c.dll, c.name, c.args, c.ret);
                            if !ft.is_empty() && !line.to_lowercase().contains(&ft) {
                                continue;
                            }
                            shown += 1;
                            ui.horizontal(|ui| {
                                wrap_mono(ui, &format!("{:<8}", cat), 11.0, api_cat_color(cat));
                                ui.label(RichText::new(line).monospace().size(11.5));
                            });
                        }
                        ui.label(RichText::new(format!("showing {} of {}", shown, r.api_calls.len())).size(11.0).color(muted()));
                        if r.trace_capped {
                            ui.label(RichText::new("\u{2026} trace capped at 5000 entries").color(muted()));
                        }
                    });
                    if !r.unsupported.is_empty() {
                        card(ui, |ui| {
                            card_title(ui, "warn", "Coverage limits hit", Some(r.unsupported.len()));
                            for u in r.unsupported.iter().take(24) {
                                wrap_mono(ui, &u, 11.5, WARN);
                            }
                        });
                    }
                }
            }
        });
    }

    fn tab_diff(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            heading(ui, "Compare two files");
            if (self.cmp_a.is_some() || self.cmp_b.is_some()) && ui.button("clear both").clicked() {
                self.cmp_a = None;
                self.cmp_b = None;
                self.diff_out = None;
            }
            ui.label(RichText::new("drop the packed file on the left and the unpacked file on the right").size(11.0).color(muted()));
        });
        if self.diff_out.is_none() && self.cmp_a.is_some() && self.cmp_b.is_some() {
            let pa = self.cmp_a.clone().unwrap_or_default();
            let pb = self.cmp_b.clone().unwrap_or_default();
            let res = (|| {
                let ba = std::fs::read(&pa).map_err(|e| e.to_string())?;
                let bb = std::fs::read(&pb).map_err(|e| e.to_string())?;
                let a = pe_info::parse(ba).map_err(|e| e.to_string())?;
                let b = pe_info::parse(bb).map_err(|e| e.to_string())?;
                Ok(diff::diff(&pa, &a, &pb, &b))
            })();
            self.diff_out = Some(res);
        }
        let d = self.diff_out.take();
        let loaded = self.analysis.as_ref().map(|a| a.file.clone());
        let mut changed = false;
        egui::ScrollArea::vertical().show(ui, |ui| {
            match &d {
                Some(Ok(dd)) => {
                    card(ui, |ui| {
                        ui.label(RichText::new(&dd.verdict_line).size(14.5).strong().color(ACCENT));
                        if dd.same_file {
                            ui.label(RichText::new("identical files (same SHA-256)").color(GOOD).size(12.0));
                        }
                    });
                    ui.add_space(6.0);
                    // every axis the comparison covers, one readable line each,
                    // so nothing the diff found stays out of sight
                    card(ui, |ui| {
                        card_title(ui, "bars", "Every axis", None);
                        for line in diff::human_lines(dd) {
                            if line.starts_with("What changed") || line.starts_with("changed:") {
                                ui.add_space(4.0);
                                ui.label(RichText::new(line).size(12.0).color(ACCENT).strong());
                            } else if line.contains("CHANGED") || line.contains("added") || line.contains("removed") {
                                wrap_mono(ui, &line, 12.0, WARN);
                            } else {
                                wrap_mono(ui, &line, 12.0, fg());
                            }
                        }
                    });
                    ui.add_space(6.0);
                }
                Some(Err(e)) => {
                    ui.label(RichText::new(format!("error: {e}")).color(BAD));
                    ui.add_space(6.0);
                }
                None => {}
            }
            ui.horizontal_top(|ui| {
                let w = ((ui.available_width() - 26.0) / 2.0).max(200.0);
                for side in 0..2 {
                    if side == 1 {
                        ui.separator();
                    }
                    ui.allocate_ui_with_layout(
                        egui::vec2(w, ui.available_height().max(420.0)),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.set_width(w);
                            self.slot_box(ui, side, &mut changed, loaded.as_deref());
                            if let Some(Ok(dd)) = &d {
                                draw_pane(ui, dd, side);
                            }
                        },
                    );
                }
            });
        });
        self.diff_out = d;
        if changed {
            self.diff_out = None;
        }
    }

    fn slot_box(&mut self, ui: &mut egui::Ui, side: usize, changed: &mut bool, loaded: Option<&str>) {
        let slot = if side == 0 { self.cmp_a.clone() } else { self.cmp_b.clone() };
        let title = if side == 0 { "file A" } else { "file B" };
        let mut pick = false;
        let mut clear = false;
        let mut use_loaded = false;
        egui::Frame::default()
            .fill(card_bg())
            .stroke(Stroke::new(1.0, if slot.is_some() { ACCENT2 } else { muted() }))
            .corner_radius(10u8)
            .inner_margin(egui::Margin::same(10))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new(title).size(11.0).color(muted()));
                match &slot {
                    Some(p) => {
                        let name = std::path::Path::new(p)
                            .file_name()
                            .map(|s| s.to_string_lossy().to_string())
                            .unwrap_or_else(|| p.clone());
                        ui.label(RichText::new(name).size(14.0).strong());
                        ui.label(RichText::new(p.as_str()).size(9.0).color(muted()));
                    }
                    None => {
                        ui.label(RichText::new("drop here").size(14.0).color(muted()));
                    }
                }
                ui.horizontal(|ui| {
                    if ui.button("choose\u{2026}").clicked() {
                        pick = true;
                    }
                    if slot.is_some() && ui.button("clear").clicked() {
                        clear = true;
                    }
                    if slot.is_none() && loaded.is_some() && ui.button("use loaded").clicked() {
                        use_loaded = true;
                    }
                });
            });
        if pick {
            if let Some(p) = rfd::FileDialog::new().pick_file() {
                let s = p.display().to_string();
                if side == 0 {
                    self.cmp_a = Some(s);
                } else {
                    self.cmp_b = Some(s);
                }
                *changed = true;
            }
        }
        if clear {
            if side == 0 {
                self.cmp_a = None;
            } else {
                self.cmp_b = None;
            }
            *changed = true;
        }
        if use_loaded {
            let s = loaded.map(|x| x.to_string());
            if side == 0 {
                self.cmp_a = s;
            } else {
                self.cmp_b = s;
            }
            *changed = true;
        }
    }

    fn tab_hex(&mut self, ui: &mut egui::Ui) {
        const PAGE: usize = 1024;
        let Some(a) = &self.analysis else {
            ui.centered_and_justified(|ui| {
                ui.label(RichText::new("open a .exe / .dll to begin").size(16.0).color(Color32::from_rgb(0x6a, 0x77, 0x88)));
            });
            return;
        };
        let total = a.parsed.bytes.len();
        let secs: Vec<(String, u32)> = a.parsed.sections.iter().map(|s| (s.name.clone(), s.raw_offset)).collect();
        let cur_sec = a.parsed.sections.iter()
            .find(|s| (s.raw_offset as usize) <= self.hex_offset && self.hex_offset < (s.raw_offset + s.raw_size) as usize)
            .map(|s| s.name.clone());
        ui.horizontal(|ui| {
            heading(ui, "Hex viewer");
            ui.label(RichText::new(format!("{total} bytes")).size(11.0).color(muted()));
            if let Some(s) = &cur_sec {
                chip(ui, s, ACCENT2);
            }
            if ui.button("\u{25c0} prev").clicked() {
                self.hex_offset = self.hex_offset.saturating_sub(PAGE);
            }
            if ui.button("next \u{25b6}").clicked() {
                self.hex_offset = (self.hex_offset + PAGE).min(total.saturating_sub(1));
            }
            wrap_mono(ui, &"offset", 11.0, muted());
            let r = ui.add(egui::TextEdit::singleline(&mut self.hex_input).desired_width(90.0).hint_text("0x0").font(egui::TextStyle::Monospace));
            if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                let t = self.hex_input.trim();
                let parsed = t.strip_prefix("0x").and_then(|h| usize::from_str_radix(h, 16).ok()).or_else(|| t.parse::<usize>().ok());
                if let Some(v) = parsed {
                    self.hex_offset = v.min(total.saturating_sub(1));
                }
            }
        });
        ui.horizontal(|ui| {
            ui.label(RichText::new("jump:").size(11.0).color(muted()));
            if ui.small_button("headers").clicked() { self.hex_offset = 0; }
            for (name, off) in &secs {
                if ui.small_button(name).clicked() { self.hex_offset = *off as usize; }
            }
        });
        // finding cross-links: raw offsets of things other tabs report
        let mut links: Vec<(String, usize)> = Vec::new();
        if let Some(off) = a.parsed.rva_to_offset(a.parsed.headers.entry_rva) {
            links.push(("entry".into(), off));
        }
        if a.parsed.import_dir != 0 {
            if let Some(off) = a.parsed.rva_to_offset(a.parsed.import_dir) {
                links.push(("imports dir".into(), off));
            }
        }
        if let Some(o) = &a.parsed.overlay {
            links.push(("overlay".into(), o.offset));
            for (off, kind) in o.embedded.iter().take(3) {
                links.push((kind.clone(), *off));
            }
        }
        if let Some(c) = a.parsed.certs.first() {
            links.push(("cert table".into(), c.file_offset as usize));
        }
        // interesting strings with file offsets, straight from the Strings tab data
        let anchors = ["http", "HKEY", "powershell", "cmd.exe /", "Software\\", ":\\"];
        let mut seen = std::collections::HashSet::new();
        for s in &a.strings {
            let lower = s.text.to_lowercase();
            if anchors.iter().any(|an| lower.contains(&an.to_lowercase())) && seen.insert(s.offset) {
                let label = trunc(&s.text, 18);
                links.push((label, s.offset));
                if links.len() > 12 { break; }
            }
        }
        if !links.is_empty() {
            ui.horizontal(|ui| {
                ui.label(RichText::new("findings:").size(11.0).color(muted()));
                for (label, off) in links {
                    if ui.small_button(&label).clicked() { self.hex_offset = off; }
                }
            });
        }
        ui.add_space(4.0);
        egui::ScrollArea::vertical().show(ui, |ui| {
            card(ui, |ui| {
                let start = self.hex_offset.min(total.saturating_sub(1));
                let end = (start + PAGE).min(total);
                let bytes = &self.analysis.as_ref().unwrap().parsed.bytes[start..end];
                let mut lines = String::new();
                for (i, chunk) in bytes.chunks(16).enumerate() {
                    let off = start + i * 16;
                    let hexpart: Vec<String> = chunk.iter().map(|b| format!("{b:02x}")).collect();
                    let ascii: String = chunk.iter().map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '\u{00b7}' }).collect();
                    lines.push_str(&format!("{off:08x}  {:<48} {}\n", hexpart.join(" "), ascii));
                }
                wrap_mono(ui, &lines, 12.0, fg());
            });
        });
    }

    fn tab_views(&mut self, ui: &mut egui::Ui) {
        // Reusable command views: runs the bundled don CLI for the open file and shows its exact
        // output - every option reachable with a control, no terminal syntax needed.
        let file = self.analysis.as_ref().map(|a| a.file.clone());
        egui::ScrollArea::vertical().show(ui, |ui| {
            heading(ui, "Command views");
            ui.label(RichText::new("runs the bundled don command-line engine on the open file and shows its exact output. Nothing from the file is ever executed. Each view has its own controls (format, target address, second file).").size(12.0).color(muted()));
            let file = match file {
                Some(f) => f,
                None if self.view_cmd == "batch" => String::new(),
                None => {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("open a file first, or use").color(muted()).size(12.0));
                        if ui.button("batch (folder)").clicked() { self.view_cmd = "batch".into(); self.view_out = None; }
                    });
                    return;
                }
            };
            ui.add_space(6.0);
            const VIEWS: &[(&str, &str)] = &[
                ("graph", "basic blocks + control-flow graph (add --dot for Graphviz)"),
                ("callgraph", "whole-file direct-call graph (add --dot for Graphviz)"),
                ("switches", "jump-table / switch-table recovery"),
                ("deadcode", "executable bytes no discovered function covers"),
                ("timeline", "build timeline: compile stamp, Rich header, certs, manifest, overlay"),
                ("xrefs", "cross-references (add --to 0xADDR to filter)"),
                ("xstrings", "single-byte-XOR encrypted string discovery"),
                ("similar", "fuzzy-hash similarity against another file (path goes in extra args)"),
                ("profile", "heuristic behavior + family guess (add --emulate for the fake-environment trace)"),
                ("ransom", "ransomware variant report: extension, note, crypto, sabotage, payment - with evidence"),
                ("known-good", "false-positive list: --add or --remove this exact file, --list to show entries"),
                ("batch", "analyze every PE in a folder: one JSON summary per file + index; optional HTML table and baseline compare"),
                ("vm-correlate", "correlate VM-run artifacts (ProcMon CSV / Regshot / dropped files) from a directory in extra args"),
            ];
            ui.horizontal_wrapped(|ui| {
                for (name, tip) in VIEWS {
                    let sel = self.view_cmd == *name;
                    if ui.selectable_label(sel, *name).on_hover_text(*tip).clicked() {
                        self.view_cmd = name.to_string();
                        self.view_out = None;
                    }
                }
            });
            ui.add_space(4.0);
            if self.view_cmd == "graph" || self.view_cmd == "callgraph" {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("format").size(11.5).color(muted()));
                    ui.selectable_value(&mut self.view_dot, false, "text summary");
                    ui.selectable_value(&mut self.view_dot, true, "Graphviz DOT (paste into Graphviz/dot)");
                });
            }
            if self.view_cmd == "xrefs" {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("target address").size(11.5).color(muted()));
                    ui.add(egui::TextEdit::singleline(&mut self.view_to).desired_width(220.0).hint_text("empty = all references; e.g. 0x140001000").font(egui::TextStyle::Monospace));
                });
            }
            if self.view_cmd == "batch" {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("folder to analyze").size(11.5).color(muted()));
                    ui.add(egui::TextEdit::singleline(&mut self.view_batch_dir).desired_width(320.0).hint_text("folder with PE files").font(egui::TextStyle::Monospace));
                    if ui.button("Browse...").clicked() {
                        if let Some(p) = rfd::FileDialog::new().pick_folder() { self.view_batch_dir = p.display().to_string(); }
                    }
                });
                ui.horizontal(|ui| {
                    ui.label(RichText::new("write HTML table to (optional)").size(11.5).color(muted()));
                    ui.add(egui::TextEdit::singleline(&mut self.view_batch_html).desired_width(300.0).hint_text("e.g. batch.html").font(egui::TextStyle::Monospace));
                });
                ui.horizontal(|ui| {
                    ui.label(RichText::new("compare with earlier batch output (optional)").size(11.5).color(muted()));
                    ui.add(egui::TextEdit::singleline(&mut self.view_batch_base).desired_width(300.0).hint_text("saved JSON-lines file").font(egui::TextStyle::Monospace));
                });
            }
            if self.view_cmd == "vm-correlate" {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("artifacts folder").size(11.5).color(muted()));
                    ui.add(egui::TextEdit::singleline(&mut self.view_dir).desired_width(320.0).hint_text("folder with ProcMon CSV / Regshot / dropped files").font(egui::TextStyle::Monospace));
                    if ui.button("Browse...").clicked() {
                        if let Some(p) = rfd::FileDialog::new().pick_folder() { self.view_dir = p.display().to_string(); }
                    }
                });
            }
            if self.view_cmd == "known-good" {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("this file").size(11.5).color(muted()));
                    let busy = self.view_pending.is_some();
                    if ui.add_enabled(!busy, egui::Button::new("mark known-good")).on_hover_text("add this exact sha256 to the false-positive list").clicked() {
                        let (tx, rx) = mpsc::channel();
                        let f = file.clone();
                        std::thread::spawn(move || { let _ = tx.send(run_cli_view(&f, "known-good", &["--add".into()])); });
                        self.view_pending = Some(rx); self.view_out = None;
                    }
                    if ui.add_enabled(!busy, egui::Button::new("remove from list")).clicked() {
                        let (tx, rx) = mpsc::channel();
                        let f = file.clone();
                        std::thread::spawn(move || { let _ = tx.send(run_cli_view(&f, "known-good", &["--remove".into()])); });
                        self.view_pending = Some(rx); self.view_out = None;
                    }
                    if ui.add_enabled(!busy, egui::Button::new("list entries")).clicked() {
                        let (tx, rx) = mpsc::channel();
                        let f = file.clone();
                        std::thread::spawn(move || { let _ = tx.send(run_cli_view(&f, "known-good", &["--list".into()])); });
                        self.view_pending = Some(rx); self.view_out = None;
                    }
                });
            }
            if self.view_cmd == "similar" {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("compare with").size(11.5).color(muted()));
                    ui.add(egui::TextEdit::singleline(&mut self.view_second).desired_width(320.0).hint_text("path to the second file").font(egui::TextStyle::Monospace));
                    if ui.button("Browse...").clicked() {
                        if let Some(p) = rfd::FileDialog::new().pick_file() { self.view_second = p.display().to_string(); }
                    }
                });
            }
            ui.horizontal(|ui| {
                ui.label(RichText::new("advanced arguments (optional)").size(11.5).color(muted()));
                ui.add(egui::TextEdit::singleline(&mut self.view_args).desired_width(300.0).hint_text("passed to don as-is").font(egui::TextStyle::Monospace));
                let busy = self.view_pending.is_some();
                if ui.add_enabled(!busy, egui::Button::new("run")).clicked() {
                    let (tx, rx) = mpsc::channel();
                    let cmd = self.view_cmd.clone();
                    let mut args: Vec<String> = Vec::new();
                    if self.view_dot && (cmd == "graph" || cmd == "callgraph") { args.push("--dot".into()); }
                    if cmd == "xrefs" && !self.view_to.trim().is_empty() { args.push("--to".into()); args.push(self.view_to.trim().into()); }
                    if cmd == "similar" && !self.view_second.trim().is_empty() { args.push(self.view_second.trim().into()); }
                    if cmd == "vm-correlate" && !self.view_dir.trim().is_empty() { args.push("--artifacts".into()); args.push(self.view_dir.trim().into()); }
                    args.extend(self.view_args.split_whitespace().map(|x| x.to_string()));
                    let mut f = file.clone();
                    if cmd == "batch" {
                        f = self.view_batch_dir.trim().to_string();
                        if !self.view_batch_html.trim().is_empty() { args.push("--html-file".into()); args.push(self.view_batch_html.trim().into()); }
                        if !self.view_batch_base.trim().is_empty() { args.push("--baseline".into()); args.push(self.view_batch_base.trim().into()); }
                    }
                    std::thread::spawn(move || { let _ = tx.send(run_cli_view(&f, &cmd, &args)); });
                    self.view_pending = Some(rx);
                    self.view_out = None;
                }
                if busy { ui.spinner(); }
                if let Some(Ok(text)) = &self.view_out {
                    if ui.button("copy").clicked() { ui.ctx().copy_text(text.clone()); }
                }
            });
            if let Some(Ok(text)) = &self.view_out {
                let text = text.clone();
                ui.horizontal(|ui| {
                    ui.label(RichText::new("save to").size(11.5).color(muted()));
                    ui.add(egui::TextEdit::singleline(&mut self.view_save_path).desired_width(420.0).hint_text("file path for the output").font(egui::TextStyle::Monospace));
                    if ui.button("Save").clicked() {
                        match std::fs::write(&self.view_save_path, &text) {
                            Ok(_) => { self.view_save_msg = Some(format!("saved {} bytes to {}", text.len(), self.view_save_path)); }
                            Err(e) => { self.view_save_msg = Some(format!("could not save: {e}")); }
                        }
                    }
                });
                if let Some(m) = &self.view_save_msg { ui.label(RichText::new(m).size(11.5).color(ACCENT)); }
            }
            ui.add_space(6.0);
            match &self.view_out {
                Some(Ok(text)) => {
                    card(ui, |ui| {
                        wrap_mono(ui, &format!("don {} {} {}", if self.view_cmd == "batch" { self.view_batch_dir.as_str() } else { file.as_str() }, self.view_cmd, self.view_args).trim_end().to_string(), 11.5, ACCENT);
                        ui.add_space(4.0);
                        wrap_mono(ui, &text, 12.0, fg());
                    });
                }
                Some(Err(e)) => { card(ui, |ui| { ui.label(RichText::new(e).color(BAD).size(12.0)); }); }
                None => { ui.label(RichText::new("pick a view, then run").color(muted()).size(12.0)); }
            }
        });
    }

    fn tab_cli(&mut self, ui: &mut egui::Ui) {
        // Every CLI command with a one-click copy button, for learning and copy-paste
        let file = self.analysis.as_ref().map(|a| a.file.clone())
            .or_else(|| self.script.as_ref().map(|(p, _, _, _, _)| p.clone()))
            .or_else(|| self.elf.as_ref().map(|(p, _, _)| p.clone()))
            .unwrap_or_else(|| "FILE".into());
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.label(RichText::new(format!("every don command. Click copy, then paste into a terminal. The open file is filled in as {file}")).size(12.0).color(muted()));
            ui.add_space(6.0);
            for cat in crate::cli_ref::CATEGORIES {
                heading(ui, cat);
                for c in crate::cli_ref::COMMANDS.iter().filter(|c| c.cat == *cat) {
                    card(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            let full = if c.args.is_empty() { format!("don {file} {}", c.name) } else { format!("don {file} {} {}", c.name, c.args) };
                            if ui.button("copy").on_hover_text("copy the full command").clicked() { ui.ctx().copy_text(full.clone()); }
                            wrap_mono(ui, &format!("{} {}", c.name, c.args).trim_end().to_string(), 12.5, Color32::from_rgb(0x7e, 0xd4, 0xfc));
                            ui.label(RichText::new(c.desc).size(11.5).color(muted()));
                        });
                    });
                }
            }
        });
    }

    fn tab_settings(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            heading(ui, "Theme");
            ui.horizontal(|ui| {
                let light = is_light();
                if ui.selectable_label(!light, "Dark").clicked() && light {
                    LIGHT.store(false, std::sync::atomic::Ordering::Relaxed);
                    apply_theme(ui.ctx());
                    self.settings_msg = Some(save_theme(false));
                }
                if ui.selectable_label(light, "Light").clicked() && !light {
                    LIGHT.store(true, std::sync::atomic::Ordering::Relaxed);
                    apply_theme(ui.ctx());
                    self.settings_msg = Some(save_theme(true));
                }
                ui.label(RichText::new("saved to the config file; DON_THEME overrides it for one run").size(11.5).color(muted()));
            });
            ui.add_space(8.0);
            heading(ui, "External tools");
            ui.label(RichText::new("don never executes the analyzed file, but two optional features use small external helper tools.\nA bundled copy in the tools/ folder next to the exe is found automatically - set a path here only if auto-detect fails.")
                .size(12.0).color(muted()));
            ui.add_space(8.0);

            card(ui, |ui| {
                card_title(ui, "box", "UPX", None);
                ui.label(RichText::new("don decodes UPX natively, including scrambled-UPX recovery - no helper needed. The official `upx -d` is an optional fallback for exotic variants (LZMA). MPRESS, ASPack and the packrec engine are also built in.").size(11.5).color(muted()));
                ui.add_space(2.0);
                match &self.resolved_upx {
                    Some(p) => { ui.horizontal(|ui| { chip(ui, "found", GOOD); wrap_mono(ui, &trunc(p, 64), 11.0, fg()); }); }
                    None => { ui.horizontal(|ui| { chip(ui, "not found", WARN); ui.label(RichText::new("optional fallback not found - native UPX decoding and the built-in unpackers (MPRESS, ASPack, packrec) all still work").size(11.0).color(muted())); }); }
                }
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    wrap_mono(ui, &"path", 11.0, muted());
                    ui.add(egui::TextEdit::singleline(&mut self.settings_upx).desired_width(360.0).hint_text("auto-detect").font(egui::TextStyle::Monospace));
                    if ui.button("Browse\u{2026}").clicked() {
                        if let Some(p) = rfd::FileDialog::new().add_filter("upx", &["exe"]).add_filter("all", &["*"]).pick_file() {
                            self.settings_upx = p.to_string_lossy().to_string();
                        }
                    }
                });
            });
            ui.add_space(6.0);

            card(ui, |ui| {
                card_title(ui, "grid", "Detect It Easy (diec)", None);
                ui.label(RichText::new("optional: adds the official DIE database on the Compiler and Packers tabs. don's built-in DIE-signature engine is always on either way.").size(11.5).color(muted()));
                ui.add_space(2.0);
                match &self.resolved_diec {
                    Some(p) => { ui.horizontal(|ui| { chip(ui, "found", GOOD); wrap_mono(ui, &trunc(p, 64), 11.0, fg()); }); }
                    None => { ui.horizontal(|ui| { chip(ui, "not found", WARN); ui.label(RichText::new("using built-in signatures (always on); set a path to add the official database").size(11.0).color(muted())); }); }
                }
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    wrap_mono(ui, &"path", 11.0, muted());
                    ui.add(egui::TextEdit::singleline(&mut self.settings_diec).desired_width(360.0).hint_text("auto-detect").font(egui::TextStyle::Monospace));
                    if ui.button("Browse\u{2026}").clicked() {
                        if let Some(p) = rfd::FileDialog::new().add_filter("diec", &["exe"]).add_filter("all", &["*"]).pick_file() {
                            self.settings_diec = p.to_string_lossy().to_string();
                        }
                    }
                });
            });
            ui.add_space(6.0);

            card(ui, |ui| {
                card_title(ui, "quote", "AI summary (optional, your provider and key)", None);
                ui.label(RichText::new("Sends the finished static-analysis REPORT TEXT to the provider you choose and shows its plain-language summary. The file itself is never uploaded. The model id is used exactly as written - no paid fallback.").size(11.5).color(muted()));
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    wrap_mono(ui, &"provider", 11.0, muted());
                    for (slug, label) in [("openrouter", "OpenRouter"), ("openai", "OpenAI-compatible"), ("anthropic", "Anthropic"), ("gemini", "Gemini")] {
                        ui.selectable_value(&mut self.ai_provider, slug.to_string(), label);
                    }
                });
                ui.horizontal(|ui| {
                    wrap_mono(ui, &"model", 11.0, muted());
                    ui.add(egui::TextEdit::singleline(&mut self.ai_model).desired_width(520.0).hint_text("exact model id, e.g. nvidia/nemotron-3-ultra-550b-a55b:free").font(egui::TextStyle::Monospace));
                });
                if self.ai_provider == "openai" {
                    ui.horizontal(|ui| {
                        wrap_mono(ui, &"endpoint", 11.0, muted());
                        ui.add(egui::TextEdit::singleline(&mut self.ai_base).desired_width(360.0).hint_text("https://your-server/v1").font(egui::TextStyle::Monospace));
                    });
                }
                let prov = crate::ai::Provider::from_slug(&self.ai_provider).unwrap_or(crate::ai::Provider::OpenRouter);
                let saved = crate::ai::load_key(prov);
                match &saved {
                    Some(k) => { wrap_mono(ui, &format!("saved key: {}", crate::ai::mask(k)), 12.0, GOOD); }
                    None => { ui.label(RichText::new("no key saved for this provider yet").size(12.0).color(WARN)); }
                }
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.ai_key_input).password(true).hint_text("paste API key").desired_width(320.0));
                    if ui.button("save key").clicked() && self.ai_key_input.trim().len() >= 8 {
                        self.ai_msg = Some(match crate::ai::save_key(prov, &self.ai_key_input) {
                            Ok(()) => ("key saved locally".to_string(), true),
                            Err(e) => (format!("could not save key: {e}"), false),
                        });
                        self.ai_key_input.clear();
                    }
                    if saved.is_some() && ui.button("forget key").clicked() {
                        let _ = crate::ai::delete_key(prov);
                        self.ai_msg = Some(("key deleted".into(), true));
                    }
                });
                ui.label(RichText::new(crate::keyfile::storage_description()).size(11.0).color(muted()));
                ui.add_space(4.0);
                let has_key = saved.is_some();
                let has_model = !self.ai_model.trim().is_empty();
                let busy = self.ai_pending.is_some();
                let have_file = self.analysis.is_some();
                if ui.add_enabled(has_key && has_model && !busy && have_file, egui::Button::new("\u{1f4ac} summarize the open file with AI")).on_hover_text("sends the report text to the provider; the file itself is never uploaded").clicked() {
                    let a = self.analysis.as_ref().unwrap();
                    let report = crate::triage::triage_named(&a.parsed.bytes, &a.file);
                    let model = self.ai_model.trim().to_string();
                    let base = if self.ai_base.trim().is_empty() { None } else { Some(self.ai_base.trim().to_string()) };
                    let (tx, rx) = mpsc::channel();
                    std::thread::spawn(move || { let _ = tx.send(crate::ai::summarize(prov, base.as_deref(), &model, &report)); });
                    self.ai_pending = Some(rx);
                    self.ai_msg = Some((format!("sending the report text to {} - the file itself is NOT uploaded", prov.display()), true));
                    self.ai_out = None;
                }
                if busy { ui.spinner(); }
                if !have_file { ui.label(RichText::new("open a file first").size(11.0).color(muted())); }
                if let Some((m, ok)) = &self.ai_msg {
                    ui.label(RichText::new(m).size(12.0).color(if *ok { GOOD } else { BAD }));
                }
                if let Some(res) = &self.ai_out {
                    match res {
                        Ok(text) => { card(ui, |ui| { card_title(ui, "quote", "AI summary", None); ui.label(RichText::new(text).size(12.5).color(fg())); }); }
                        Err(e) => { card(ui, |ui| { card_title(ui, "warn", "AI error", None); ui.label(RichText::new(e).size(12.0).color(BAD)); }); }
                    }
                }
            });
            ui.add_space(6.0);

            card(ui, |ui| {
                card_title(ui, "grid", "CAPE sandbox (optional, your own server)", None);
                ui.label(RichText::new("Mode: Static is the default and never contacts anything. Dynamic / Both let the Dynamic tab upload the file to a CAPEv2 server YOU host; it runs only in that server's guest VM, never in don.").size(11.5).color(muted()));
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    wrap_mono(ui, &"mode", 11.0, muted());
                    for (v, l) in [("static", "Static"), ("dynamic", "Dynamic"), ("both", "Both")] {
                        ui.selectable_value(&mut self.settings_cape_mode, v.to_string(), l);
                    }
                });
                ui.horizontal(|ui| {
                    wrap_mono(ui, &"server URL", 11.0, muted());
                    ui.add(egui::TextEdit::singleline(&mut self.settings_cape_url).desired_width(320.0).hint_text("http://192.168.56.10:8000").font(egui::TextStyle::Monospace));
                });
                ui.horizontal(|ui| {
                    wrap_mono(ui, &"API token ", 11.0, muted());
                    ui.add(egui::TextEdit::singleline(&mut self.settings_cape_token).password(true).desired_width(320.0).hint_text("optional; DON_CAPE_TOKEN env var overrides").font(egui::TextStyle::Monospace));
                });
                ui.horizontal(|ui| {
                    wrap_mono(ui, &"VM name   ", 11.0, muted());
                    ui.add(egui::TextEdit::singleline(&mut self.settings_cape_machine).desired_width(320.0).hint_text("optional").font(egui::TextStyle::Monospace));
                });
                ui.label(RichText::new("http:// only (no TLS in this build). The token is saved in plain text in the config file below.").size(11.0).color(WARN));
                ui.label(RichText::new("Untested against a real CAPE server: only a mock server was used.").size(11.0).color(muted()));
            });
            ui.add_space(6.0);

            card(ui, |ui| {
                card_title(ui, "gear", "Configuration", None);
                wrap_mono(ui, &format!("config file: {}", config::config_path().display()), 11.0, muted());
                ui.label(RichText::new("detection order: DON_UPX / DON_DIEC env vars  >  this config file  >  bundled tools/ folder  >  PATH").size(11.0).color(muted()));
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    if ui.button("Save").clicked() {
                        let cfg = config::Config {
                            upx_path: non_empty(&self.settings_upx),
                            diec_path: non_empty(&self.settings_diec),
                            cape_mode: Some(self.settings_cape_mode.clone()),
                            cape_url: non_empty(&self.settings_cape_url),
                            cape_token: non_empty(&self.settings_cape_token),
                            cape_machine: non_empty(&self.settings_cape_machine),
                            // keep whatever theme is on screen, or the save would reset it
                            theme: Some(if is_light() { "light".into() } else { "dark".into() }),
                        };
                        match config::save(&cfg) {
                            Ok(p) => {
                                self.settings_msg = Some((format!("saved to {}", p.display()), true));
                                self.resolved_upx = config::find_upx();
                                self.resolved_diec = config::find_diec();
                            }
                            Err(e) => self.settings_msg = Some((format!("save failed: {e}"), false)),
                        }
                    }
                    if ui.button("Re-detect").clicked() {
                        self.resolved_upx = config::find_upx();
                        self.resolved_diec = config::find_diec();
                        self.settings_msg = None;
                    }
                    if let Some((msg, ok)) = &self.settings_msg {
                        ui.label(RichText::new(trunc(msg, 80)).size(11.5).color(if *ok { GOOD } else { BAD }));
                    }
                });
            });
        });
    }

    fn tab_vt(&mut self, ui: &mut egui::Ui) {
        if let Some(rx) = &self.vt_pending {
            if let Ok(r) = rx.try_recv() { self.vt_out = Some(r); self.vt_pending = None; }
        }
        if let Some(rx) = &self.vt_up_pending {
            if let Ok(r) = rx.try_recv() {
                self.vt_msg = Some(match r {
                    Ok(id) => (format!("uploaded (analysis id {id}). Results take about a minute: press \"look up by hash\" again."), true),
                    Err(e) => (e, false),
                });
                self.vt_up_pending = None;
            }
        }
        if self.vt_pending.is_some() || self.vt_up_pending.is_some() { ui.ctx().request_repaint_after(std::time::Duration::from_millis(400)); }
        egui::ScrollArea::vertical().show(ui, |ui| {
            heading(ui, "VirusTotal");
            ui.label(RichText::new("Default: look the file up by its sha256. Only the hash is sent, the file is NOT uploaded. Uploading is a separate button below.").size(12.0).color(muted()));
            ui.add_space(6.0);
            // ---- API key
            card(ui, |ui| {
                card_title(ui, "shield", "API key (stored only on this computer)", None);
                let saved = crate::vt::load_key();
                match &saved {
                    Some(k) => { wrap_mono(ui, &format!("saved key: {}", crate::vt::mask(k)), 12.0, GOOD); }
                    None => { ui.label(RichText::new("no key saved yet. Paste your own VirusTotal API key (free account works, about 4 requests/minute).").size(12.0).color(WARN)); }
                }
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.vt_key_input).password(true).hint_text("paste API key").desired_width(320.0));
                    if ui.button("save key").clicked() && self.vt_key_input.trim().len() >= 16 {
                        self.vt_msg = Some(match crate::vt::save_key(&self.vt_key_input) {
                            Ok(()) => ("key saved locally".to_string(), true),
                            Err(e) => (format!("could not save key: {e}"), false),
                        });
                        self.vt_key_input.clear();
                    }
                    if saved.is_some() && ui.button("forget key").clicked() {
                        let _ = crate::vt::delete_key();
                        self.vt_msg = Some(("key deleted".into(), true));
                    }
                });
                ui.label(RichText::new(format!("{} Keys are never put in reports or exports and are never logged.", crate::keyfile::storage_description())).size(11.0).color(muted()));
            });
            ui.add_space(8.0);
            let Some((sha, file, size)) = self.analysis.as_ref().map(|a| (a.hashes.sha256.clone(), a.file.clone(), a.parsed.bytes.len())) else {
                ui.label(RichText::new("open a file first").color(muted()));
                return;
            };
            let has_key = crate::vt::load_key().is_some();
            card(ui, |ui| {
                card_title(ui, "bolt", "Look up", None);
                wrap_mono(ui, &format!("sha256 {sha}"), 11.0, muted());
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    boxed_checkbox(ui, &mut self.vt_relations, "also fetch relations (domains, IPs, dropped files)");
                    let busy = self.vt_pending.is_some();
                    if ui.add_enabled(has_key && !busy, egui::Button::new("\u{1f50d} look up by hash")).clicked() {
                        if let Some(key) = crate::vt::load_key() {
                            let rel = self.vt_relations;
                            let sha2 = sha.clone();
                            let (tx, rx) = mpsc::channel();
                            std::thread::spawn(move || { let _ = tx.send(crate::vt::lookup(&key, &sha2, rel)); });
                            self.vt_pending = Some(rx);
                            self.vt_msg = None;
                        }
                    }
                    if busy { ui.spinner(); ui.label(RichText::new("asking VirusTotal\u{2026}").color(muted())); }
                });
            });
            if let Some((m, ok)) = &self.vt_msg {
                ui.label(RichText::new(m).size(12.0).color(if *ok { GOOD } else { BAD }));
            }
            ui.add_space(8.0);
            match &self.vt_out {
                None => {}
                Some(Err(e)) => { card(ui, |ui| { card_title(ui, "warn", "VirusTotal error", None); ui.label(RichText::new(e).color(BAD).size(12.5)); }); }
                Some(Ok(r)) if !r.found => {
                    card(ui, |ui| {
                        card_title(ui, "quote", "Not in VirusTotal", None);
                        ui.label(RichText::new("VirusTotal has never seen this exact file. Nothing was uploaded.").size(12.5));
                    });
                }
                Some(Ok(r)) => {
                    let r = r.clone();
                    let col = if r.malicious >= 10 { BAD } else if r.malicious > 0 || r.suspicious > 0 { WARN } else { GOOD };
                    card(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(format!("{}", r.malicious)).size(44.0).strong().color(col));
                            ui.label(RichText::new(format!("/ {}", r.total)).size(26.0).color(muted()));
                            ui.add_space(14.0);
                            ui.vertical(|ui| {
                                ui.label(RichText::new("engines flag this file as malicious").size(13.0).color(fg()).strong());
                                ui.label(RichText::new(format!("{} suspicious, {} undetected, {} harmless", r.suspicious, r.undetected, r.harmless)).size(11.5).color(muted()));
                                if !r.threat_label.is_empty() { ui.horizontal(|ui| { chip(ui, "threat label", ACCENT2); ui.label(RichText::new(&r.threat_label).color(fg()).strong()); }); }
                            });
                        });
                        let frac = if r.total > 0 { r.malicious as f32 / r.total as f32 } else { 0.0 };
                        ui.add(egui::ProgressBar::new(frac).desired_width(420.0).fill(col));
                    });
                    ui.add_space(6.0);
                    card(ui, |ui| {
                        card_title(ui, "grid", "Details", None);
                        let row = |ui: &mut egui::Ui, k: &str, v: &str| { if !v.is_empty() { ui.horizontal(|ui| { wrap_mono(ui, &format!("{k:<14}"), 11.5, muted()); ui.label(RichText::new(v).size(12.0).color(fg())); }); } };
                        row(ui, "type", &r.type_description);
                        row(ui, "names", &r.names.iter().take(6).cloned().collect::<Vec<_>>().join(", "));
                        row(ui, "first seen", &r.first_seen);
                        row(ui, "last seen", &r.last_seen);
                        row(ui, "last analysis", &r.last_analysis);
                        row(ui, "reputation", &r.reputation.to_string());
                        row(ui, "votes", &format!("{} harmless / {} malicious", r.votes_harmless, r.votes_malicious));
                        if !r.tags.is_empty() { ui.horizontal_wrapped(|ui| { wrap_mono(ui, &"tags", 11.5, muted()); for t in &r.tags { chip(ui, t, ACCENT); } }); }
                        ui.horizontal(|ui| { wrap_mono(ui, &"page", 11.5, muted()); ui.hyperlink_to(&r.gui_link, &r.gui_link); });
                    });
                    ui.add_space(6.0);
                    card(ui, |ui| {
                        let flagged: Vec<&crate::vt::Vendor> = r.vendors.iter().filter(|v| v.category == "malicious" || v.category == "suspicious").collect();
                        card_title(ui, "shield", "Vendor verdicts", Some(flagged.len()));
                        if flagged.is_empty() { ui.label(RichText::new("no vendor flagged this file").color(GOOD)); }
                        for v in &flagged {
                            ui.horizontal(|ui| {
                                chip(ui, &v.category, if v.category == "malicious" { BAD } else { WARN });
                                wrap_mono(ui, &format!("{:<22}", v.engine), 11.5, fg());
                                wrap_mono(ui, &&v.result, 11.5, muted());
                            });
                        }
                        boxed_checkbox(ui, &mut self.vt_all_vendors, "show all vendors");
                        if self.vt_all_vendors {
                            for v in r.vendors.iter().filter(|v| v.category != "malicious" && v.category != "suspicious") {
                                wrap_mono(ui, &format!("{:<22} {:<12} {}", fit_col(&v.engine, 22), fit_col(&v.category, 12), v.result), 11.0, muted());
                            }
                        }
                    });
                    if !r.comments.is_empty() {
                        ui.add_space(6.0);
                        card(ui, |ui| {
                            card_title(ui, "quote", "Community comments", Some(r.comments.len()));
                            for c in &r.comments { ui.label(RichText::new(format!("\u{2022} {c}")).size(12.0)); }
                        });
                    }
                    if !r.relations.is_empty() {
                        ui.add_space(6.0);
                        card(ui, |ui| {
                            card_title(ui, "grid", "Relations", None);
                            for (k, items) in &r.relations {
                                ui.label(RichText::new(k.replace('_', " ")).size(10.5).color(muted()).strong());
                                for i in items { ui.label(RichText::new(format!("    {i}")).monospace().size(11.5)); }
                            }
                        });
                    }
                }
            }
            // ---- explicit upload
            ui.add_space(10.0);
            card(ui, |ui| {
                card_title(ui, "warn", "Upload the file (separate, explicit)", None);
                ui.label(RichText::new(crate::vt::UPLOAD_WARNING).size(12.0).color(WARN));
                boxed_checkbox(ui, &mut self.vt_confirm, "I understand: the file becomes available to VirusTotal and its partners and cannot be unshared");
                let can = has_key && self.vt_confirm && self.vt_up_pending.is_none() && size <= crate::vt::MAX_SIMPLE_UPLOAD;
                if size > crate::vt::MAX_SIMPLE_UPLOAD { ui.label(RichText::new("file is larger than 32 MB: use the VirusTotal website").size(11.5).color(BAD)); }
                if ui.add_enabled(can, egui::Button::new("\u{2191} upload file to VirusTotal")).clicked() {
                    if let Some(key) = crate::vt::load_key() {
                        let (tx, rx) = mpsc::channel();
                        std::thread::spawn(move || { let _ = tx.send(crate::vt::upload(&key, &file, size)); });
                        self.vt_up_pending = Some(rx);
                        self.vt_confirm = false;
                    }
                }
            });
        });
    }

    fn start_dynamic(&mut self) {
        let Some(a) = &self.analysis else { return };
        let bytes = a.parsed.bytes.clone();
        let file = a.file.clone();
        let cape = config::load().cape();
        let st = self.dyn_status.clone();
        *st.lock().unwrap() = "uploading\u{2026}".into();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let name = std::path::Path::new(&file).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "sample.bin".into());
            let r = crate::cape_client::submit(&cape, &name, &bytes).and_then(|id| {
                *st.lock().unwrap() = format!("task {id} submitted");
                let rep = crate::cape_client::wait_for_report(&cape, id, 1800, 10, |s| { *st.lock().unwrap() = format!("task {id}: {s}"); })?;
                let shots = crate::cape_client::screenshots(&cape, id, 4).unwrap_or_default();
                Ok((crate::cape_client::summarize(&rep, Some(id)), shots))
            });
            let _ = tx.send(r);
        });
        self.dyn_pending = Some(rx);
    }

    /// Poll an already-submitted CAPE task. Nothing is uploaded, so no consent
    /// checkbox is needed - the sample left the machine on the earlier run.
    fn start_dynamic_task(&mut self, id: u64) {
        let cape = config::load().cape();
        let st = self.dyn_status.clone();
        *st.lock().unwrap() = format!("collecting task {id}\u{2026}");
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let r = crate::cape_client::wait_for_report(&cape, id, 1800, 10, |s| { *st.lock().unwrap() = format!("task {id}: {s}"); })
                .and_then(|rep| {
                    let shots = crate::cape_client::screenshots(&cape, id, 4).unwrap_or_default();
                    Ok((crate::cape_client::summarize(&rep, Some(id)), shots))
                });
            let _ = tx.send(r);
        });
        self.dyn_pending = Some(rx);
    }

    fn tab_vmhandoff(&mut self, ui: &mut egui::Ui) {
        heading(ui, "Isolated VM hand-off");
        ui.label(RichText::new("Don never starts, drives, or connects to any VM. This tab only packages the sample for YOUR OWN isolated VM (network OFF), then reads back the artifacts you export from that run.").size(11.5).color(muted()));
        let Some(file) = self.analysis.as_ref().map(|a| a.file.clone()) else {
            ui.label(RichText::new("open a file first").color(muted()));
            return;
        };
        ui.add_space(6.0);
        card_title(ui, "shield", "Safety checklist", None);
        wrap_mono(ui, &crate::vmhandoff::CHECKLIST, 11.0, fg());
        ui.add_space(4.0);
        boxed_checkbox(ui, &mut self.vm_confirm, "Every point above is true for my VM right now");
        let can = self.vm_confirm;
        if ui.add_enabled(can, egui::Button::new("Build hand-off package")).clicked() {
            self.vm_confirm = false; // explicit confirmation required before EACH use
            self.vm_msg = Some(match crate::vmhandoff::build(std::path::Path::new(&file), None, true) {
                Ok(h) => (format!("hand-off folder ready: {}  (sample.bin {} bytes, sha256 {})", h.dir.display(), h.size, h.sha256), true),
                Err(e) => (e, false),
            });
        }
        if let Some((m, ok)) = &self.vm_msg {
            ui.label(RichText::new(trunc(m, 160)).size(11.5).color(if *ok { GOOD } else { WARN }));
        }
        ui.add_space(10.0);
        card_title(ui, "arrows", "Correlate a VM run", None);
        ui.label(RichText::new("Pick the folder with the artifacts you exported from your VM run (ProcMon CSV, Regshot file, dropped files). Read-only; nothing is executed.").size(11.0).color(muted()));
        let mut picked: Option<Result<String, String>> = None;
        if ui.button("choose artifacts folder").clicked() {
            if let Some(dir) = rfd::FileDialog::new().set_title("choose the VM artifacts folder").pick_folder() {
                picked = Some(match self.analysis.as_ref() {
                    Some(a) => match crate::vmcorr::gather(&dir) {
                        Ok(ev) => Ok(crate::vmcorr::to_text(&a.file, &ev, &crate::vmcorr::correlate(&a.parsed, &ev))),
                        Err(e) => Err(e),
                    },
                    None => Err("open a file first".into()),
                });
            }
        }
        if let Some(p) = picked {
            self.vm_corr_out = Some(p);
        }
        match &self.vm_corr_out {
            Some(Ok(s)) => { wrap_mono(ui, &s, 11.0, fg()); }
            Some(Err(e)) => { ui.label(RichText::new(trunc(e, 160)).size(11.5).color(WARN)); }
            None => {}
        }
    }

    fn tab_dynamic(&mut self, ui: &mut egui::Ui) {
        if let Some(rx) = &self.dyn_pending {
            if let Ok(r) = rx.try_recv() {
                match r {
                    Ok((d, shots)) => {
                        self.dyn_shots = shots;
                        self.dyn_tex.clear();
                        for (i, b) in self.dyn_shots.iter().enumerate() {
                            if let Some((w, h, rgba)) = png_to_rgba(b) {
                                let img = egui::ColorImage::from_rgba_unmultiplied([w, h], &rgba);
                                self.dyn_tex.push(ui.ctx().load_texture(format!("cape-shot-{i}"), img, egui::TextureOptions::LINEAR));
                            }
                        }
                        self.dyn_out = Some(Ok(d));
                    }
                    Err(e) => self.dyn_out = Some(Err(e)),
                }
                self.dyn_pending = None;
            }
        }
        if self.dyn_pending.is_some() { ui.ctx().request_repaint_after(std::time::Duration::from_millis(500)); }
        let cfg = config::load();
        let mode = cfg.mode();
        heading(ui, "Dynamic analysis (CAPE server you host)");
        card(ui, |ui| {
            card_title(ui, "nodes", "Server", None);
            ui.horizontal(|ui| {
                ui.label(RichText::new("mode:").size(12.0).color(muted()));
                chip(ui, mode, if mode == "static" { muted() } else { ACCENT });
                wrap_mono(ui, &if cfg.cape_url.is_some() { trunc(cfg.cape_url.as_deref().unwrap_or(""), 48) } else { "no server set".into() }, 11.0, fg());
            });
        });
        ui.add_space(4.0);
        card_styled(ui, WARN, |ui| {
            ui.label(RichText::new(crate::cape_client::UPLOAD_WARNING).size(12.0).color(WARN));
            ui.label(RichText::new("don only sends the file and reads the report back. Unknown files are never run on this computer.").size(11.5).color(muted()));
        });
        ui.add_space(4.0);
        if mode == "static" {
            ui.label(RichText::new("Mode is Static, so nothing is uploaded. Open Settings, pick Dynamic or Both, enter your server URL and save.").color(muted()));
        } else if self.analysis.is_none() {
            ui.label(RichText::new("Open a file first.").color(muted()));
        } else {
            card(ui, |ui| {
                card_title(ui, "bolt", "Upload and collect", None);
                boxed_checkbox(ui, &mut self.dyn_consent, "I control this CAPE server, its network is isolated, and I accept that this file will be uploaded to it");
                let running = self.dyn_pending.is_some();
                let ok = self.dyn_consent && cfg.cape_url.is_some() && !running;
                ui.horizontal(|ui| {
                    if ui.add_enabled(ok, egui::Button::new(if running { "analyzing on server\u{2026}" } else { "Upload and analyze on CAPE" })).clicked() {
                        self.dyn_out = None;
                        self.start_dynamic();
                    }
                    if running { ui.label(RichText::new(self.dyn_status.lock().unwrap().clone()).size(11.5).color(muted())); }
                });
                ui.horizontal(|ui| {
                    ui.label(RichText::new("or collect a task already submitted (no upload):").size(11.0).color(muted()));
                    ui.add(egui::TextEdit::singleline(&mut self.dyn_task).desired_width(90.0).hint_text("task id").font(egui::TextStyle::Monospace));
                    let id: Option<u64> = self.dyn_task.trim().parse().ok();
                    if ui.add_enabled(id.is_some() && !running && cfg.cape_url.is_some(), egui::Button::new("collect")).clicked() {
                        if let Some(id) = id {
                            self.dyn_out = None;
                            self.start_dynamic_task(id);
                        }
                    }
                });
            });
        }
        ui.add_space(6.0);
        match &self.dyn_out {
            None => {}
            Some(Err(e)) => { ui.label(RichText::new(format!("dynamic analysis failed: {e}")).color(BAD)); }
            Some(Ok(d)) => {
                let d = d.clone();
                egui::ScrollArea::vertical().show(ui, |ui| {
                    card(ui, |ui| {
                        card_title(ui, "grid", "Result", None);
                        kv(ui, "task id", d.task_id.map(|t| t.to_string()).unwrap_or_default());
                        kv(ui, "score", d.score.map(|t| format!("{t:.1}")).unwrap_or_else(|| "n/a".into()));
                        if !d.config_families.is_empty() {
                            kv(ui, "families", &d.config_families.join(", "));
                        }
                        if !d.ttps.is_empty() {
                            kv(ui, "TTPs", &trunc(&d.ttps.join(", "), 80));
                        }
                        ui.label(RichText::new(&d.source).size(11.0).color(muted()));
                        if ui.small_button("copy summary").clicked() {
                            let t = format!("CAPE task {} score {} | signatures: {} | processes: {} | hosts: {} | dropped: {} | families: {}",
                                d.task_id.map(|t| t.to_string()).unwrap_or_default(),
                                d.score.map(|t| format!("{t:.1}")).unwrap_or_else(|| "n/a".into()),
                                d.signatures.iter().map(|x| x.name.clone()).collect::<Vec<_>>().join(", "),
                                d.processes.len(), d.hosts.len(), d.dropped.len(), d.config_families.join(", "));
                            ui.ctx().copy_text(t);
                        }
                    });
                    ui.add_space(4.0);
                    card(ui, |ui| {
                        card_title(ui, "box", "Signatures", Some(d.signatures.len()));
                        for s in &d.signatures {
                            ui.horizontal(|ui| {
                                chip(ui, &format!("sev {}", s.severity), if s.severity >= 3 { BAD } else { WARN });
                                ui.label(RichText::new(&s.name).strong().color(fg()));
                                ui.label(RichText::new(trunc(&s.description, 90)).size(11.5).color(muted()));
                            });
                        }
                    });
                    ui.add_space(4.0);
                    card(ui, |ui| {
                        card_title(ui, "box", "Process tree", Some(d.processes.len()));
                        ui.label(RichText::new("indented by parent process: a child under a browser or office process is how an injection chain shows up").size(11.0).color(muted()));
                        for (depth, p) in crate::gui::proc_tree(&d) {
                            let arrow = if depth == 0 { "" } else { "\u{2514}\u{2500} " };
                            ui.label(
                                RichText::new(format!("{}{:>6}  {}  {}", "   ".repeat(depth), p.pid, p.name, trunc(&p.command_line, 80)))
                                    .monospace()
                                    .size(11.0)
                                    .color(if depth == 0 { fg() } else { ACCENT }),
                            );
                            let _ = arrow;
                        }
                    });
                    ui.add_space(4.0);
                    card(ui, |ui| {
                        card_title(ui, "box", "Commands and mutexes", Some(d.commands.len() + d.mutexes.len()));
                        for c in &d.commands { wrap_mono(ui, &format!("cmd  {}", trunc(c, 100)), 11.0, muted()); }
                        for m in &d.mutexes { wrap_mono(ui, &format!("mutex  {}", trunc(m, 100)), 11.0, muted()); }
                    });
                    ui.add_space(4.0);
                    card(ui, |ui| {
                        card_title(ui, "folder", "What it touched", Some(d.reg_write.len() + d.reg_read.len() + d.files_write.len() + d.files_read.len() + d.files_delete.len() + d.reg_delete.len()));
                        for (t, v) in [
                            ("registry written", &d.reg_write),
                            ("registry read", &d.reg_read),
                            ("registry deleted", &d.reg_delete),
                            ("file written", &d.files_write),
                            ("file read", &d.files_read),
                            ("file deleted", &d.files_delete),
                        ] {
                            if v.is_empty() { continue; }
                            ui.add_space(3.0);
                            chip(ui, &format!("{t} ({})", v.len()), if t.ends_with("written") { WARN } else { ACCENT });
                            for x in v.iter().take(40) { wrap_mono(ui, &format!("   {}", trunc(x, 120)), 11.0, fg()); }
                            if v.len() > 40 { ui.label(RichText::new(format!("   ... +{} more (full list in the exported report)", v.len() - 40)).size(11.0).color(muted())); }
                        }
                    });
                    ui.add_space(4.0);
                    card(ui, |ui| {
                        card_title(ui, "grid", "Network", Some(d.hosts.len() + d.domains.len() + d.http_requests.len() + d.dns.len()));
                        for x in d.dns.iter() { wrap_mono(ui, &format!("dns  {}", trunc(x, 110)), 11.0, muted()); }
                        for x in d.hosts.iter().chain(d.domains.iter()).chain(d.http_requests.iter()) { wrap_mono(ui, &trunc(x, 110), 11.0, fg()); }
                    });
                    ui.add_space(4.0);
                    card(ui, |ui| {
                        card_title(ui, "image", "Screenshots (what the guest VM displayed)", Some(self.dyn_tex.len()));
                        if self.dyn_tex.is_empty() {
                            ui.label(RichText::new("the server returned no screenshots for this task").size(11.0).color(muted()));
                        }
                        for (i, t) in self.dyn_tex.iter().enumerate() {
                            let sz = t.size_vec2();
                            let scale = (360.0 / sz.x.max(1.0)).min(1.0);
                            ui.label(RichText::new(format!("screen {}", i + 1)).size(10.5).color(muted()));
                            ui.add(egui::Image::from_texture(egui::load::SizedTexture::new(t.id(), egui::vec2(sz.x * scale, sz.y * scale))));
                        }
                    });
                    ui.add_space(4.0);
                    card(ui, |ui| {
                        card_title(ui, "box", "Dropped files and payloads", Some(d.dropped.len() + d.payloads.len()));
                        for x in d.dropped.iter().chain(d.payloads.iter()) { wrap_mono(ui, &format!("{}  {} bytes  {}", trunc(&x.name, 40), x.size, trunc(&x.sha256, 20)), 11.0, fg()); }
                    });
                });
            }
        }
    }

    fn tab_memory(&mut self, ui: &mut egui::Ui) {
        heading(ui, "Process memory viewer");
        ui.label(RichText::new("reads memory of a RUNNING process you pick — needs the right privileges").size(11.0).italics().color(Color32::from_rgb(0x6a, 0x77, 0x88)));
        ui.horizontal(|ui| {
            ui.label("process:");
            egui::ComboBox::from_id_salt("pid").selected_text(match self.selected_pid {
                Some(pid) => format!("{pid}  {}", self.procs.iter().find(|p| p.pid == pid).map(|p| p.name.as_str()).unwrap_or("")),
                None => "choose…".into(),
            }).show_ui(ui, |ui| {
                for p in &self.procs {
                    if ui.selectable_label(self.selected_pid == Some(p.pid), format!("{:<8}{}", p.pid, p.name)).clicked() {
                        self.selected_pid = Some(p.pid);
                        self.mem_map = sys::memory_map(p.pid);
                        self.mem_bytes = None;
                        self.mem_error = None;
                    }
                }
            });
            if ui.button("⟳ regions").clicked() {
                if let Some(pid) = self.selected_pid {
                    self.mem_map = sys::memory_map(pid);
                    self.mem_bytes = None;
                }
            }
        });
        if let Some(e) = &self.mem_error {
            ui.label(RichText::new(e).color(BAD));
        }
        ui.columns(2, |cols| {
            egui::ScrollArea::vertical().id_salt("regions").show(&mut cols[0], |ui| {
                ui.set_min_width(360.0);
                card(ui, |ui| {
                heading(ui, "Memory regions");
                for r in &self.mem_map {
                    let col = if r.perms.contains('x') { WARN } else { Color32::from_rgb(0xc9, 0xd4, 0xe3) };
                    let txt = RichText::new(format!("{:#012x}-{:#012x} {:<5} {}", r.start, r.end, r.perms, r.name)).monospace().size(11.5).color(col);
                    if ui.add(egui::Label::new(txt).sense(Sense::click())).clicked() {
                        if let Some(pid) = self.selected_pid {
                            match sys::read_memory(pid, r.start, 4096) {
                                Ok(b) => {
                                    self.mem_bytes = Some((r.start, b));
                                    self.mem_error = None;
                                }
                                Err(e) => {
                                    self.mem_bytes = None;
                                    self.mem_error = Some(e);
                                }
                            }
                        }
                    }
                }
                });
            });
            egui::ScrollArea::vertical().id_salt("hex").show(&mut cols[1], |ui| {
                card(ui, |ui| {
                if let Some((base, bytes)) = &self.mem_bytes {
                    heading(ui, &format!("hex @ {base:#x} ({} bytes)", bytes.len()));
                    for (row, chunk) in bytes.chunks(16).enumerate() {
                        let addr = base + (row * 16) as u64;
                        let hex: Vec<String> = chunk.iter().map(|b| format!("{b:02x}")).collect();
                        let ascii: String = chunk.iter().map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '.' }).collect();
                        ui.label(RichText::new(format!("{addr:#012x}  {:<47}  {ascii}", hex.join(" "))).monospace().size(11.5));
                    }
                } else {
                    ui.label(RichText::new("click a region on the left to read 4 KB").color(Color32::from_rgb(0x6a, 0x77, 0x88)));
                }
                });
            });
        });
    }
}

fn tab_functions(
    ui: &mut egui::Ui,
    a: &Analysis,
    highlight: Option<u64>,
    sel: &mut Option<u64>,
    filter: &mut String,
    cache: &mut Option<(u64, String)>,
) {
    // function containing the highlighted call site (coming from the APIs tab): greatest start <= va
    let hit_fn = highlight.and_then(|va| {
        a.functions.iter().filter(|(start, _, _, _)| *start <= va).max_by_key(|(start, _, _, _)| *start).map(|(start, _, _, _)| *start)
    });
    if sel.is_none() {
        let entry = a.parsed.headers.image_base + a.parsed.headers.entry_rva as u64;
        *sel = hit_fn.or(Some(entry)).filter(|v| a.functions.iter().any(|f| f.0 == *v)).or(a.functions.first().map(|f| f.0));
    }
    if a.functions.is_empty() {
        ui.label(RichText::new(&a.pseudo_entry).monospace().size(12.0));
        return;
    }
    let want = filter.to_lowercase();
    let mut clicked: Option<u64> = None;
    ui.horizontal_top(|ui| {
        let h = ui.available_height();
        ui.allocate_ui_with_layout(egui::vec2(360.0, h), egui::Layout::top_down(egui::Align::LEFT), |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Functions").strong().color(fg()));
                ui.add(egui::TextEdit::singleline(filter).hint_text("filter by name or address").desired_width(200.0));
                if ui.small_button("clear").clicked() {
                    filter.clear();
                }
            });
            let rows: Vec<&(u64, String, usize, usize)> = a
                .functions
                .iter()
                .filter(|(va, n, _, _)| want.is_empty() || n.to_lowercase().contains(&want) || format!("{va:x}").contains(want.trim_start_matches("0x")))
                .collect();
            ui.label(RichText::new(format!("{} of {} functions", rows.len(), a.functions.len())).size(11.0).color(muted()));
            egui::ScrollArea::vertical().id_salt("fn_list").auto_shrink([false, false]).show_rows(ui, 20.0, rows.len(), |ui, range| {
                for (va, name, blocks, insns) in &rows[range] {
                    let is_sel = Some(*va) == *sel;
                    let named = !name.starts_with("sub_");
                    let col = if is_sel { ACCENT } else if named { fg() } else { muted() };
                    let label = format!("{:<28} {:>3}b {:>4}i", trunc(name, 28), blocks, insns);
                    ui.spacing_mut().item_spacing.y = 0.0;
                    if ui.add_sized([ui.available_width(), 20.0], egui::SelectableLabel::new(is_sel, RichText::new(label).monospace().size(12.0).color(col))).clicked() {
                        clicked = Some(*va);
                    }
                }
            });
        });
        ui.separator();
        ui.vertical(|ui| {
            if let Some(va) = *sel {
                if cache.as_ref().map(|c| c.0) != Some(va) {
                    let mut d = disasm::Disassembler::new(&a.parsed);
                    d.names = a.fn_names.clone();
                    let f = d.decode_function(va);
                    *cache = Some((va, if f.blocks.is_empty() { format!("// no decodable code at {va:#x}") } else { pseudo::render_with(&d, &f, &a.sigs) }));
                }
                if let Some((_, txt)) = cache.as_ref() {
                    ui.horizontal(|ui| {
                        if ui.button("Copy").clicked() {
                            ui.ctx().copy_text(txt.clone());
                        }
                        if let Some(c) = hit_fn.filter(|c| Some(*c) == *sel) {
                            ui.label(RichText::new(format!("contains the call site you jumped from ({c:#x})")).size(11.5).color(ACCENT));
                        }
                    });
                    let name_of = |v: u64| a.fn_names.get(&v).cloned().unwrap_or_else(|| format!("sub_{v:x}"));
                    let callees: Vec<u64> = a.fn_calls.get(&va).cloned().unwrap_or_default();
                    let callers: Vec<u64> = a.fn_calls.iter().filter(|(_, c)| c.contains(&va)).map(|(k, _)| *k).collect();
                    for (label, list) in [("calls", &callees), ("called by", &callers)] {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new(format!("{label} ({}):", list.len())).size(11.5).color(muted()));
                            if list.is_empty() {
                                ui.label(RichText::new("none found").size(11.5).color(muted()));
                            }
                            for &t in list.iter().take(14) {
                                if ui.add(egui::Button::new(RichText::new(trunc(&name_of(t), 26)).monospace().size(11.0).color(ACCENT)).small()).clicked() {
                                    clicked = Some(t);
                                }
                            }
                            if list.len() > 14 {
                                ui.label(RichText::new(format!("+{} more", list.len() - 14)).size(11.0).color(muted()));
                            }
                        });
                    }
                    egui::ScrollArea::both().id_salt("fn_code").auto_shrink([false, false]).show(ui, |ui| {
                        ui.label(RichText::new(txt).monospace().size(12.0));
                    });
                }
            }
        });
    });
    if let Some(v) = clicked {
        *sel = Some(v);
    }
}

fn tab_crypto(ui: &mut egui::Ui, a: &Analysis) {
    egui::ScrollArea::vertical().show(ui, |ui| {
        heading(ui, "Cryptography & encoding");
        ui.label(RichText::new("which algorithms the binary implements, proven by its own constant tables. Static pattern match: keys, data and what is encrypted are NOT recovered.")
            .size(12.0).color(muted()));
        ui.add_space(8.0);
        let consts: Vec<_> = a.crypto.iter().filter(|h| h.kind == "constant").collect();
        let encs: Vec<_> = a.crypto.iter().filter(|h| h.kind == "encoding").collect();
        let imps: Vec<_> = a.crypto.iter().filter(|h| h.kind == "import").collect();

        ui.columns(2, |cols| {
        slot!(cols, |ui| {
            card_title(ui, "chip", "Algorithm constants", Some(consts.len()));
            if consts.is_empty() {
                ui.label(RichText::new("no known crypto constant tables found").color(muted()).size(12.0));
            }
            for h in consts {
                ui.horizontal(|ui| {
                    chip(ui, h.algo, ACCENT);
                    let loc = match (h.section.as_ref(), h.offset) {
                        (Some(s), Some(o)) => format!("{s} @ {o:#x}"),
                        _ => String::new(),
                    };
                    wrap_mono(ui, &loc, 11.5, muted());
                });
                ui.label(RichText::new(&h.detail).size(12.0).color(fg()));
                ui.add_space(3.0);
            }
        });

        slot!(cols, |ui| {
            card_title(ui, "quote", "Encoding", Some(encs.len()));
            if encs.is_empty() {
                ui.label(RichText::new("no known encoding tables found").color(muted()).size(12.0));
            }
            for h in encs {
                ui.horizontal(|ui| {
                    chip(ui, h.algo, ACCENT2);
                    let loc = match (h.section.as_ref(), h.offset) {
                        (Some(s), Some(o)) => format!("{s} @ {o:#x}"),
                        _ => String::new(),
                    };
                    wrap_mono(ui, &loc, 11.5, muted());
                });
                ui.label(RichText::new(&h.detail).size(12.0).color(fg()));
                ui.add_space(3.0);
            }
        });

        slot!(cols, |ui| {
            card_title(ui, "down", "Windows crypto API imports", Some(imps.len()));
            if imps.is_empty() {
                ui.label(RichText::new("no Windows crypto APIs imported").color(muted()).size(12.0));
            }
            for h in imps.iter().take(30) {
                wrap_mono(ui, &&h.detail, 12.0, fg());
            }
            if imps.len() > 30 {
                ui.label(RichText::new(format!("+{} more", imps.len() - 30)).color(muted()).size(11.5));
            }
        });

        slot!(cols, |ui| {
            card_title(ui, "grid", "XOR / decode-loop key candidates", Some(a.keys.len()));
            if a.keys.is_empty() {
                ui.label(RichText::new("no decode loops found").color(muted()).size(12.0));
            } else {
                ui.label(RichText::new("heuristic triage hints from the disassembler - NOT verified keys").color(muted()).size(11.5));
                ui.add_space(4.0);
                for c in &a.keys {
                    let col = if c.confidence == "high" { BAD } else { WARN };
                    ui.horizontal(|ui| {
                        chip(ui, &c.confidence, col);
                        wrap_mono(ui, &format!("{} {}  key {}", c.va, c.instruction, c.key), 12.0, fg());
                    });
                }
            }
        });
        });
    });
}

fn tab_behavior(ui: &mut egui::Ui, a: &Analysis) {
    egui::ScrollArea::vertical().show(ui, |ui| {
        heading(ui, "Behavior patterns");
        ui.label(RichText::new("combinations of imports, strings and opcodes that show what the sample is built to do. A hit means the capability exists, not that it is used.")
            .size(12.0).color(muted()));
        ui.add_space(8.0);
        card(ui, |ui| {
            card_title(ui, "quote", "What is it? (heuristic guess)", None);
            ui.label(RichText::new("a lead from static evidence, not a verdict").size(11.5).color(muted()));
            for g in &a.profile.type_guesses {
                ui.horizontal(|ui| {
                    let col = match g.confidence { "high" => BAD, "medium" => WARN, _ => muted() };
                    chip(ui, g.confidence, col);
                    ui.label(RichText::new(&g.label).color(fg()).strong());
                });
                for e in g.evidence.iter().take(4) {
                    wrap_mono(ui, &format!("    - {e}"), 11.0, muted());
                }
            }
            for g in &a.profile.family_guesses {
                ui.horizontal(|ui| {
                    chip(ui, "family marker", ACCENT2);
                    ui.label(RichText::new(format!("{} ({} confidence)", g.label, g.confidence)).color(fg()));
                });
            }
            for (t, v) in [("does", &a.profile.does), ("encryption", &a.profile.encryption), ("writes", &a.profile.writes), ("network", &a.profile.network), ("persistence", &a.profile.persistence)] {
                if v.is_empty() { continue; }
                ui.label(RichText::new(t).size(10.5).color(muted()).strong());
                for x in v.iter().take(6) {
                    wrap_mono(ui, &format!("    - {x}"), 11.0, fg());
                }
            }
        });
        ui.add_space(8.0);
        ui.columns(2, |cols| {
        if a.behaviors.is_empty() {
            slot!(cols, |ui| {
                ui.label(RichText::new("no behavior patterns matched - a miss is not proof of absence").color(muted()).size(12.0));
            });
        }
        for b in &a.behaviors {
            slot!(cols, |ui| {
                ui.horizontal(|ui| {
                    let col = match b.confidence { "high" => BAD, "medium" => WARN, _ => muted() };
                    chip(ui, b.confidence, col);
                    chip(ui, b.category, ACCENT2);
                    ui.label(RichText::new(b.name).color(fg()).size(13.5).strong());
                });
                ui.add_space(3.0);
                ui.label(RichText::new(b.explanation).size(12.0).color(muted()));
                ui.add_space(3.0);
                ui.label(RichText::new("evidence").size(10.5).color(muted()).strong());
                for e in &b.evidence {
                    wrap_mono(ui, &format!("    - {e}"), 11.5, fg());
                }
            });
        }
        });
    });
}

fn tab_anomalies(ui: &mut egui::Ui, a: &Analysis) {
    egui::ScrollArea::vertical().show(ui, |ui| {
        heading(ui, "PE anomalies");
        ui.label(RichText::new("structural oddities packers and injectors leave behind. Each is a fact about the file, not a verdict by itself.")
            .size(12.0).color(muted()));
        ui.add_space(8.0);
        ui.columns(2, |cols| {
        if a.anomalies.is_empty() {
            slot!(cols, |ui| {
                ui.label(RichText::new("no structural anomalies found").color(GOOD).size(12.0));
            });
        }
        for an in &a.anomalies {
            slot!(cols, |ui| {
                ui.horizontal(|ui| {
                    let col = match an.severity { "alert" => BAD, "warn" => WARN, _ => muted() };
                    chip(ui, an.severity, col);
                    ui.label(RichText::new(&an.title).color(fg()).size(13.0).strong());
                });
                ui.label(RichText::new(&an.detail).size(12.0).color(muted()));
            });
        }
        });
    });
}

fn tab_advanced(ui: &mut egui::Ui, a: &Analysis) {
    let p = &a.parsed;
    egui::ScrollArea::vertical().show(ui, |ui| {
        heading(ui, "Advanced internals");
        ui.label(RichText::new("exports, debug info, TLS, certificates, overlay, load config and relocations - the parts casual tools skip.")
            .size(12.0).color(muted()));
        ui.add_space(8.0);

        ui.columns(2, |cols| {
        slot!(cols, |ui| {
            card_title(ui, "down", "Exports", Some(p.exports.len()));
            if let Some(name) = &p.export_dll_name {
                wrap_mono(ui, &format!("export DLL name: {name}"), 12.0, ACCENT);
            }
            if p.exports.is_empty() {
                if p.export_dir != 0 {
                    ui.label(RichText::new(format!("export directory present at RVA {:#x} but no valid entries were recovered; the address table may be malformed", p.export_dir)).color(WARN).size(12.0));
                } else {
                    ui.label(RichText::new("no export directory (normal for executables)").color(muted()).size(12.0));
                }
            }
            for e in p.exports.iter().take(40) {
                let name = e.name.clone().unwrap_or_else(|| "(unnamed)".into());
                match &e.forwarded_to {
                    Some(f) => wrap_mono(ui, &format!("{name} @ {:#x} -> forwarded to {f}", e.rva), 12.0, WARN),
                    None => wrap_mono(ui, &format!("{name} @ {:#x}", e.rva), 12.0, fg()),
                };
            }
            if p.exports.len() > 40 {
                ui.label(RichText::new(format!("+{} more", p.exports.len() - 40)).color(muted()).size(11.5));
            }
        });

        slot!(cols, |ui| {
            card_title(ui, "code", "Debug info", None);
            match &p.pdb {
                Some(x) => {
                    kv(ui, "pdb path", &x.path);
                    kv(ui, "guid", &x.guid);
                    kv(ui, "age", x.age.to_string());
                }
                None => { ui.label(RichText::new("no CodeView PDB70 debug info").color(muted()).size(12.0)); }
            }
            if !p.exceptions.is_empty() {
                kv(ui, ".pdata entries", format!("{} (x64 unwind table)", p.exceptions.len()));
            }
        });

        slot!(cols, |ui| {
            let n = p.tls.as_ref().map(|t| t.callbacks.len()).unwrap_or(0);
            card_title(ui, "bolt", "TLS callbacks", Some(n));
            match &p.tls {
                Some(t) if !t.callbacks.is_empty() => {
                    ui.label(RichText::new("run BEFORE the entry point - a classic hiding place").color(WARN).size(11.5));
                    for c in &t.callbacks {
                        wrap_mono(ui, &format!("callback @ {c:#x}"), 12.0, fg());
                    }
                }
                _ => { ui.label(RichText::new("no TLS callbacks").color(muted()).size(12.0)); }
            }
        });

        slot!(cols, |ui| {
            card_title(ui, "shield", "Certificate table", Some(p.certs.len()));
            if p.certs.is_empty() {
                ui.label(RichText::new("no certificate table: the file is NOT signed (or the signature was stripped)").color(muted()).size(12.0));
            } else {
                ui.label(RichText::new("listed only - the signature is NOT verified; CN strings are parsed from the blob, not authenticated").color(WARN).size(11.5));
                for c in &p.certs {
                    wrap_mono(ui, &format!("offset {:#x}: {} bytes, revision {}, {}", c.file_offset, c.length, c.revision, c.cert_type), 12.0, fg());
                    for cn in &c.cns {
                        wrap_mono(ui, &format!("    CN: {cn}"), 12.0, ACCENT);
                    }
                }
                let key = egui::Id::new(("sigchk", p.bytes.as_ptr() as usize, p.bytes.len()));
                let v: crate::authenticode::SigCheck = match ui.ctx().data(|d| d.get_temp(key)) {
                    Some(v) => v,
                    None => {
                        let v = crate::authenticode::check(p);
                        ui.ctx().data_mut(|d| d.insert_temp(key, v.clone()));
                        v
                    }
                };
                let col = match v.digest_matches { Some(true) => GOOD, Some(false) => BAD, None => WARN };
                ui.add_space(4.0);
                ui.label(RichText::new(format!("Digest check: {}", v.note)).color(col).size(12.0));
                for (i, c) in v.certs.iter().enumerate() {
                    ui.add_space(4.0);
                    ui.label(RichText::new(format!("Certificate #{}{}", i + 1, if i == 0 { " (signer)" } else { "" })).color(ACCENT).size(12.0));
                    for line in [
                        format!("  subject:     {}", c.subject),
                        format!("  issuer:      {}", c.issuer),
                        format!("  serial:      {}", c.serial_hex),
                        format!("  valid:       {} -> {}{}", c.not_before, c.not_after,
                            if c.expired == Some(true) { " (EXPIRED)" } else if c.not_yet_valid == Some(true) { " (not yet valid)" } else { "" }),
                        format!("  thumbprint:  sha1 {}", c.sha1_thumbprint),
                        format!("               sha256 {}", c.sha256_thumbprint),
                        format!("  self-signed: {}", if c.self_signed { "yes" } else { "no" }),
                    ] {
                        wrap_mono(ui, &line, 12.0, fg());
                    }
                }
                ui.label(RichText::new(format!("Timestamp countersignature: {}", if v.timestamp_countersignature { "present" } else { "absent" })).size(12.0).color(fg()));
                for f in &v.flags {
                    let col = if f.starts_with("DIGEST MISMATCH") || f.starts_with("NAME MIMICRY") || f.starts_with("EXPIRED") || f.starts_with("SELF-SIGNED") { WARN } else { muted() };
                    ui.label(RichText::new(format!("FLAG: {f}")).size(12.0).color(col));
                }
            }
        });

        slot!(cols, |ui| {
            let key = egui::Id::new(("carve", p.bytes.as_ptr() as usize, p.bytes.len()));
            let list: Vec<crate::carve::Payload> = match ui.ctx().data(|d| d.get_temp(key)) {
                Some(v) => v,
                None => {
                    let v = crate::carve::carve(&p.bytes);
                    ui.ctx().data_mut(|d| d.insert_temp(key, v.clone()));
                    v
                }
            };
            card_title(ui, "layers", "Embedded payloads", Some(list.len()));
            wrap_mono(ui, &crate::carve::coverage(&p.bytes, &list), 11.5, muted());
            for x in list.iter().take(30) {
                let col = if x.encoding != "plain" { BAD } else { WARN };
                wrap_mono(ui, &format!("{:#x}  {} bytes  {}  {}", x.offset, x.size, x.kind, x.encoding), 12.0, col);
                wrap_mono(ui, &format!("    md5 {}", x.md5), 11.0, muted());
            }
            if !list.is_empty() {
                ui.label(RichText::new("CLI: don FILE carve --out DIR writes them as .bin (never executed)").size(11.0).color(muted()));
            }
        });

        slot!(cols, |ui| {
            let key = egui::Id::new(("capecfg", p.bytes.as_ptr() as usize, p.bytes.len()));
            let list: Vec<crate::capecfg::ConfigItem> = match ui.ctx().data(|d| d.get_temp(key)) {
                Some(v) => v,
                None => {
                    let v = crate::capecfg::extract(&crate::strings::extract(&p.bytes, 5));
                    ui.ctx().data_mut(|d| d.insert_temp(key, v.clone()));
                    v
                }
            };
            card_title(ui, "layers", "Config indicators (static)", Some(list.len()));
            if list.is_empty() {
                ui.label(RichText::new("none found (pattern based: runtime-built values are not seen)").color(muted()).size(12.0));
            }
            for x in list.iter().take(25) {
                wrap_mono(ui, &format!("[{}] {}", x.kind, x.value), 11.5, WARN);
            }
        });

        slot!(cols, |ui| {
            card_title(ui, "layers", "Overlay", None);
            match &p.overlay {
                Some(o) => {
                    kv(ui, "size", format!("{} bytes", o.size));
                    kv(ui, "file offset", format!("{:#x}", o.offset));
                    let col = if o.entropy > 7.0 { BAD } else { fg() };
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(format!("{:<18}", "entropy")).monospace().color(muted()));
                        ui.label(RichText::new(format!("{:.3}", o.entropy)).monospace().color(col));
                    });
                    for (off, kind) in &o.embedded {
                        wrap_mono(ui, &format!("embedded: {kind} @ {off:#x}"), 12.0, WARN);
                    }
                }
                None => { ui.label(RichText::new("no overlay (nothing appended after the last section)").color(muted()).size(12.0)); }
            }
        });

        slot!(cols, |ui| {
            card_title(ui, "gear", "Load Config", None);
            for line in p.load_config_facts().lines() {
                ui.label(RichText::new(&line).size(12.0));
            }
            if let Some(lc) = &p.load_config {
                if lc.guard_cf_function_count > 0 {
                    kv(ui, "CFG functions", lc.guard_cf_function_count.to_string());
                }
                if !lc.guard_flags.is_empty() {
                    kv(ui, "guard flags", lc.guard_flags.join(", "));
                }
            }
        });

        slot!(cols, |ui| {
            card_title(ui, "arrows", "Relocations", None);
            match &p.relocs {
                Some(r) => {
                    kv(ui, "blocks", r.blocks.to_string());
                    kv(ui, "entries", r.entries.to_string());
                    if r.relocs_stripped {
                        ui.label(RichText::new("relocations stripped flag set - image must load at its preferred base").color(WARN).size(11.5));
                    }
                    for (t, n) in r.by_type.iter().take(6) {
                        kv(ui, t, n.to_string());
                    }
                }
                None => { ui.label(RichText::new("no relocation directory").color(muted()).size(12.0)); }
            }
        });
        });
    });
}

pub fn run(preload: Option<String>, batch: Option<String>) -> eframe::Result<()> {
    let preload = preload.or_else(|| std::env::var("DON_PRELOAD").ok());
    let mut native = eframe::NativeOptions::default();
    native.viewport = native.viewport.with_inner_size(Vec2::new(1500.0, 940.0)).with_min_inner_size(Vec2::new(1180.0, 700.0)).with_title("don — static PE analyzer");
    if let Ok(icon) = eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon.png")) {
        native.viewport = native.viewport.with_icon(std::sync::Arc::new(icon));
    }
    eframe::run_native(
        "don",
        native,
        Box::new(move |cc| Ok(Box::new(App::new(cc, preload.clone(), batch.clone())))),
    )
}

fn ov_hashes(ui: &mut egui::Ui, a: &Analysis) {
                card(ui, |ui| {
                    card_title(ui, "chip", "Hashes", None);
                    kv_copy(ui, "SHA-256", &a.hashes.sha256);
                    kv_copy(ui, "MD5", &a.hashes.md5);
                    if let Some(ih) = &a.hashes.imphash {
                        kv_copy(ui, "imphash", ih);
                    }
                    kv_copy(ui, "ssdeep", &a.fuzzy);
                    if let Some(pdb) = &a.parsed.pdb {
                        let short: String = pdb.path.chars().rev().take(30).collect::<String>().chars().rev().collect();
                        kv(ui, "PDB", short);
                    }
                });
}

const SEARCH_CATS: &[&str] = &["All", "Strings", "Imports", "Exports", "Functions", "Sections", "Network", "Findings"];

/// one searchable item: (category index, text, where, tab to jump to)
fn search_items(a: &Analysis) -> Vec<(usize, String, String, Tab)> {
    let mut v: Vec<(usize, String, String, Tab)> = Vec::new();
    for s in &a.strings { v.push((1, s.text.clone(), format!("{:#x} {}", s.offset, s.encoding), Tab::Strings)); }
    for i in a.parsed.imports.iter().chain(a.parsed.delay_imports.iter()) {
        v.push((2, format!("{}!{}", i.dll, ordinals::display_name(&i.dll, &i.name, i.ordinal)), "import".into(), Tab::Imports));
    }
    for e in &a.parsed.exports { v.push((3, e.name.clone().unwrap_or("<ordinal>".into()), format!("rva {:#x}", e.rva), Tab::Advanced)); }
    for (va, name, blocks, insns) in &a.functions { v.push((4, format!("{name}  @ {va:#x}"), format!("{blocks} blocks, {insns} insns"), Tab::Functions)); }
    for sec in &a.parsed.sections { v.push((5, sec.name.clone(), format!("entropy {:.2}", sec.entropy), Tab::Sections)); }
    for u in &a.iocs.urls { v.push((6, u.clone(), "url".into(), Tab::Network)); }
    for u in &a.iocs.ips { v.push((6, u.clone(), "ip".into(), Tab::Network)); }
    for u in &a.iocs.domains { v.push((6, u.clone(), "domain".into(), Tab::Network)); }
    for u in &a.iocs.emails { v.push((6, u.clone(), "email".into(), Tab::Network)); }
    for h in &a.api_hits { v.push((7, h.function.clone(), format!("API: {}", h.category), Tab::Apis)); }
    for b in &a.behaviors { v.push((7, b.name.to_string(), format!("behavior: {}", b.category), Tab::Behavior)); }
    for m in &a.mitre { v.push((7, format!("{} {}", m.technique, m.name), "MITRE".into(), Tab::Mitre)); }
    for pk in &a.packers { v.push((7, pk.name.clone(), format!("packer ({})", pk.confidence), Tab::Packers)); }
    for an in &a.anomalies { v.push((7, format!("{an:?}").chars().take(160).collect(), "anomaly".into(), Tab::Anomalies)); }
    v
}

fn tab_search(ui: &mut egui::Ui, a: &Analysis, q: &mut String, cat: &mut usize, goto: &mut Tab) {
    ui.horizontal(|ui| {
        heading(ui, "Search everything");
        // a fixed box: desired_width alone let the row shrink the field to about
        // 90 px, and the hint text then drew outside it
        let r = ui.add_sized([380.0, 24.0], egui::TextEdit::singleline(q).hint_text("string, API, function, URL, section, finding..."));
        if r.changed() { ui.ctx().request_repaint(); }
        if !q.is_empty() && ui.small_button("clear").clicked() { q.clear(); }
    });
    ui.horizontal(|ui| {
        for (i, c) in SEARCH_CATS.iter().enumerate() {
            let sel = *cat == i;
            if ui.add(egui::Button::new(RichText::new(*c).color(if sel { ACCENT } else { muted() })).stroke(Stroke::new(1.0_f32, if sel { ACCENT } else { border() }))).clicked() { *cat = i; }
        }
    });
    let needle = q.to_lowercase();
    if needle.len() < 2 {
        ui.add_space(8.0);
        ui.label(RichText::new("type at least 2 characters. Searches strings, imports, exports, functions, sections, network IOCs and findings of the loaded file. Click a result to jump to its tab.").color(muted()));
        return;
    }
    let items = search_items(a);
    let hits: Vec<&(usize, String, String, Tab)> = items.iter().filter(|(c, t, w, _)| (*cat == 0 || *c == *cat) && (t.to_lowercase().contains(&needle) || w.to_lowercase().contains(&needle))).collect();
    ui.label(RichText::new(format!("{} matches (of {} indexed items)", hits.len(), items.len())).size(11.5).color(muted()));
    ui.separator();
    let h = ui.available_height();
    egui::ScrollArea::vertical().id_salt("search_rows").max_height(h).auto_shrink([false, false]).show_rows(ui, 20.0, hits.len().min(5000), |ui, range| {
        for (c, t, w, tab) in &hits[range] {
            ui.horizontal(|ui| {
                chip(ui, SEARCH_CATS[*c], ACCENT);
                if ui.link(RichText::new(trunc(t, 110)).monospace().size(12.0)).on_hover_text(format!("open {}", tab.label())).clicked() { *goto = *tab; }
                ui.label(RichText::new(trunc(w, 40)).size(10.5).color(muted()));
            });
        }
    });
}


/// view for script / text files: two separate verdicts (text scan and bundled rules) and every finding
/// What the panel did, in the words of the branch that produced the report. A triaged
/// file was not text-scanned, so the script panel's label would describe work nobody did.
fn scan_label(from_triage: bool) -> &'static str {
    if from_triage { "triage" } else { "static scan" }
}

fn scan_note(from_triage: bool) -> &'static str {
    if from_triage {
        "triage: the file is only read, never run. A clean result does not prove the file is safe."
    } else {
        "static text scan: the file is only read, never run. A clean result does not prove it is safe."
    }
}

/// The ELF view: the report text from the module and, when the scan found nothing, the
/// module's own coverage sentence as the one header line, printed once. Built once per file.
fn elf_view(b: &[u8]) -> (Option<String>, String) {
    let head = match crate::elf_scan::scan(b) {
        Ok(r) if r.findings.is_empty() => Some(crate::elf_scan::coverage(&r)),
        _ => None,
    };
    let text = elf_text(head.as_deref(), crate::elf_scan::report(b).trim_end());
    (head, text)
}

/// The report as the view shows it: when the header line already carries the module's
/// closing sentence, that same sentence is not printed a second time under it.
fn elf_text(head: Option<&str>, report: &str) -> String {
    match (head, report.rsplit_once('\n')) {
        (Some(h), Some((rest, last))) if last == h => rest.trim_end().to_string(),
        _ => report.to_string(),
    }
}

fn tab_elf(ui: &mut egui::Ui, head: Option<&str>, text: &str) {
    egui::ScrollArea::vertical().show(ui, |ui| {
        if let Some(h) = head {
            wrap_mono(ui, h, 12.0, muted());
            ui.add_space(6.0);
        }
        card(ui, |ui| {
            card_title(ui, "file", "ELF", None);
            wrap_mono(ui, text, 12.0, fg());
        });
    });
}

fn tab_script(ui: &mut egui::Ui, path: &str, rep: &crate::script_scan::ScriptReport, m: &[rules::RuleMatch], from_triage: bool, cov: &str, extras: &[(String, String)]) {
    let col = |w: u32| if w >= 60 { BAD } else if w >= 30 { WARN } else { GOOD };
    let (rw, rl) = rules::verdict(m);
    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
        ui.horizontal(|ui| {
            wrap_mono(ui, &trunc(path, 70), 12.0, muted());
            pill_outlined(ui, &format!("rules: {rl}  {rw}/100"), col(rw));
            pill_outlined(ui, &format!("{}  {}/100", scan_label(from_triage), rep.score), col(rep.score));
        });
        ui.add_space(6.0);
        card(ui, |ui| {
            card_title(ui, "file", if from_triage { "Non-PE file (triage)" } else { "Script / text / Java file" }, None);
            ui.label(RichText::new(format!("type: {}", rep.file_kind)).size(13.0).color(fg()));
            if !from_triage {
                ui.label(RichText::new(format!("decode layers scanned: {} (scripts: URL-escape, base64 up to 3 deep; Java: constant pools parsed, nested jars up to 2 deep)", rep.layers)).size(12.0).color(muted()));
            }
            ui.label(RichText::new(scan_note(from_triage)).size(12.0).italics().color(muted()));
        });
        ui.add_space(6.0);
        card(ui, |ui| {
            card_title(ui, "alert", "Findings", Some(rep.findings.len()));
            if rep.findings.is_empty() { ui.label(RichText::new("none").color(muted())); }
            for f in &rep.findings {
                let c = match f.severity.as_str() { "high" => BAD, "warn" => WARN, _ => muted() };
                ui.horizontal_wrapped(|ui| {
                    wrap_mono(ui, &format!("[{}]", f.severity), 12.0, c);
                    if !from_triage {
                        wrap_mono(ui, &format!("layer {}", f.layer), 11.0, muted());
                    }
                    if f.kind != "triage" {
                        ui.label(RichText::new(&f.kind).strong().size(12.5).color(fg()));
                    }
                    // the row wraps, so a long value is shown in full instead of cut
                    // at 110 characters ("hijackable if its director...")
                    wrap_mono(ui, &trunc(&f.value, 400), 12.0, ACCENT);
                });
                ui.label(RichText::new(format!("    {}", f.note)).size(11.5).color(muted()));
            }
        });
        if !cov.is_empty() {
            ui.add_space(6.0);
            card(ui, |ui| {
                card_title(ui, "file", "Coverage", None);
                wrap_mono(ui, cov, 12.0, muted());
            });
        }
        for (title, text) in extras {
            ui.add_space(6.0);
            card(ui, |ui| {
                card_title(ui, "file", title, None);
                wrap_mono(ui, text, 12.0, fg());
            });
        }
        let pl = path.to_lowercase();
        if !from_triage && (rep.file_kind.to_lowercase().contains("java") || pl.ends_with(".jar") || pl.ends_with(".class")) {
            ui.add_space(6.0);
            card(ui, |ui| {
                card_title(ui, "file", "Recovered source (pseudo-Java)", None);
                let id = egui::Id::new(("javasrc", path.to_string()));
                let src: String = ui.data_mut(|d| d.get_temp_mut_or_insert_with(id, || {
                    let b = std::fs::read(path).unwrap_or_default();
                    let t = crate::java_dis::render(&b, false);
                    if t.len() > 200_000 { t[..t.char_indices().take_while(|(i, _)| *i < 200_000).last().map(|x| x.0).unwrap_or(0)].to_string() } else { t }
                }).clone());
                ui.label(RichText::new("bytecode is read and rendered as approximate Java. Same output from the CLI: don FILE decompile (add --raw for the instruction listing).").size(11.5).color(muted()));
                egui::ScrollArea::both().id_salt("javasrc_scroll").max_height(360.0).show(ui, |ui| {
                    wrap_mono(ui, &src, 11.5, fg());
                });
            });
        }
        ui.add_space(6.0);
        card(ui, |ui| {
            card_title(ui, "rules", "Bundled rules", Some(m.len()));
            if m.is_empty() { ui.label(RichText::new("no rule matched").color(muted())); }
            for r in m {
                ui.label(RichText::new(format!("[{}] {}  (+{})", r.severity, r.rule, r.weight)).size(12.5).color(WARN));
                ui.label(RichText::new(format!("    {}", r.description)).size(11.5).color(muted()));
            }
        });
    });
}

/// Write the chosen theme into the config file, keeping every other setting.
/// Returns the message shown in Settings.
fn save_theme(light: bool) -> (String, bool) {
    let mut cfg = config::load();
    cfg.theme = Some(if light { "light".into() } else { "dark".into() });
    match config::save(&cfg) {
        Ok(p) => (format!("theme saved to {}", p.display()), true),
        Err(e) => (format!("theme could not be saved: {e}"), false),
    }
}

fn apply_theme(ctx: &egui::Context) {
        let mut style = (*ctx.style()).clone();
        style.visuals = if is_light() { egui::Visuals::light() } else { egui::Visuals::dark() };
        style.visuals.panel_fill = bg();
        style.visuals.window_fill = bg();
        style.visuals.extreme_bg_color = card_bg();
        style.visuals.faint_bg_color = panel();
        style.visuals.selection.bg_fill = ACCENT.gamma_multiply(0.25);
        style.visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, fg());
        style.visuals.widgets.noninteractive.bg_fill = card_bg();
        style.visuals.widgets.inactive.bg_fill = card_bg();
        style.visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, fg());
        style.visuals.widgets.inactive.weak_bg_fill = card_bg();
        style.visuals.widgets.hovered.bg_fill = Color32::from_rgb(0x21, 0x26, 0x2d);
        style.visuals.widgets.hovered.weak_bg_fill = Color32::from_rgb(0x21, 0x26, 0x2d);
        style.visuals.widgets.active.bg_fill = ACCENT.gamma_multiply(0.35);
        style.visuals.widgets.active.weak_bg_fill = ACCENT.gamma_multiply(0.35);
        style.visuals.hyperlink_color = ACCENT;
        // solid scroll bars take their width out of the content instead of floating
        // over it, so the last column is never clipped by the bar
        style.spacing.scroll.floating = false;
        style.spacing.scroll.bar_width = 8.0;
        style.spacing.scroll.bar_inner_margin = 4.0;
        for r in [
            &mut style.visuals.widgets.noninteractive.corner_radius,
            &mut style.visuals.widgets.inactive.corner_radius,
            &mut style.visuals.widgets.hovered.corner_radius,
            &mut style.visuals.widgets.active.corner_radius,
            &mut style.visuals.widgets.open.corner_radius,
        ] {
            *r = egui::CornerRadius::same(6);
        }
        style.spacing.item_spacing = egui::vec2(8.0, 6.0);
        style.spacing.button_padding = egui::vec2(12.0, 6.0);
        ctx.set_style(style);
}

/// Colour for a line of triage text: red for high-severity items, amber for warnings, green for clean verdicts.
fn triage_line_color(l: &str) -> Option<Color32> {
    let t = l.trim_start();
    let low = t.to_lowercase();
    if t.starts_with("[high]") || t.starts_with("[behavior/high]") || t.starts_with("[rule/high]") { return Some(BAD); }
    if t.starts_with("[warn]") || t.starts_with("[behavior/medium]") || t.starts_with("[rule/warn]") || t.starts_with("[structure]") || t.starts_with("[packer]") { return Some(WARN); }
    if low.starts_with("verdict") || low.starts_with("rules") || low.starts_with("structure") {
        if low.contains("high") || low.contains("likely packed") || low.contains("packed (") { return Some(BAD); }
        if low.contains("suspicious") || low.contains("low (") || low.contains("low ") { return Some(WARN); }
        if low.contains("clean") || low.contains("normal") { return Some(GOOD); }
    }
    if low.starts_with("signature") && low.contains("unsigned") { return Some(WARN); }
    None
}

#[cfg(test)]
mod api_cat_tests {
    use super::api_category;
    #[test]
    fn categories() {
        assert_eq!(api_category("RegSetValueExW"), "registry");
        assert_eq!(api_category("InternetOpenUrlA"), "network");
        assert_eq!(api_category("CreateRemoteThread"), "process");
        assert_eq!(api_category("VirtualAllocEx"), "memory");
        assert_eq!(api_category("IsDebuggerPresent"), "evasion");
        assert_eq!(api_category("CryptEncrypt"), "crypto");
        assert_eq!(api_category("CreateServiceW"), "service");
        assert_eq!(api_category("WriteFile"), "file");
        assert_eq!(api_category("Frobnicate"), "other");
    }
}

#[cfg(test)]
mod png_tests {
    use super::png_to_rgba;

    fn enc(w: u32, h: u32, ct: png::ColorType, bd: png::BitDepth, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut e = png::Encoder::new(std::io::Cursor::new(&mut out), w, h);
            e.set_color(ct);
            e.set_depth(bd);
            let mut wr = e.write_header().unwrap();
            wr.write_image_data(data).unwrap();
        }
        out
    }

    #[test]
    fn decodes_rgba_png() {
        let px: Vec<u8> = (0..16u8).collect();
        let p = enc(2, 2, png::ColorType::Rgba, png::BitDepth::Eight, &px);
        let (w, h, rgba) = png_to_rgba(&p).expect("rgba png decodes");
        assert_eq!((w, h), (2, 2));
        assert_eq!(rgba.len(), 16);
        assert_eq!(&rgba[..4], &px[..4]);
    }

    #[test]
    fn decodes_rgb_and_grayscale_pngs() {
        let p = enc(2, 1, png::ColorType::Rgb, png::BitDepth::Eight, &[10, 20, 30, 40, 50, 60]);
        let (w, h, rgba) = png_to_rgba(&p).expect("rgb png decodes");
        assert_eq!((w, h), (2, 1));
        assert_eq!(rgba, vec![10, 20, 30, 255, 40, 50, 60, 255]);
        let p = enc(3, 1, png::ColorType::Grayscale, png::BitDepth::Eight, &[1, 2, 3]);
        let (w, h, rgba) = png_to_rgba(&p).expect("gray png decodes");
        assert_eq!((w, h), (3, 1));
        assert_eq!(rgba, vec![1, 1, 1, 255, 2, 2, 2, 255, 3, 3, 3, 255]);
    }

    #[test]
    fn junk_bytes_are_refused_not_panicked() {
        assert!(png_to_rgba(b"not a png at all").is_none());
        assert!(png_to_rgba(&[]).is_none());
        // truncated png header
        assert!(png_to_rgba(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0, 0]).is_none());
    }
}

fn draw_pane(ui: &mut egui::Ui, d: &diff::Diff, side: usize) {
    ui.add_space(8.0);
    card_title(ui, "", "headers", None);
    egui::Grid::new(if side == 0 { "cmp_h_a" } else { "cmp_h_b" })
        .num_columns(2)
        .spacing([12.0, 3.0])
        .striped(true)
        .show(ui, |ui| {
            for r in &d.header_rows {
                let v = if side == 0 { &r.a } else { &r.b };
                ui.label(RichText::new(&r.label).size(11.0).color(muted()));
                ui.label(RichText::new(v).size(11.5).monospace().color(if r.same { muted() } else { WARN }));
                ui.end_row();
            }
        });
    ui.add_space(10.0);
    let rows: Vec<&diff::SectionRow> = d
        .section_rows
        .iter()
        .filter(|r| if side == 0 { r.state != diff::RowState::Added } else { r.state != diff::RowState::Removed })
        .collect();
    card_title(ui, "", "sections and entropy", Some(rows.len()));
    egui::Grid::new(if side == 0 { "cmp_s_a" } else { "cmp_s_b" })
        .num_columns(6)
        .spacing([9.0, 4.0])
        .striped(true)
        .show(ui, |ui| {
            for h in ["", "name", "rva", "vsize", "raw", "entropy"] {
                ui.label(RichText::new(h).size(11.0).color(muted()));
            }
            ui.end_row();
            for r in rows {
                let (mark, col) = match r.state {
                    diff::RowState::Same => ("=", muted()),
                    diff::RowState::Changed => ("~", WARN),
                    diff::RowState::Added => ("+", GOOD),
                    diff::RowState::Removed => ("-", BAD),
                };
                let (ent, other) = if side == 0 { (r.entropy.0, r.entropy.1) } else { (r.entropy.1, r.entropy.0) };
                let (rva, vsize, raw) = if side == 0 {
                    (r.virtual_address.0, r.virtual_size.0, r.raw_size.0)
                } else {
                    (r.virtual_address.1, r.virtual_size.1, r.raw_size.1)
                };
                ui.label(RichText::new(mark).size(12.0).monospace().color(col));
                ui.label(RichText::new(&r.name).size(12.0).monospace().color(col));
                ui.label(RichText::new(format!("{rva:#x}")).size(11.5).monospace().color(muted()));
                ui.label(RichText::new(vsize.to_string()).size(11.5).monospace().color(muted()));
                ui.label(RichText::new(raw.to_string()).size(11.5).monospace().color(muted()));
                let ent_txt = if r.state == diff::RowState::Changed && (ent - other).abs() >= 0.005 {
                    format!("{ent:.2}  {:+.2}", ent - other)
                } else {
                    format!("{ent:.2}")
                };
                ui.label(RichText::new(ent_txt).size(12.5).monospace().color(if r.state == diff::RowState::Same { muted() } else { WARN }));
                ui.end_row();
            }
        });
    ui.add_space(10.0);
    let empty: Vec<String> = Vec::new();
    let lists: [(&str, &Vec<String>, &Vec<String>); 5] = [
        ("imports", &d.imports_added, &d.imports_removed),
        ("exports", &d.exports_added, &d.exports_removed),
        ("urls", &d.urls_added, &d.urls_removed),
        ("domains", &d.domains_added, &d.domains_removed),
        ("ips", &d.ips_added, &d.ips_removed),
    ];
    let mut shown = false;
    for (name, added, removed) in lists {
        let (mine, tag, col) = if side == 0 { (removed, "only in A", BAD) } else { (added, "only in B", GOOD) };
        if mine.is_empty() {
            continue;
        }
        if !shown {
            card_title(ui, "", if side == 0 { "only in A" } else { "only in B" }, None);
            shown = true;
        }
        ui.label(RichText::new(name).color(ACCENT).size(12.5));
        for x in mine.iter().take(30) {
            wrap_mono(ui, &format!("  {tag}: {x}"), 11.5, col);
        }
    }
    let _ = empty;
    if side == 0 && !d.section_detail.is_empty() {
        card_title(ui, "", "rewritten sections", None);
        for x in d.section_detail.iter().take(30) {
            wrap_mono(ui, &format!("  {x}"), 11.5, WARN);
        }
    }
}

#[cfg(test)]
mod clause_note_tests {
    use super::clause_note;

    /// The real note the Unpack panel shows for a PECompact file, the one that
    /// used to end at "stage-2 stub at +0x..." in the panel.
    const PECOMPACT: &str = r#"/tmp/samples/pecompact_cmd.exe: PECompact stage 1 decoded, payload NOT recovered (0x16dc bytes of aPLib from the handler's stream, stage-2 stub at +0x9e0 inside that blob, stage-2 header 0xe0 bytes, 5 import descriptor(s) declared including the terminator). the payload's import descriptor table is not in the file: it sits at RVA 0x227d0, past the raw data of its section, and is written at run time by generated code running out of a separate allocation (emulator write log: byte-at-a-time stores into the image from code that does not exist on disk). No image was produced, so this file is not unpacked; `unpack --emu` runs the stub in Don's own CPU interpreter"#;

    #[test]
    fn a_long_note_ends_on_a_whole_clause_not_inside_a_value() {
        let out = clause_note(PECOMPACT, 150);
        assert!(out.len() < PECOMPACT.len(), "{out}");
        assert!(out.ends_with(')'), "ends mid-thought: {out}");
        let last = out.rsplit(' ').next().unwrap_or("");
        assert!(!last.starts_with("+0x") && !last.starts_with("0x"), "ends inside a value: {out}");
    }

    #[test]
    fn a_note_that_fits_is_printed_whole() {
        let s = "PECompact stage 1 decoded, payload NOT recovered";
        assert_eq!(clause_note(s, 150), s);
    }

    #[test]
    fn a_bracket_is_never_cut_through() {
        let s = "alpha (beta, gamma, delta), epsilon, zeta";
        assert_eq!(clause_note(s, 20), "alpha (beta, gamma, delta)");
    }

    #[test]
    fn a_note_with_no_clause_boundary_falls_back_to_the_last_whole_word() {
        let s = "aaaaaaaaaa bbbbbbbbbb cccccccccc dddddddddd";
        let out = clause_note(s, 25);
        assert_eq!(out, "aaaaaaaaaa bbbbbbbbbb ...");
    }
}

/// The coverage line the panel prints, taken from the module that produced the report
/// so the GUI and the CLI cannot say different things about the same file.
fn coverage_line(rep: &crate::script_scan::ScriptReport, cov: &str) -> String {
    let text = crate::script_scan::report_text(rep, &crate::script_scan::mitre(rep), cov);
    text.lines()
        .find(|l| l.starts_with("covered: ") || l.starts_with("no script indicators found: "))
        .unwrap_or("")
        .trim_end()
        .to_string()
}

/// What the triage report says that the findings list drops: the layout and indicators
/// lines and the next commands, plus, for an ELF file, the ELF module's own report so the
/// hardening line and its findings (or its coverage line when it has none) are shown.
fn triage_extras(t: &str, bytes: &[u8]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    if crate::elf_scan::is_elf(bytes) {
        out.push(("ELF".to_string(), crate::elf_scan::report(bytes).trim_end().to_string()));
    }
    let line_of = |prefix: &str| t.lines().find(|l| l.starts_with(prefix)).map(|l| l[prefix.len()..].trim().to_string());
    if let Some(v) = line_of("layout    :") { out.push(("Layout".to_string(), v)); }
    if let Some(v) = line_of("indicators:") { out.push(("Indicators".to_string(), v)); }
    let steps: Vec<String> = t.lines().skip_while(|l| !l.starts_with("next steps")).skip(1).take_while(|l| l.starts_with(' ')).map(|l| l.trim().to_string()).collect();
    if !steps.is_empty() { out.push(("Next steps".to_string(), steps.join("\n"))); }
    out
}

fn java_coverage_line(j: &crate::java_scan::JavaReport) -> String {
    if j.findings.is_empty() { crate::java_scan::quiet_line(j) } else { crate::java_scan::coverage(j) }
}

fn archive_coverage_lines(r: &crate::archive::ArchiveReport, bytes: usize) -> (String, String) {
    (crate::archive::read_line(r, bytes), crate::archive::triaged_line(r))
}

fn checkbox_visuals(v: &mut egui::Visuals) {
    v.widgets.inactive.bg_fill = bg();
    v.widgets.inactive.bg_stroke = Stroke::new(1.5_f32, muted());
    v.widgets.hovered.bg_fill = bg();
    v.widgets.hovered.bg_stroke = Stroke::new(1.5_f32, ACCENT);
    v.widgets.active.bg_fill = bg();
    v.widgets.active.bg_stroke = Stroke::new(1.5_f32, ACCENT);
}

/// A checkbox whose box shows against the card: the theme's own fill matches the card,
/// so the stock box is invisible and the line reads as plain text.
fn boxed_checkbox(ui: &mut egui::Ui, on: &mut bool, label: &str) -> egui::Response {
    ui.scope(|ui| {
        checkbox_visuals(ui.visuals_mut());
        ui.checkbox(on, label)
    }).inner
}

const STRINGS_MIN: usize = 6;

fn strings_coverage_line(found: usize, bytes: usize) -> String {
    crate::strings::summary_line(found, STRINGS_MIN, bytes)
}

fn strings_count_line(shown: usize, found: usize, hidden: usize) -> String {
    if hidden == 0 { format!("{shown} of {found} found") } else { format!("{shown} of {found} found, {hidden} hidden as byte runs rather than words (tick show all to see them)") }
}

fn wordlike(t: &str) -> bool {
    let chars: Vec<char> = t.chars().collect();
    if chars.is_empty() { return false; }
    let plain = chars.iter().filter(|c| c.is_alphanumeric() || matches!(c, ' ' | '.' | '-' | '_' | '/' | '\\' | ':' | '@' | '%' | '(' | ')' | '\'' | '"' | ',')).count();
    if plain * 10 < chars.len() * 8 { return false; }
    let mut run: Vec<char> = Vec::new();
    let mut ok = false;
    for c in chars.iter().chain(std::iter::once(&' ')) {
        if c.is_alphabetic() { run.push(*c); continue; }
        if run.len() >= 4 {
            let vowels = run.iter().filter(|c| "aeiouAEIOU".contains(**c)).count();
            let flips = run.windows(2).filter(|w| w[0].is_lowercase() && w[1].is_uppercase()).count();
            let all_upper = run.iter().all(|c| c.is_uppercase());
            if vowels * 100 >= run.len() * 20 && vowels * 100 <= run.len() * 70 && (flips * 3 <= run.len() || all_upper) { ok = true; }
        }
        run.clear();
    }
    ok
}

fn il_coverage_line(rendered: &str) -> String {
    rendered.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("").to_string()
}

#[cfg(test)]
mod panel_coverage_tests {
    use super::*;

    #[test]
    fn the_java_panel_asks_for_the_branch_it_is_in() {
        let mut j = crate::java_scan::JavaReport { file_kind: "jar".into(), score: 0, classes: 3, entries: 5, mangled_names: 0, total_names: 0, main_class: String::new(), findings: vec![], mitre: vec![], iocs: vec![] };
        assert_eq!(java_coverage_line(&j), crate::java_scan::quiet_line(&j));
        j.findings.push(crate::script_scan::Finding { kind: "k".into(), severity: "warn".into(), layer: 0, value: "v".into(), note: "n".into() });
        assert_eq!(java_coverage_line(&j), crate::java_scan::coverage(&j));
    }

    #[test]
    fn the_archive_panel_prints_the_module_lines() {
        let r = crate::archive::ArchiveReport { container: "zip".into(), entries_scanned: 2, entries_triaged: 1, entries_total: 4, truncated: false, findings: vec![], entries: vec![], worst: "clean".into() };
        let (a, b) = archive_coverage_lines(&r, 777);
        assert_eq!(a, crate::archive::read_line(&r, 777));
        assert_eq!(b, crate::archive::triaged_line(&r));
        assert!(a.contains("777"), "{a}");
    }

    #[test]
    fn the_strings_panel_prints_the_module_line_in_both_branches() {
        assert_eq!(strings_coverage_line(0, 64), crate::strings::summary_line(0, 6, 64));
        assert_eq!(strings_coverage_line(9, 64), crate::strings::summary_line(9, 6, 64));
        assert_ne!(strings_coverage_line(0, 64), strings_coverage_line(9, 64));
    }

    #[test]
    fn the_checkbox_box_is_drawn_against_the_card() {
        let mut v = egui::Visuals::dark();
        checkbox_visuals(&mut v);
        for (name, w) in [("idle", &v.widgets.inactive), ("hovered", &v.widgets.hovered), ("pressed", &v.widgets.active)] {
            assert!(w.bg_stroke.width >= 1.0, "{name}: no outline");
            assert_ne!(w.bg_fill, card_bg(), "{name}: the box matches the card");
            assert_ne!(w.bg_stroke.color, card_bg(), "{name}: the outline matches the card");
            assert_ne!(w.bg_stroke.color, w.bg_fill, "{name}: the outline matches the fill");
        }
    }

    const TRIAGE_SAMPLE: &str = "TRIAGE\nfile type : ELF executable (Linux)\nverdict   : CLEAN-LOOKING (heuristic score 0/100, capability not proof)\nlayout    : shared object / PIE, x86-64, 13 segment(s), 31 section(s)\nindicators: 4 URLs, 4 domains (see: ioc)\ntop reasons:\n  [info] stripped: no full symbol table\nnext steps:\n  don f elf\n  don f strings\nstatic analysis only: the file was never run.\n";

    #[test]
    fn the_triage_panel_carries_the_lines_the_findings_list_drops() {
        let x = triage_extras(TRIAGE_SAMPLE, b"not an elf");
        let find = |t: &str| x.iter().find(|(k, _)| k == t).map(|(_, v)| v.clone());
        assert_eq!(find("Layout").as_deref(), Some("shared object / PIE, x86-64, 13 segment(s), 31 section(s)"));
        assert_eq!(find("Indicators").as_deref(), Some("4 URLs, 4 domains (see: ioc)"));
        assert_eq!(find("Next steps").as_deref(), Some("don f elf\ndon f strings"));
        assert!(find("ELF").is_none(), "a file with no ELF signature gets no ELF card");
    }

    #[test]
    fn an_elf_file_gets_the_elf_modules_own_report() {
        let mut b = vec![0u8; 64];
        b[..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        b[4] = 2; b[5] = 1;
        assert!(crate::elf_scan::is_elf(&b));
        let x = triage_extras(TRIAGE_SAMPLE, &b);
        let card = x.iter().find(|(k, _)| k == "ELF").expect("an ELF card");
        assert_eq!(card.1, crate::elf_scan::report(&b).trim_end());
    }

    fn elf_header_bytes() -> Vec<u8> {
        let mut b = vec![0u8; 64];
        b[..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        b[4] = 2; b[5] = 1;
        b
    }

    #[test]
    fn the_elf_view_is_the_modules_report_and_never_blank() {
        let b = elf_header_bytes();
        let (head, text) = elf_view(&b);
        assert_eq!(text, crate::elf_scan::report(&b).trim_end());
        assert!(!text.is_empty());
        match crate::elf_scan::scan(&b) {
            Ok(r) if r.findings.is_empty() => assert_eq!(head.as_deref(), Some(crate::elf_scan::coverage(&r).as_str())),
            _ => assert!(head.is_none()),
        }
    }

    #[test]
    fn the_header_sentence_is_not_printed_twice_under_the_header() {
        let sentence = "findings : none across 15 section(s), 0 imported and 0 exported symbol(s) read";
        let report = format!("hardening : PIE yes, NX yes\nsections (2):\n  .text  0x1000 10 bytes\n{sentence}");
        assert_eq!(elf_text(Some(sentence), &report), "hardening : PIE yes, NX yes\nsections (2):\n  .text  0x1000 10 bytes");
        assert_eq!(elf_text(None, &report), report);
        let other = format!("hardening : PIE yes\nfindings (1):\n[medium] stack is executable");
        assert_eq!(elf_text(Some(sentence), &other), other);
    }

    #[test]
    fn a_non_elf_file_gets_the_modules_one_line_and_no_header() {
        let (head, text) = elf_view(b"MZ not an elf at all");
        assert!(head.is_none());
        assert_eq!(text, crate::elf_scan::report(b"MZ not an elf at all").trim_end());
        assert!(!text.is_empty());
    }

    #[test]
    fn the_unpack_badge_reads_the_files_written_not_the_sentence() {
        let files = vec![("/tmp/a_unpacked.exe".to_string(), 4096usize)];
        let text = "emulator: 900 steps, stopped on an unsupported instruction";
        let (word, _, sentence) = unpack_verdict(text, &files, true);
        assert_eq!(word, "UNPACKED");
        assert!(sentence.contains("rebuilt PE"), "{sentence}");
    }

    #[test]
    fn a_sentence_naming_a_file_from_an_earlier_run_does_not_set_the_badge() {
        let text = "unpacked: /tmp/old_run_unpacked.exe\nnothing was recovered, so no file was written.";
        let (word, _, sentence) = unpack_verdict(text, &[], false);
        assert_eq!(word, "NOT UNPACKED");
        assert!(sentence.contains("No image was written"), "{sentence}");
    }

    #[test]
    fn a_memory_image_is_not_a_rebuilt_pe_whatever_the_text_says() {
        let files = vec![("/tmp/a_unpacked.exe".to_string(), 512usize)];
        let text = "unpacked: /tmp/a_unpacked.exe\nrebuilt PE: 512 bytes, entry RVA 0x1000, headers parse: yes";
        let (word, _, sentence) = unpack_verdict(text, &files, false);
        assert_eq!(word, "MEMORY IMAGE ONLY");
        assert_eq!(sentence, "A file was written next to the original, but the run did not hand over to a rebuilt PE.");
    }

    #[test]
    fn a_triage_text_without_those_lines_adds_no_card() {
        assert!(triage_extras("TRIAGE\nverdict   : CLEAN-LOOKING\n", b"plain").is_empty());
    }

    #[test]
    fn the_strings_panel_uses_the_cli_default_minimum() {
        assert_eq!(STRINGS_MIN, 6);
    }

    #[test]
    fn instruction_bytes_read_as_noise_and_real_strings_do_not() {
        for n in ["H/Sd)d", ")D+Nv", "xg!Da", "CP&5a/", "SgF#4", "w&\\af", "Zvy/u"] {
            assert!(!wordlike(n), "{n}");
        }
        for w in ["!This program cannot be run in DOS mode.", ".text", ".rdata", "www.sysinternals.com", "VarFileInfo", "Translation", "kernel32.dll", "C:\\Windows\\System32"] {
            assert!(wordlike(w), "{w}");
        }
    }

    #[test]
    fn the_count_line_always_states_the_true_total() {
        assert_eq!(strings_count_line(390, 390, 0), "390 of 390 found");
        let l = strings_count_line(120, 390, 270);
        assert!(l.starts_with("120 of 390 found, 270 hidden"), "{l}");
    }

    #[test]
    fn the_netscan_panel_line_is_the_module_line() {
        let s = crate::netscan::EndpointScan { endpoints: vec![], regions: vec![], families: vec![], candidates: 3 };
        let line = crate::netscan::coverage(&s);
        assert!(line.contains("none found") && line.contains('3'), "{line}");
    }

    #[test]
    fn the_il_panel_line_is_the_last_line_of_the_module_render() {
        let none = crate::dotnet_il::empty_bodies_line(12, 9, 3);
        assert_eq!(il_coverage_line(&format!("{none}\n")), none);
        let some = crate::dotnet_il::coverage(2, 5, 1, 0);
        assert_eq!(il_coverage_line(&format!("\nbody\n\n{some}\n")), some);
    }

    #[test]
    fn the_carve_panel_line_is_the_module_line_for_each_branch() {
        let data = vec![0u8; 64];
        let empty = crate::carve::coverage(&data, &[]);
        assert!(empty.starts_with("no embedded payloads found"), "{empty}");
        let p = crate::carve::Payload { offset: 4, size: 8, kind: "x".into(), encoding: "plain".into(), size_exact: true, md5: String::new(), sha256: String::new(), note: String::new() };
        let found = crate::carve::coverage(&data, &[p]);
        assert!(found.starts_with("1 embedded payload(s) found"), "{found}");
    }
}

#[cfg(test)]
mod coverage_tests {
    use super::*;

    fn line_for(bytes: &[u8]) -> (String, String, usize) {
        let rep = crate::script_scan::scan(bytes);
        let cov = crate::script_scan::coverage(bytes.len(), &rep);
        let line = coverage_line(&rep, &cov);
        let text = crate::script_scan::report_text(&rep, &crate::script_scan::mitre(&rep), &cov);
        (line, text, rep.findings.len())
    }

    // The panel prints the line the CLI prints for the same file, taken from the report
    // text rather than formatted here.
    #[test]
    fn the_panel_line_is_the_line_the_cli_prints() {
        for b in [
            b"plain words, no pattern in here".as_slice(),
            b"$c = New-Object Net.WebClient\n$c.DownloadString(\"http://example.test/a\")\n".as_slice(),
        ] {
            let (line, text, _) = line_for(b);
            assert!(!line.is_empty(), "no coverage line found in the report");
            assert!(text.contains(&line), "the CLI report does not carry the panel's line: {line}");
        }
    }

    // Both cases have to say something, and they say different things.
    #[test]
    fn the_panel_line_speaks_in_both_cases() {
        let (clean, _, n) = line_for(b"plain words, no pattern in here");
        assert_eq!(n, 0, "the quiet sample was expected to match nothing: {clean}");
        assert!(clean.starts_with("no script indicators found: "), "{clean}");
        assert!(clean.ends_with("(a clean result does not prove the file is safe)"), "{clean}");

        let hit_bytes = b"$c = New-Object Net.WebClient\n$c.DownloadString(\"http://example.test/a\")\n";
        let (hit, _, n) = line_for(hit_bytes);
        if n > 0 {
            assert!(hit.starts_with("covered: "), "{hit}");
        }
    }

    // The numbers in the panel are the module's, never a copy.
    #[test]
    fn the_panel_line_carries_the_module_numbers() {
        let b = b"powershell -enc AAAA";
        let (line, _, _) = line_for(b);
        assert!(line.contains(&format!("{} byte(s) of text", b.len())), "{line}");
        assert!(line.contains("43 pattern(s)"), "{line}");
    }
}

#[cfg(test)]
mod triage_header_tests {
    use super::*;

    // A triaged binary was never text-scanned. The panel used to carry the script
    // panel's label and note over it, which described work nobody did.
    #[test]
    fn a_triaged_file_is_not_described_as_text_scanned() {
        assert_eq!(scan_label(true), "triage");
        let note = scan_note(true);
        assert!(note.starts_with("triage: "), "{note}");
        assert!(!note.contains("static text scan"), "{note}");
        assert!(note.contains("never run"), "{note}");
        assert!(note.contains("does not prove"), "{note}");
    }

    // The script branch keeps the words it earned.
    #[test]
    fn a_scanned_script_keeps_its_own_words() {
        assert_eq!(scan_label(false), "static scan");
        let note = scan_note(false);
        assert!(note.starts_with("static text scan: "), "{note}");
        assert!(note.contains("never run"), "{note}");
        assert!(note.contains("does not prove"), "{note}");
    }

    // The two branches must not say the same thing, or the gate has no effect.
    #[test]
    fn the_two_branches_read_differently() {
        assert_ne!(scan_label(true), scan_label(false));
        assert_ne!(scan_note(true), scan_note(false));
    }
}

/// Instructions with the data they name. The left side is every discovered function; the right
/// side is the listing for the selected one, rendered by the same code the CLI prints, so the
/// window and the terminal cannot drift apart.
fn tab_listing(ui: &mut egui::Ui, a: &Analysis, sel: &mut Option<u64>, cache: &mut Option<(u64, String)>) {
    if a.functions.is_empty() {
        card(ui, |ui| {
            ui.label(RichText::new("no functions were discovered in this file").color(muted()));
        });
        return;
    }
    if sel.is_none() {
        *sel = Some(a.functions[0].0);
    }
    let mut pick: Option<u64> = None;
    ui.horizontal_top(|ui| {
        egui::Frame::default()
            .fill(card_bg())
            .stroke(Stroke::new(1.0_f32, border()))
            .corner_radius(10u8)
            .inner_margin(egui::Margin::same(8))
            .show(ui, |ui| {
                ui.set_min_width(250.0);
                ui.set_max_width(300.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new(format!("{} functions", a.functions.len())).size(11.0).color(muted()));
                    ui.add_space(3.0);
                    egui::ScrollArea::vertical().id_salt("listing_functions").max_height((ui.available_height() - 8.0).max(120.0)).show(ui, |ui| {
                        for (start, name, blocks, insns) in &a.functions {
                            let on = *sel == Some(*start);
                            if ui
                                .selectable_label(on, RichText::new(format!("{start:#x}  {name}")).monospace().size(11.5))
                                .on_hover_text(format!("{blocks} blocks, {insns} instructions"))
                                .clicked()
                            {
                                pick = Some(*start);
                            }
                        }
                    });
                });
            });
        ui.add_space(8.0);
        let want = pick.or(*sel);
        if let Some(start) = want {
            if cache.as_ref().map(|(s, _)| *s) != Some(start) {
                let mut d = disasm::Disassembler::new(&a.parsed);
                let funcs = d.discover(2000);
                let strings = disasm::string_map(&a.parsed, 4);
                let text = funcs
                    .iter()
                    .find(|f| f.start == start)
                    .map(|f| d.listing_text(f, &strings))
                    .unwrap_or_else(|| format!("function {start:#x} is not in this file's discovered set"));
                *cache = Some((start, text));
                *sel = Some(start);
            }
            egui::Frame::default()
                .fill(card_bg())
                .stroke(Stroke::new(1.0_f32, border()))
                .corner_radius(10u8)
                .inner_margin(egui::Margin::same(8))
                .show(ui, |ui| {
                    ui.set_min_width((ui.available_width() - 12.0).max(120.0));
                    egui::ScrollArea::both().id_salt("listing_text").show(ui, |ui| {
                        if let Some((_, text)) = cache.as_ref() {
                            ui.add(egui::Label::new(RichText::new(text.as_str()).monospace().size(11.5)).selectable(true));
                        }
                    });
                });
        }
    });
}

/// Who calls this function and what it calls, with each row a jump to that function. The edges
/// are the same ones the CLI prints, built from the same cross-reference pass.
fn tab_callgraph(
    ui: &mut egui::Ui,
    a: &Analysis,
    sel: &mut Option<u64>,
    cache: &mut Option<(u64, Vec<(u64, String)>, Vec<(u64, String)>)>,
    drawn: &mut Option<((bool, Option<u64>), Vec<(u64, String, usize, usize)>, Vec<(u64, u64)>)>,
    zoom: &mut f32,
    pan: &mut egui::Vec2,
    all: &mut bool,
) {
    if a.functions.is_empty() {
        card(ui, |ui| {
            ui.label(RichText::new("no functions were discovered in this file").color(muted()));
        });
        return;
    }
    if sel.is_none() {
        *sel = Some(a.functions[0].0);
    }
    let mut pick: Option<u64> = None;
    ui.horizontal_top(|ui| {
        egui::Frame::default()
            .fill(card_bg())
            .stroke(Stroke::new(1.0_f32, border()))
            .corner_radius(10u8)
            .inner_margin(egui::Margin::same(8))
            .show(ui, |ui| {
                ui.set_min_width(250.0);
                ui.set_max_width(300.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new(format!("{} functions", a.functions.len())).size(11.0).color(muted()));
                    ui.add_space(3.0);
                    egui::ScrollArea::vertical()
                        .id_salt("cg_functions")
                        .max_height((ui.available_height() - 8.0).max(120.0))
                        .show(ui, |ui| {
                            for (start, name, _, _) in &a.functions {
                                let on = *sel == Some(*start);
                                if ui.selectable_label(on, RichText::new(format!("{start:#x}  {name}")).monospace().size(11.5)).clicked() {
                                    pick = Some(*start);
                                }
                            }
                        });
                });
            });
        ui.add_space(8.0);
        let want_mode = (*all, if *all { None } else { *sel });
        if drawn.as_ref().map(|(k, _, _)| *k) != Some(want_mode) {
            let r = xrefs::build(&a.parsed, 2000);
            let mut degree: std::collections::BTreeMap<u64, (usize, usize)> = std::collections::BTreeMap::new();
            for (start, _, _, _) in &a.functions {
                degree.insert(*start, (0, 0));
            }
            let mut edges: Vec<(u64, u64)> = Vec::new();
            for x in &r.xrefs {
                if matches!(x.kind, xrefs::XrefKind::Call) && x.from_func != x.to {
                    edges.push((x.from_func, x.to));
                }
            }
            edges.sort_unstable();
            edges.dedup();
            for (from, to) in &edges {
                if let Some(e) = degree.get_mut(from) {
                    e.1 += 1;
                }
                if let Some(e) = degree.get_mut(to) {
                    e.0 += 1;
                }
            }
            let mut nodes: Vec<(u64, String, usize, usize)> = a
                .functions
                .iter()
                .map(|(start, name, _, _)| {
                    let (ins, outs) = degree.get(start).copied().unwrap_or((0, 0));
                    (*start, name.clone(), ins, outs)
                })
                .collect();
            nodes.sort_by_key(|(start, _, ins, outs)| (std::cmp::Reverse(*ins + *outs), *start));
            if !*all {
                // reachable from the selection in either direction: what this function drags in
                // and what drags it in, which is the neighbourhood a reader is following
                let mut near: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();
                if let Some(root) = *sel {
                    near.insert(root);
                    let mut queue = std::collections::VecDeque::from(vec![root]);
                    while let Some(at) = queue.pop_front() {
                        for (f, t) in &edges {
                            for (a1, b1) in [(*f, *t), (*t, *f)] {
                                if a1 == at && near.insert(b1) {
                                    queue.push_back(b1);
                                }
                            }
                        }
                    }
                }
                nodes.retain(|(start, _, _, _)| near.contains(start));
            }
            nodes.truncate(200);
            *drawn = Some((want_mode, nodes, edges));
        }
        let want = pick.or(*sel);
        if let Some(start) = want {
            if cache.as_ref().map(|(s, _, _)| *s) != Some(start) {
                let r = xrefs::build(&a.parsed, 2000);
                let mut calls: Vec<(u64, String)> = Vec::new();
                let mut called_by: Vec<(u64, String)> = Vec::new();
                for x in &r.xrefs {
                    if !matches!(x.kind, xrefs::XrefKind::Call) {
                        continue;
                    }
                    if x.from_func == start {
                        calls.push((x.to, x.target.clone()));
                    }
                    if x.to == start {
                        called_by.push((x.from_func, format!("{:#x}", x.from)));
                    }
                }
                calls.sort();
                calls.dedup();
                called_by.sort();
                called_by.dedup();
                *cache = Some((start, calls, called_by));
                *sel = Some(start);
            }
            egui::Frame::default()
                .fill(card_bg())
                .stroke(Stroke::new(1.0_f32, border()))
                .corner_radius(10u8)
                .inner_margin(egui::Margin::same(10))
                .show(ui, |ui| {
                    ui.set_min_width((ui.available_width() - 12.0).max(160.0));
                    ui.vertical(|ui| {
                        if let Some((_, nodes, edges)) = drawn.as_ref() {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(format!("call graph: {} functions", nodes.len())).size(12.0).strong());
                                ui.add_space(8.0);
                                ui.label(RichText::new(format!("{:.0}%  scroll to zoom, drag to pan", *zoom * 100.0)).size(10.0).color(muted()));
                            });
                            ui.label(RichText::new("click a box to select that function").size(10.5).color(muted()));
                            draw_callgraph(ui, nodes, edges, sel, zoom, pan);
                            ui.add_space(8.0);
                        }
                        if let Some((_, calls, called_by)) = cache.as_ref() {
                            ui.label(RichText::new(format!("calls ({})", calls.len())).size(12.0).strong());
                            if calls.is_empty() {
                                ui.label(RichText::new("this function makes no direct call").size(11.0).color(muted()));
                            }
                            for (to, name) in calls.iter().take(60) {
                                if ui.link(RichText::new(format!("{to:#x}  {name}")).monospace().size(11.5)).clicked() {
                                    pick = Some(*to);
                                }
                            }
                            ui.add_space(8.0);
                            ui.label(RichText::new(format!("called by ({})", called_by.len())).size(12.0).strong());
                            if called_by.is_empty() {
                                ui.label(RichText::new("nothing in this file calls it directly").size(11.0).color(muted()));
                            }
                            for (from, site) in called_by.iter().take(60) {
                                if ui.link(RichText::new(format!("{from:#x}  from {site}")).monospace().size(11.5)).clicked() {
                                    pick = Some(*from);
                                }
                            }
                        }
                    });
                });
        }
    });
}

/// The call graph drawn by hand: one column per depth from the roots, one box per function, an
/// arrow per direct call. No layout engine - the graph is a few hundred nodes at most and a grid
/// is enough to read it.
fn draw_callgraph(
    ui: &mut egui::Ui,
    nodes: &[(u64, String, usize, usize)],
    edges: &[(u64, u64)],
    sel: &mut Option<u64>,
    zoom: &mut f32,
    pan: &mut egui::Vec2,
) {
    let COL: f32 = 210.0 * *zoom;
    let ROW: f32 = 52.0 * *zoom;
    let BOX_W: f32 = 170.0 * *zoom;
    let BOX_H: f32 = 34.0 * *zoom;
    let mut out_edges: std::collections::BTreeMap<u64, Vec<u64>> = std::collections::BTreeMap::new();
    let mut has_caller: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();
    for (from, to) in edges {
        out_edges.entry(*from).or_default().push(*to);
        has_caller.insert(*to);
    }
    // depth from the roots: a function nothing in the drawing calls is a root, and everything
    // reachable from it sits one column further out. Unreached nodes keep their own column at the
    // end rather than pretending to a depth they do not have.
    let mut depth: std::collections::BTreeMap<u64, usize> = std::collections::BTreeMap::new();
    let mut queue: std::collections::VecDeque<(u64, usize)> = std::collections::VecDeque::new();
    for (addr, _, _, _) in nodes {
        if !has_caller.contains(addr) {
            depth.insert(*addr, 0);
            queue.push_back((*addr, 0));
        }
    }
    if queue.is_empty() {
        if let Some((addr, _, _, _)) = nodes.first() {
            depth.insert(*addr, 0);
            queue.push_back((*addr, 0));
        }
    }
    while let Some((at, d)) = queue.pop_front() {
        if d >= 8 {
            continue;
        }
        for to in out_edges.get(&at).cloned().unwrap_or_default() {
            if !depth.contains_key(&to) {
                depth.insert(to, d + 1);
                queue.push_back((to, d + 1));
            }
        }
    }
    let deepest = depth.values().copied().max().unwrap_or(0) + 1;
    for (addr, _, _, _) in nodes {
        depth.entry(*addr).or_insert(deepest);
    }
    // one list per column, then two passes of barycentre ordering: a box sits opposite the
    // average row of the boxes that call it, which is what keeps arrows from crossing
    let mut columns: std::collections::BTreeMap<usize, Vec<u64>> = std::collections::BTreeMap::new();
    for (addr, _, _, _) in nodes {
        let d = depth.get(addr).copied().unwrap_or(0);
        columns.entry(d).or_default().push(*addr);
    }
    for v in columns.values_mut() {
        v.sort_unstable();
    }
    let mut callers: std::collections::BTreeMap<u64, Vec<u64>> = std::collections::BTreeMap::new();
    for (from, to) in edges {
        callers.entry(*to).or_default().push(*from);
    }
    let mut row_of: std::collections::BTreeMap<u64, f32> = std::collections::BTreeMap::new();
    for (d, v) in columns.iter() {
        let _ = d;
        for (i, a) in v.iter().enumerate() {
            row_of.insert(*a, i as f32);
        }
    }
    let depths: Vec<usize> = columns.keys().copied().collect();
    for _ in 0..2 {
        for d in depths.iter().copied() {
            let Some(v) = columns.get(&d).cloned() else { continue };
            let mut keyed: Vec<(f32, u64)> = v
                .iter()
                .map(|a| {
                    let cs = callers.get(a).cloned().unwrap_or_default();
                    let known: Vec<f32> = cs.iter().filter_map(|c| row_of.get(c).copied()).collect();
                    let k = if known.is_empty() { row_of.get(a).copied().unwrap_or(0.0) } else { known.iter().sum::<f32>() / known.len() as f32 };
                    (k, *a)
                })
                .collect();
            keyed.sort_by(|x, y| x.0.partial_cmp(&y.0).unwrap_or(std::cmp::Ordering::Equal).then(x.1.cmp(&y.1)));
            for (i, (_, a)) in keyed.iter().enumerate() {
                row_of.insert(*a, i as f32);
            }
            columns.insert(d, keyed.into_iter().map(|(_, a)| a).collect());
        }
    }
    let mut pos: std::collections::BTreeMap<u64, egui::Rect> = std::collections::BTreeMap::new();
    let mut max_rows = 1usize;
    for (d, v) in columns.iter() {
        max_rows = max_rows.max(v.len());
        for (i, addr) in v.iter().enumerate() {
            let x = *d as f32 * COL;
            let y = i as f32 * ROW;
            pos.insert(*addr, egui::Rect::from_min_size(egui::pos2(x, y), egui::vec2(BOX_W, BOX_H)));
        }
    }
    // edges whose other end is not drawn: counted and shown on the box, so a box that says
    // "15 out" has fifteen arrows leaving it, drawn or counted
    let mut hidden_out: std::collections::BTreeMap<u64, usize> = std::collections::BTreeMap::new();
    for (from, to) in edges {
        if pos.contains_key(from) && !pos.contains_key(to) {
            *hidden_out.entry(*from).or_insert(0) += 1;
        }
    }
    let height = max_rows as f32 * ROW + BOX_H + 10.0;
    let width = (columns.keys().copied().max().unwrap_or(1) as f32 + 1.0) * COL;
    egui::ScrollArea::both().id_salt("cg_canvas").show(ui, |ui| {
        let (rect, resp) = ui.allocate_exact_size(egui::vec2(width, height), Sense::click_and_drag());
        if resp.hovered() {
            let scroll = ui.input(|i| i.smooth_scroll_delta.y);
            if scroll.abs() > 0.5 {
                *zoom = (*zoom * (1.0 + scroll * 0.0015)).clamp(0.35, 3.0);
            }
        }
        if resp.dragged() {
            *pan += resp.drag_delta();
        }
        let painter = ui.painter_at(rect);
        let origin = rect.min + *pan;
        for (from, to) in edges {
            let (Some(a), Some(b)) = (pos.get(from), pos.get(to)) else { continue };
            let p1 = origin + egui::vec2(a.right(), a.center().y - a.top());
            let p2 = origin + egui::vec2(b.left(), b.center().y - b.top());
            let stroke = Stroke::new(1.0_f32, border().gamma_multiply(1.4));
            painter.line_segment([p1, p2], stroke);
            let d = (p2 - p1).normalized();
            let n = egui::vec2(-d.y, d.x);
            painter.add(egui::Shape::convex_polygon(
                vec![p2, p2 - d * 6.0 + n * 3.0, p2 - d * 6.0 - n * 3.0],
                border().gamma_multiply(1.6),
                Stroke::NONE,
            ));
        }
        for (addr, name, ins, outs) in nodes {
            let Some(r) = pos.get(addr) else { continue };
            let r = r.translate(origin.to_vec2());
            let on = *sel == Some(*addr);
            painter.rect_filled(r, 5.0, if on { ACCENT.gamma_multiply(0.25) } else { card_bg() });
            painter.rect_stroke(r, 5.0, Stroke::new(1.0_f32, if on { ACCENT } else { border() }), egui::StrokeKind::Inside);
            let short = if name.len() > 22 { format!("{}\u{2026}", &name[..22]) } else { name.clone() };
            painter.text(r.left_top() + egui::vec2(5.0, 3.0), egui::Align2::LEFT_TOP, short, egui::FontId::monospace(10.5), fg());
            let hidden = hidden_out.get(addr).copied().unwrap_or(0);
            let degree = if hidden > 0 { format!("{ins} in / {outs} out, {hidden} off-canvas") } else { format!("{ins} in / {outs} out") };
            painter.text(r.left_top() + egui::vec2(5.0, 18.0), egui::Align2::LEFT_TOP, degree, egui::FontId::monospace(9.5), muted());
            if ui.interact(r, egui::Id::new(("cgnode", *addr)), Sense::click()).clicked() {
                *sel = Some(*addr);
            }
        }
    });
}

//! Data usage per hotspot and device.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

use adw::prelude::*;
use apctl_common::{error_text, parse, HotspotUsage, UsageReport};
use gtk::{cairo, glib};

use crate::metrics_ui::{fmt_bucket_start, fmt_time, nice_max, series_colors, CHART_BOTTOM, CHART_TOP};
use crate::Ui;

const RANGES: [&str; 3] = ["24h", "7d", "30d"];
/// Room for axis labels like "500 MB".
const CHART_LEFT: f64 = 62.0;

fn bucket_at(x: f64, width: i32, n: usize) -> Option<usize> {
    let plot_w = width as f64 - CHART_LEFT - 8.0;
    if x < CHART_LEFT || n == 0 || plot_w <= 0.0 {
        return None;
    }
    let i = ((x - CHART_LEFT) / (plot_w / n as f64)) as usize;
    (i < n).then_some(i)
}

pub fn fmt_bytes(b: u64) -> String {
    const UNITS: [&str; 5] = ["B", "kB", "MB", "GB", "TB"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1000.0 && i < UNITS.len() - 1 {
        v /= 1000.0;
        i += 1;
    }
    if i == 0 {
        format!("{b} B")
    } else if v < 10.0 {
        format!("{v:.1} {}", UNITS[i])
    } else {
        format!("{v:.0} {}", UNITS[i])
    }
}

fn draw(area: &gtk::DrawingArea, cr: &cairo::Context, w: i32, h: i32, hs: &HotspotUsage, step: u64, hover: Option<usize>) {
    let fg = area.color();
    let (fr, fgc, fb) = (fg.red() as f64, fg.green() as f64, fg.blue() as f64);
    let [down_c, up_c] = series_colors(adw::StyleManager::default().is_dark());
    let (w, h) = (w as f64, h as f64);
    let plot_w = (w - CHART_LEFT - 8.0).max(10.0);
    let plot_h = (h - CHART_TOP - CHART_BOTTOM).max(10.0);
    let n = hs.series.len().max(1);
    let max = nice_max(hs.series.iter().map(|p| p.down + p.up).max().unwrap_or(0));
    let y_of = |v: f64| CHART_TOP + plot_h - v / max as f64 * plot_h;

    cr.select_font_face("Sans", cairo::FontSlant::Normal, cairo::FontWeight::Normal);
    cr.set_font_size(11.0);
    for i in 0..=4 {
        let v = max as f64 * i as f64 / 4.0;
        let y = y_of(v).round() + 0.5;
        cr.set_source_rgba(fr, fgc, fb, if i == 0 { 0.35 } else { 0.10 });
        cr.set_line_width(1.0);
        cr.move_to(CHART_LEFT, y);
        cr.line_to(CHART_LEFT + plot_w, y);
        let _ = cr.stroke();
        cr.set_source_rgba(fr, fgc, fb, 0.6);
        let label = if i == 0 { "0".to_string() } else { fmt_bytes(v as u64) };
        let ext = cr.text_extents(&label).ok();
        cr.move_to(CHART_LEFT - 6.0 - ext.map_or(0.0, |e| e.width()), y + 4.0);
        let _ = cr.show_text(&label);
    }
    let slot = plot_w / n as f64;
    if let Some(i) = hover {
        cr.set_source_rgba(fr, fgc, fb, 0.07);
        cr.rectangle(CHART_LEFT + i as f64 * slot, CHART_TOP, slot, plot_h);
        let _ = cr.fill();
    }
    let bar_w = (slot * 0.72).max(1.0);
    let radius = (bar_w / 2.0).min(4.0);
    let bar = |x: f64, y0: f64, y1: f64, round: bool| {
        let hgt = y1 - y0;
        if hgt <= 0.0 {
            return;
        }
        let rr = if round { radius.min(hgt) } else { 0.0 };
        cr.new_path();
        cr.move_to(x, y1);
        cr.line_to(x, y0 + rr);
        if rr > 0.0 {
            cr.arc(x + rr, y0 + rr, rr, std::f64::consts::PI, 1.5 * std::f64::consts::PI);
            cr.arc(x + bar_w - rr, y0 + rr, rr, 1.5 * std::f64::consts::PI, 0.0);
        } else {
            cr.line_to(x + bar_w, y0);
        }
        cr.line_to(x + bar_w, y1);
        cr.close_path();
        let _ = cr.fill();
    };
    for (i, p) in hs.series.iter().enumerate() {
        if p.down + p.up == 0 {
            continue;
        }
        let x = CHART_LEFT + i as f64 * slot + (slot - bar_w) / 2.0;
        let base = y_of(0.0);
        let y_down = y_of(p.down as f64);
        let y_total = y_of((p.down + p.up) as f64);
        let gap = if p.up > 0 && p.down > 0 && y_down - y_total > 3.0 { 2.0 } else { 0.0 };
        cr.set_source_rgb(down_c.0, down_c.1, down_c.2);
        bar(x, y_down, base, p.up == 0);
        cr.set_source_rgb(up_c.0, up_c.1, up_c.2);
        bar(x, y_total, y_down - gap, true);
    }
    cr.set_source_rgba(fr, fgc, fb, 0.6);
    let labels = 6.min(n);
    for k in 0..labels {
        let i = k * (n - 1) / (labels - 1).max(1);
        let Some(p) = hs.series.get(i) else { continue };
        let label = fmt_time(p.t, step * n as u64);
        let tw = cr.text_extents(&label).map(|e| e.width()).unwrap_or(0.0);
        let cx = (CHART_LEFT + (i as f64 + 0.5) * slot - tw / 2.0).clamp(CHART_LEFT - 4.0, w - tw - 2.0);
        cr.move_to(cx, h - 6.0);
        let _ = cr.show_text(&label);
    }
    if hs.down + hs.up == 0 {
        cr.set_font_size(14.0);
        let msg = "No traffic in this period";
        let tw = cr.text_extents(msg).map(|e| e.width()).unwrap_or(0.0);
        cr.move_to(CHART_LEFT + (plot_w - tw) / 2.0, CHART_TOP + plot_h / 2.0);
        let _ = cr.show_text(msg);
    }
}

/// The chart and the device list go in separate groups: a group always lists its rows
/// before any other widget.
fn hotspot_groups(hs: &HotspotUsage, step: u64) -> [adw::PreferencesGroup; 2] {
    let g = adw::PreferencesGroup::builder().title(glib::markup_escape_text(&hs.profile)).build();
    g.set_header_suffix(Some(
        &gtk::Label::builder()
            .label(format!("↓ {}   ↑ {}", fmt_bytes(hs.down), fmt_bytes(hs.up)))
            .css_classes(["heading", "numeric"])
            .build(),
    ));
    let chart = gtk::DrawingArea::builder().content_height(170).hexpand(true).has_tooltip(true).build();
    let card = gtk::Box::builder().css_classes(["card"]).build();
    chart.set_margin_top(12);
    chart.set_margin_bottom(8);
    chart.set_margin_start(8);
    chart.set_margin_end(12);
    card.append(&chart);
    g.add(&card);
    let data = Rc::new(hs.clone());
    let hover = Rc::new(Cell::new(None::<usize>));
    let (d, hv) = (data.clone(), hover.clone());
    chart.set_draw_func(move |a, cr, w, h| draw(a, cr, w, h, &d, step, hv.get()));
    let motion = gtk::EventControllerMotion::new();
    let (d, hv, ch) = (data.clone(), hover.clone(), chart.clone());
    motion.connect_motion(move |_, x, _| {
        let i = bucket_at(x, ch.width(), d.series.len());
        if hv.get() != i {
            hv.set(i);
            ch.queue_draw();
        }
    });
    let (hv, ch) = (hover.clone(), chart.clone());
    motion.connect_leave(move |_| {
        hv.set(None);
        ch.queue_draw();
    });
    chart.add_controller(motion);
    let d = data.clone();
    chart.connect_query_tooltip(move |a, x, _, _, tip| {
        let Some(p) = bucket_at(x as f64, a.width(), d.series.len()).and_then(|i| d.series.get(i)) else { return false };
        let span = step * d.series.len() as u64;
        tip.set_text(Some(&format!(
            "{} – {}\nDownload {}\nUpload {}",
            fmt_bucket_start(p.t, span),
            fmt_time(p.t + step, 60),
            fmt_bytes(p.down),
            fmt_bytes(p.up)
        )));
        true
    });

    let devs = adw::PreferencesGroup::new();
    let top = hs.devices.first().map_or(1, |d| (d.down + d.up).max(1));
    if hs.devices.is_empty() {
        devs.add(&adw::ActionRow::builder().title("No devices in this period").build());
    }
    for d in &hs.devices {
        let title = d.name.clone().unwrap_or_else(|| d.mac.clone());
        let r = adw::ActionRow::builder()
            .title(glib::markup_escape_text(&title))
            .subtitle(glib::markup_escape_text(&d.mac))
            .subtitle_selectable(true)
            .build();
        let bar = gtk::LevelBar::builder().min_value(0.0).max_value(1.0).value((d.down + d.up) as f64 / top as f64).width_request(90).valign(gtk::Align::Center).build();
        bar.remove_offset_value(Some(gtk::LEVEL_BAR_OFFSET_LOW));
        bar.remove_offset_value(Some(gtk::LEVEL_BAR_OFFSET_HIGH));
        bar.remove_offset_value(Some(gtk::LEVEL_BAR_OFFSET_FULL));
        r.add_suffix(&gtk::Label::builder().label(format!("↓ {}  ↑ {}", fmt_bytes(d.down), fmt_bytes(d.up))).css_classes(["numeric"]).build());
        r.add_suffix(&bar);
        devs.add(&r);
    }
    [g, devs]
}

pub fn open(ui: &Rc<Ui>) {
    let win = adw::Window::builder().title("Data usage").transient_for(&ui.window).default_width(620).default_height(760).build();
    let header = adw::HeaderBar::new();
    let switcher = gtk::Box::builder().css_classes(["linked"]).build();
    let mut first: Option<gtk::ToggleButton> = None;
    let buttons: Vec<gtk::ToggleButton> = RANGES
        .iter()
        .map(|r| {
            let b = gtk::ToggleButton::with_label(r);
            if let Some(f) = &first {
                b.set_group(Some(f));
            } else {
                first = Some(b.clone());
            }
            switcher.append(&b);
            b
        })
        .collect();
    header.set_title_widget(Some(&switcher));
    let reset = gtk::Button::builder().icon_name("edit-clear-all-symbolic").tooltip_text("Forget all recorded usage").build();
    header.pack_end(&reset);

    let legend = gtk::Box::builder().spacing(16).halign(gtk::Align::Center).margin_top(6).build();
    let [dc, uc] = series_colors(adw::StyleManager::default().is_dark());
    for (label, c) in [("Download", dc), ("Upload", uc)] {
        let swatch = gtk::DrawingArea::builder().content_width(12).content_height(12).valign(gtk::Align::Center).build();
        swatch.set_draw_func(move |_, cr, w, h| {
            cr.set_source_rgb(c.0, c.1, c.2);
            cr.rectangle(0.0, 0.0, w as f64, h as f64);
            let _ = cr.fill();
        });
        let item = gtk::Box::builder().spacing(6).build();
        item.append(&swatch);
        item.append(&gtk::Label::new(Some(label)));
        legend.append(&item);
    }

    let holder = adw::PreferencesPage::new();
    let content = gtk::Box::builder().orientation(gtk::Orientation::Vertical).build();
    content.append(&legend);
    let scroller_slot = gtk::Box::builder().vexpand(true).build();
    scroller_slot.append(&holder);
    content.append(&scroller_slot);
    let toasts = adw::ToastOverlay::new();
    toasts.set_child(Some(&content));
    let view = adw::ToolbarView::new();
    view.add_top_bar(&header);
    view.set_content(Some(&toasts));
    win.set_content(Some(&view));

    let range = Rc::new(RefCell::new("24h".to_string()));
    let page = Rc::new(RefCell::new(holder));
    let last = Rc::new(RefCell::new(String::new()));
    let load = {
        let (ui, range, page, slot, last, toasts) = (ui.clone(), range.clone(), page.clone(), scroller_slot.clone(), last.clone(), toasts.clone());
        Rc::new(move || {
            let (ui, range, page, slot, last, toasts) = (ui.clone(), range.clone(), page.clone(), slot.clone(), last.clone(), toasts.clone());
            glib::spawn_future_local(async move {
                let Some(p) = ui.proxy() else { return };
                let r = range.borrow().clone();
                let rep = match p.get_usage(&r).await.map_err(|e| error_text(&e)).and_then(|s| parse::<UsageReport>(&s)) {
                    Ok(x) => x,
                    Err(e) => {
                        toasts.add_toast(adw::Toast::new(&e));
                        return;
                    }
                };
                let key = serde_json::to_string(&rep).unwrap_or_default();
                if *last.borrow() == key {
                    return;
                }
                *last.borrow_mut() = key;
                let new_page = adw::PreferencesPage::new();
                if rep.hotspots.is_empty() {
                    let g = adw::PreferencesGroup::new();
                    g.add(&adw::ActionRow::builder().title("No data yet").subtitle("Usage is recorded while hotspots run").build());
                    new_page.add(&g);
                }
                for hs in &rep.hotspots {
                    for g in hotspot_groups(hs, rep.step_secs) {
                        new_page.add(&g);
                    }
                }
                slot.remove(&*page.borrow());
                slot.append(&new_page);
                new_page.set_vexpand(true);
                new_page.set_hexpand(true);
                *page.borrow_mut() = new_page;
            });
        })
    };
    for (b, r) in buttons.iter().zip(RANGES) {
        let (range, load) = (range.clone(), load.clone());
        b.connect_toggled(move |b| {
            if b.is_active() {
                *range.borrow_mut() = r.to_string();
                load();
            }
        });
    }
    let (u, w, l) = (ui.clone(), win.clone(), load.clone());
    reset.connect_clicked(move |_| {
        let dialog = adw::MessageDialog::new(Some(&w), Some("Forget all usage?"), Some("Recorded data usage for every hotspot and device is deleted."));
        dialog.add_responses(&[("cancel", "Cancel"), ("reset", "Forget")]);
        dialog.set_response_appearance("reset", adw::ResponseAppearance::Destructive);
        let (u, l) = (u.clone(), l.clone());
        dialog.connect_response(None, move |_, resp| {
            if resp != "reset" {
                return;
            }
            let (u, l) = (u.clone(), l.clone());
            glib::spawn_future_local(async move {
                if let Some(p) = u.proxy() {
                    if let Err(e) = p.reset_usage().await {
                        u.toast(&error_text(&e));
                    }
                }
                l();
            });
        });
        dialog.present();
    });
    buttons[0].set_active(true);
    load();
    let (w, l) = (win.downgrade(), load.clone());
    glib::timeout_add_local(Duration::from_secs(15), move || {
        if w.upgrade().is_none() {
            return glib::ControlFlow::Break;
        }
        l();
        glib::ControlFlow::Continue
    });
    win.present();
}

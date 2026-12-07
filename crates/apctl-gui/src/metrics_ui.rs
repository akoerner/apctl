use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

use adw::prelude::*;
use apctl_common::{error_text, parse, AdblockStatus, MetricsReport, QueryStatus, METRIC_RANGES};
use gtk::{cairo, glib};

use crate::Ui;

/// Validated two-series palette (categorical slots 1 and 2), per color scheme.
pub(crate) fn series_colors(dark: bool) -> [(f64, f64, f64); 2] {
    let hex = |h: u32| (((h >> 16) & 0xff) as f64 / 255.0, ((h >> 8) & 0xff) as f64 / 255.0, (h & 0xff) as f64 / 255.0);
    if dark {
        [hex(0x338ced), hex(0xe76624)]
    } else {
        [hex(0x257de0), hex(0xf47230)]
    }
}

fn fmt_count(n: u64) -> String {
    match n {
        n if n >= 1_000_000 => format!("{:.1}M", n as f64 / 1e6),
        n if n >= 10_000 => format!("{:.0}k", n as f64 / 1e3),
        n if n >= 1_000 => format!("{:.1}k", n as f64 / 1e3),
        n => n.to_string(),
    }
}

/// Times of day for spans up to two days, weekday and date beyond that.
pub(crate) fn fmt_time(t: u64, span: u64) -> String {
    let Ok(dt) = glib::DateTime::from_unix_local(t as i64) else { return String::new() };
    let f = if span > 2 * 86400 { "%a %d" } else { "%H:%M" };
    dt.format(f).map(|s| s.to_string()).unwrap_or_default()
}

pub(crate) fn fmt_bucket_start(t: u64, span: u64) -> String {
    let Ok(dt) = glib::DateTime::from_unix_local(t as i64) else { return String::new() };
    let f = if span > 2 * 86400 { "%a %d %H:%M" } else { "%H:%M" };
    dt.format(f).map(|s| s.to_string()).unwrap_or_default()
}

fn ago(t: u64) -> String {
    let now = glib::real_time() as u64 / 1_000_000;
    match now.saturating_sub(t) {
        s if s < 60 => format!("{s}s ago"),
        s if s < 3600 => format!("{}m ago", s / 60),
        s if s < 86400 => format!("{}h ago", s / 3600),
        s => format!("{}d ago", s / 86400),
    }
}

pub(crate) fn nice_max(v: u64) -> u64 {
    let v = v.max(4);
    let mag = 10u64.pow((v as f64).log10().floor() as u32);
    [1, 2, 4, 5, 10].iter().map(|m| m * mag).find(|c| *c >= v).unwrap_or(v)
}

struct Page {
    ui: Rc<Ui>,
    toasts: adw::ToastOverlay,
    range: RefCell<String>,
    report: Rc<RefCell<MetricsReport>>,
    hover: Rc<Cell<Option<usize>>>,
    chart: gtk::DrawingArea,
    tiles: [gtk::Label; 4],
    groups: [adw::PreferencesGroup; 4],
    rows: [RefCell<Vec<gtk::Widget>>; 4],
    blocked_only: gtk::Switch,
    last_lists: RefCell<String>,
}

pub(crate) const CHART_LEFT: f64 = 44.0;
pub(crate) const CHART_BOTTOM: f64 = 24.0;
pub(crate) const CHART_TOP: f64 = 8.0;

fn draw(area: &gtk::DrawingArea, cr: &cairo::Context, w: i32, h: i32, r: &MetricsReport, hover: Option<usize>) {
    let fg = area.color();
    let (fr, fgc, fb) = (fg.red() as f64, fg.green() as f64, fg.blue() as f64);
    let [allowed_c, blocked_c] = series_colors(adw::StyleManager::default().is_dark());
    let (w, h) = (w as f64, h as f64);
    let plot_w = (w - CHART_LEFT - 8.0).max(10.0);
    let plot_h = (h - CHART_TOP - CHART_BOTTOM).max(10.0);
    let n = r.series.len().max(1);
    let max = nice_max(r.series.iter().map(|p| p.total).max().unwrap_or(0));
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
        let label = fmt_count(v as u64);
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
    let rounded_top = |x: f64, y0: f64, y1: f64, round: bool| {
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
    for (i, p) in r.series.iter().enumerate() {
        if p.total == 0 {
            continue;
        }
        let x = CHART_LEFT + i as f64 * slot + (slot - bar_w) / 2.0;
        let base = y_of(0.0);
        let allowed = (p.total - p.blocked) as f64;
        let y_allowed = y_of(allowed);
        let y_total = y_of(p.total as f64);
        let gap = if p.blocked > 0 && allowed > 0.0 && y_allowed - y_total > 3.0 { 2.0 } else { 0.0 };
        cr.set_source_rgb(allowed_c.0, allowed_c.1, allowed_c.2);
        rounded_top(x, y_allowed, base, p.blocked == 0);
        cr.set_source_rgb(blocked_c.0, blocked_c.1, blocked_c.2);
        rounded_top(x, y_total, y_allowed - gap, true);
    }

    cr.set_source_rgba(fr, fgc, fb, 0.6);
    let labels = 6.min(n);
    for k in 0..labels {
        let i = k * (n - 1) / (labels - 1).max(1);
        let Some(p) = r.series.get(i) else { continue };
        let label = fmt_time(p.t, r.step_secs * n as u64);
        let ext = cr.text_extents(&label).ok();
        let tw = ext.map_or(0.0, |e| e.width());
        let cx = (CHART_LEFT + (i as f64 + 0.5) * slot - tw / 2.0).clamp(CHART_LEFT - 4.0, w - tw - 2.0);
        cr.move_to(cx, h - 6.0);
        let _ = cr.show_text(&label);
    }
    if r.total == 0 {
        cr.set_font_size(14.0);
        let msg = "No DNS queries in this period";
        let tw = cr.text_extents(msg).map(|e| e.width()).unwrap_or(0.0);
        cr.move_to(CHART_LEFT + (plot_w - tw) / 2.0, CHART_TOP + plot_h / 2.0);
        let _ = cr.show_text(msg);
    }
}

pub(crate) fn bucket_at(x: f64, width: i32, n: usize) -> Option<usize> {
    let plot_w = width as f64 - CHART_LEFT - 8.0;
    if x < CHART_LEFT || n == 0 || plot_w <= 0.0 {
        return None;
    }
    let i = ((x - CHART_LEFT) / (plot_w / n as f64)) as usize;
    (i < n).then_some(i)
}

pub fn open(ui: &Rc<Ui>) {
    let win = adw::Window::builder().title("Ad blocking statistics").transient_for(&ui.window).default_width(760).default_height(860).build();
    let header = adw::HeaderBar::new();
    let switcher = gtk::Box::builder().css_classes(["linked"]).build();
    let mut first: Option<gtk::ToggleButton> = None;
    let buttons: Vec<gtk::ToggleButton> = METRIC_RANGES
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
    let reset = gtk::Button::builder().icon_name("edit-clear-all-symbolic").tooltip_text("Reset statistics").build();
    header.pack_end(&reset);

    let page_w = adw::PreferencesPage::new();
    let tiles_group = adw::PreferencesGroup::new();
    let tiles_box = gtk::Box::builder().homogeneous(true).spacing(12).build();
    let mk_tile = |caption: &str| {
        let value = gtk::Label::builder().label("–").css_classes(["title-1"]).xalign(0.0).build();
        let cap = gtk::Label::builder().label(caption).css_classes(["dim-label", "caption-heading"]).xalign(0.0).build();
        let b = gtk::Box::builder().orientation(gtk::Orientation::Vertical).spacing(4).css_classes(["card"]).build();
        for m in [&value, &cap] {
            m.set_margin_start(14);
            m.set_margin_end(14);
        }
        cap.set_margin_top(12);
        value.set_margin_bottom(12);
        b.append(&cap);
        b.append(&value);
        tiles_box.append(&b);
        value
    };
    let tiles = [mk_tile("Queries"), mk_tile("Blocked"), mk_tile("Blocked share"), mk_tile("Domains on blocklist")];
    tiles_group.add(&tiles_box);

    let chart_group = adw::PreferencesGroup::builder().title("Queries over time").build();
    let legend = gtk::Box::builder().spacing(16).halign(gtk::Align::End).build();
    let [ac, bc] = series_colors(adw::StyleManager::default().is_dark());
    for (label, c) in [("Allowed", ac), ("Blocked", bc)] {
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
    chart_group.set_header_suffix(Some(&legend));
    let chart = gtk::DrawingArea::builder().content_height(240).hexpand(true).has_tooltip(true).build();
    let chart_card = gtk::Box::builder().css_classes(["card"]).build();
    chart.set_margin_top(12);
    chart.set_margin_bottom(8);
    chart.set_margin_start(8);
    chart.set_margin_end(12);
    chart_card.append(&chart);
    chart_group.add(&chart_card);

    let mk = |title: &str| adw::PreferencesGroup::builder().title(title).build();
    let groups = [mk("Top blocked domains"), mk("Top allowed domains"), mk("Clients"), mk("Recent queries")];
    let blocked_only = gtk::Switch::builder().valign(gtk::Align::Center).tooltip_text("Only blocked").build();
    let filter_box = gtk::Box::builder().spacing(8).build();
    filter_box.append(&gtk::Label::builder().label("Blocked only").css_classes(["dim-label"]).build());
    filter_box.append(&blocked_only);
    groups[3].set_header_suffix(Some(&filter_box));

    page_w.add(&tiles_group);
    page_w.add(&chart_group);
    for g in &groups {
        page_w.add(g);
    }
    let toasts = adw::ToastOverlay::new();
    toasts.set_child(Some(&page_w));
    let view = adw::ToolbarView::new();
    view.add_top_bar(&header);
    view.set_content(Some(&toasts));
    win.set_content(Some(&view));

    let p = Rc::new(Page {
        ui: ui.clone(),
        toasts,
        range: RefCell::new("24h".into()),
        report: Rc::new(RefCell::new(MetricsReport::default())),
        hover: Rc::new(Cell::new(None)),
        chart: chart.clone(),
        tiles,
        groups,
        rows: Default::default(),
        blocked_only: blocked_only.clone(),
        last_lists: RefCell::new(String::new()),
    });

    let (rep, hov) = (p.report.clone(), p.hover.clone());
    chart.set_draw_func(move |a, cr, w, h| draw(a, cr, w, h, &rep.borrow(), hov.get()));
    let motion = gtk::EventControllerMotion::new();
    let (rep, hov, ch) = (p.report.clone(), p.hover.clone(), chart.clone());
    motion.connect_motion(move |_, x, _| {
        let i = bucket_at(x, ch.width(), rep.borrow().series.len());
        if hov.get() != i {
            hov.set(i);
            ch.queue_draw();
        }
    });
    let (hov, ch) = (p.hover.clone(), chart.clone());
    motion.connect_leave(move |_| {
        hov.set(None);
        ch.queue_draw();
    });
    chart.add_controller(motion);
    let rep = p.report.clone();
    chart.connect_query_tooltip(move |a, x, _, _, tip| {
        let r = rep.borrow();
        let Some(pt) = bucket_at(x as f64, a.width(), r.series.len()).and_then(|i| r.series.get(i)) else { return false };
        let pct = if pt.total > 0 { pt.blocked as f64 * 100.0 / pt.total as f64 } else { 0.0 };
        tip.set_text(Some(&format!(
            "{} – {}\n{} queries · {} blocked ({pct:.0}%)",
            fmt_bucket_start(pt.t, r.step_secs * r.series.len() as u64),
            fmt_time(pt.t + r.step_secs, 60),
            pt.total,
            pt.blocked
        )));
        true
    });

    for (b, r) in buttons.iter().zip(METRIC_RANGES) {
        b.set_active(*r == "24h");
        let pc = p.clone();
        b.connect_toggled(move |b| {
            if b.is_active() {
                *pc.range.borrow_mut() = r.to_string();
                let pc = pc.clone();
                glib::spawn_future_local(async move { pc.load().await });
            }
        });
    }
    let pc = p.clone();
    blocked_only.connect_active_notify(move |_| {
        pc.last_lists.borrow_mut().clear();
        pc.render_lists();
    });
    let pc = p.clone();
    reset.connect_clicked(move |_| {
        let pc = pc.clone();
        glib::spawn_future_local(async move {
            if let Some(proxy) = pc.ui.proxy() {
                if let Err(e) = proxy.reset_metrics().await {
                    pc.toast(&error_text(&e));
                }
            }
            pc.load().await;
        });
    });

    let weak = win.downgrade();
    let pc = p.clone();
    glib::spawn_future_local(async move {
        while weak.upgrade().is_some() {
            pc.load().await;
            glib::timeout_future(Duration::from_secs(5)).await;
        }
    });
    win.present();
}

impl Page {
    fn toast(&self, msg: &str) {
        self.toasts.add_toast(adw::Toast::new(&glib::markup_escape_text(msg)));
    }

    async fn load(self: &Rc<Self>) {
        let Some(proxy) = self.ui.proxy() else { return };
        let range = self.range.borrow().clone();
        match proxy.get_metrics(&range).await.map_err(|e| error_text(&e)).and_then(|s| parse::<MetricsReport>(&s)) {
            Ok(r) => {
                let pct = if r.total > 0 { r.blocked as f64 * 100.0 / r.total as f64 } else { 0.0 };
                self.tiles[0].set_label(&fmt_count(r.total));
                self.tiles[1].set_label(&fmt_count(r.blocked));
                self.tiles[2].set_label(&format!("{pct:.1}%"));
                self.tiles[3].set_label(&fmt_count(r.blocklist_domains as u64));
                *self.report.borrow_mut() = r;
                self.chart.queue_draw();
                self.render_lists();
            }
            Err(e) => self.toast(&e),
        }
    }

    fn clear(&self, i: usize) {
        for w in self.rows[i].borrow_mut().drain(..) {
            self.groups[i].remove(&w);
        }
    }

    fn add(&self, i: usize, row: adw::ActionRow) {
        self.groups[i].add(&row);
        self.rows[i].borrow_mut().push(row.upcast());
    }

    fn render_lists(self: &Rc<Self>) {
        let r = self.report.borrow().clone();
        let key = serde_json::to_string(&(&r.top_blocked, &r.top_allowed, &r.clients, r.recent.first())).unwrap_or_default();
        if *self.last_lists.borrow() == key {
            return;
        }
        *self.last_lists.borrow_mut() = key;
        let since = format!("Since {}", ago(r.since));
        self.groups[0].set_description(Some(&since));
        self.groups[2].set_description(Some(&since));
        for i in 0..4 {
            self.clear(i);
        }
        let count = |n: u64| gtk::Label::builder().label(n.to_string()).css_classes(["dim-label", "numeric"]).build();
        for (gi, list, verb) in [(0usize, &r.top_blocked, "Allow"), (1, &r.top_allowed, "Block")] {
            if list.is_empty() {
                self.add(gi, adw::ActionRow::builder().title("Nothing yet").build());
            }
            for d in list.iter().take(15) {
                let row = adw::ActionRow::builder().title(glib::markup_escape_text(&d.domain)).title_selectable(true).build();
                row.add_suffix(&count(d.count));
                let b = gtk::Button::builder().label(verb).valign(gtk::Align::Center).css_classes(["flat"]).build();
                let (pc, dom) = (self.clone(), d.domain.clone());
                b.connect_clicked(move |_| pc.change_list(&dom, gi == 0));
                row.add_suffix(&b);
                self.add(gi, row);
            }
        }
        for c in &r.clients {
            let pct = (c.blocked * 100).checked_div(c.total).unwrap_or(0);
            let title = c.name.clone().unwrap_or_else(|| c.client.clone());
            let sub = if c.name.is_some() { format!("{} · ", c.client) } else { String::new() };
            let row = adw::ActionRow::builder()
                .title(glib::markup_escape_text(&title))
                .subtitle(glib::markup_escape_text(&format!("{sub}{} queries, {} blocked ({pct}%)", c.total, c.blocked)))
                .title_selectable(true)
                .subtitle_selectable(true)
                .build();
            self.add(2, row);
        }
        let only_blocked = self.blocked_only.is_active();
        let recent: Vec<_> = r.recent.iter().filter(|q| !only_blocked || q.status == QueryStatus::Blocked).take(50).collect();
        if recent.is_empty() {
            self.add(3, adw::ActionRow::builder().title("No queries yet").build());
        }
        for q in recent {
            let (label, class) = match q.status {
                QueryStatus::Blocked => ("Blocked", "error"),
                QueryStatus::Forwarded => ("Allowed", "dim-label"),
                QueryStatus::Cached => ("Cached", "dim-label"),
                QueryStatus::Local => ("Local", "dim-label"),
            };
            let row = adw::ActionRow::builder()
                .title(glib::markup_escape_text(&q.domain))
                .subtitle(glib::markup_escape_text(&format!("{} · {} · {}", q.client, q.qtype, ago(q.t))))
                .title_selectable(true)
                .subtitle_selectable(true)
                .build();
            row.add_suffix(&gtk::Label::builder().label(label).css_classes([class, "caption-heading"]).build());
            self.add(3, row);
        }
    }

    /// Adds a domain to the allowlist (`allow`) or blocklist.
    fn change_list(self: &Rc<Self>, domain: &str, allow: bool) {
        let (pc, domain) = (self.clone(), domain.to_string());
        glib::spawn_future_local(async move {
            let Some(proxy) = pc.ui.proxy() else { return };
            let res: Result<(), String> = async {
                let mut st: AdblockStatus = parse(&proxy.get_adblock().await.map_err(|e| error_text(&e))?)?;
                let list = if allow { &mut st.config.allow } else { &mut st.config.block };
                if !list.contains(&domain) {
                    list.push(domain.clone());
                }
                if allow {
                    st.config.block.retain(|d| *d != domain);
                } else {
                    st.config.allow.retain(|d| *d != domain);
                }
                proxy.set_adblock_config(&serde_json::to_string(&st.config).unwrap_or_default()).await.map_err(|e| error_text(&e))
            }
            .await;
            match res {
                Ok(()) => pc.toast(&format!("{} {domain}; applies within a few seconds", if allow { "Allowed" } else { "Blocked" })),
                Err(e) => pc.toast(&e),
            }
        });
    }
}

pub fn copy_to_clipboard(widget: &impl IsA<gtk::Widget>, text: &str) {
    widget.as_ref().clipboard().set_text(text);
}

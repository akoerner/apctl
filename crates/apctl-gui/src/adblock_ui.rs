use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

use adw::prelude::*;
use apctl_common::{error_text, parse, valid_dns_name, AdblockConfig, AdblockStatus, DomainCheck, FilterList, ListKind};
use gtk::glib;

use crate::Ui;

const INTERVALS: &[(u32, &str)] = &[(0, "Off"), (6, "Every 6 hours"), (24, "Daily"), (168, "Weekly")];

fn ago(ts: u64) -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    match now.saturating_sub(ts) {
        s if s < 120 => "just now".into(),
        s if s < 7200 => format!("{} min ago", s / 60),
        s if s < 172800 => format!("{} h ago", s / 3600),
        s => format!("{} days ago", s / 86400),
    }
}

struct Page {
    ui: Rc<Ui>,
    win: adw::Window,
    toasts: adw::ToastOverlay,
    state: RefCell<AdblockStatus>,
    updating: Cell<bool>,
    summary: adw::ActionRow,
    update_btn: gtk::Button,
    spinner: gtk::Spinner,
    interval: adw::ComboRow,
    groups: [adw::PreferencesGroup; 4],
    rows: [RefCell<Vec<gtk::Widget>>; 4],
    check_result: adw::ActionRow,
}

pub fn open(ui: &Rc<Ui>) {
    let win = adw::Window::builder().title("Ad blocking").modal(false).transient_for(&ui.window).default_width(520).default_height(720).build();
    let header = adw::HeaderBar::new();
    let page = adw::PreferencesPage::new();

    let status = adw::PreferencesGroup::new();
    let summary = adw::ActionRow::builder().title("Loading…").build();
    let spinner = gtk::Spinner::new();
    let update_btn = gtk::Button::builder().label("Update now").valign(gtk::Align::Center).build();
    summary.add_suffix(&spinner);
    summary.add_suffix(&update_btn);
    let labels: Vec<&str> = INTERVALS.iter().map(|i| i.1).collect();
    let interval = adw::ComboRow::builder().title("Update lists automatically").model(&gtk::StringList::new(&labels)).build();
    status.add(&summary);
    status.add(&interval);

    let mk = |title: &str, desc: &str| adw::PreferencesGroup::builder().title(title).description(desc).build();
    let groups = [
        mk("Block lists", "Enabled lists are merged; a listed domain blocks its subdomains too."),
        mk("Allow lists", "Domains on these lists are never blocked."),
        mk("Allowed domains", "Your own exceptions, subdomains included."),
        mk("Blocked domains", "Always blocked, subdomains included."),
    ];
    let check = adw::PreferencesGroup::builder().title("Check a domain").build();
    let check_entry = adw::EntryRow::builder().title("Domain").show_apply_button(true).build();
    let check_result = adw::ActionRow::builder().title("Enter a domain to see whether it is blocked").build();
    check.add(&check_entry);
    check.add(&check_result);

    page.add(&status);
    for g in &groups {
        page.add(g);
    }
    page.add(&check);
    let toasts = adw::ToastOverlay::new();
    toasts.set_child(Some(&page));
    let view = adw::ToolbarView::new();
    view.add_top_bar(&header);
    view.set_content(Some(&toasts));
    win.set_content(Some(&view));

    let p = Rc::new(Page {
        ui: ui.clone(),
        win: win.clone(),
        toasts,
        state: RefCell::new(AdblockStatus::default()),
        updating: Cell::new(true),
        summary,
        update_btn: update_btn.clone(),
        spinner,
        interval: interval.clone(),
        groups,
        rows: Default::default(),
        check_result,
    });

    for (i, kind) in [(0usize, ListKind::Block), (1, ListKind::Allow)] {
        let add = gtk::Button::builder().icon_name("list-add-symbolic").tooltip_text("Add a list by URL").css_classes(["flat"]).build();
        let pc = p.clone();
        add.connect_clicked(move |_| pc.add_list(kind));
        p.groups[i].set_header_suffix(Some(&add));
    }
    for i in [2usize, 3] {
        let entry = adw::EntryRow::builder().title("Add domain").show_apply_button(true).build();
        let pc = p.clone();
        entry.connect_apply(move |e| {
            let d = e.text().trim().trim_end_matches('.').to_ascii_lowercase();
            if !valid_dns_name(&d) {
                return pc.toast("not a valid domain");
            }
            e.set_text("");
            pc.edit(move |c| {
                let list = if i == 2 { &mut c.allow } else { &mut c.block };
                if !list.contains(&d) {
                    list.push(d.clone());
                }
            });
        });
        p.groups[i].add(&entry);
    }

    let pc = p.clone();
    update_btn.connect_clicked(move |_| {
        let pc = pc.clone();
        glib::spawn_future_local(async move {
            if let Some(proxy) = pc.ui.proxy() {
                match proxy.update_blocklists().await {
                    Ok(()) => {
                        pc.updating.set(true);
                        pc.render_summary();
                    }
                    Err(e) => pc.toast(&error_text(&e)),
                }
            }
        });
    });
    let pc = p.clone();
    interval.connect_selected_notify(move |c| {
        if pc.updating.get() && pc.state.borrow().config.lists.is_empty() {
            return;
        }
        let hours = INTERVALS.get(c.selected() as usize).map_or(24, |i| i.0);
        if pc.state.borrow().config.update_hours != hours {
            pc.edit(move |cfg| cfg.update_hours = hours);
        }
    });
    let pc = p.clone();
    check_entry.connect_apply(move |e| pc.check(e.text().trim().to_string()));

    let weak = win.downgrade();
    let pc = p.clone();
    glib::spawn_future_local(async move {
        pc.load(true).await;
        while weak.upgrade().is_some() {
            glib::timeout_future(Duration::from_secs(2)).await;
            if pc.updating.get() && weak.upgrade().is_some() {
                pc.load(false).await;
            }
        }
    });
    win.present();
}

impl Page {
    fn toast(&self, msg: &str) {
        self.toasts.add_toast(adw::Toast::new(&glib::markup_escape_text(msg)));
    }

    async fn load(self: &Rc<Self>, full: bool) {
        let Some(proxy) = self.ui.proxy() else { return };
        match proxy.get_adblock().await.map_err(|e| error_text(&e)).and_then(|s| parse::<AdblockStatus>(&s)) {
            Ok(st) => {
                let was_updating = self.updating.get();
                let lists_changed = self.state.borrow().config != st.config;
                self.updating.set(st.summary.updating);
                *self.state.borrow_mut() = st;
                self.render_summary();
                if full || lists_changed || was_updating {
                    self.render_lists();
                }
            }
            Err(e) => self.toast(&e),
        }
    }

    fn render_summary(&self) {
        let st = self.state.borrow();
        let s = &st.summary;
        self.summary.set_title(&format!("{} domains blocked", s.domains));
        let sub = if self.updating.get() {
            "Updating lists…".to_string()
        } else {
            s.last_update.map(|t| format!("Updated {}", ago(t))).unwrap_or_else(|| "Lists not downloaded yet".into())
        };
        self.summary.set_subtitle(&sub);
        self.spinner.set_spinning(self.updating.get());
        self.update_btn.set_sensitive(!self.updating.get());
        let idx = INTERVALS.iter().position(|i| i.0 == st.config.update_hours).unwrap_or(2);
        if self.interval.selected() != idx as u32 {
            self.interval.set_selected(idx as u32);
        }
    }

    fn render_lists(self: &Rc<Self>) {
        let st = self.state.borrow().clone();
        for (i, rows) in self.rows.iter().enumerate() {
            for w in rows.borrow_mut().drain(..) {
                self.groups[i].remove(&w);
            }
        }
        for (l, ls) in st.config.lists.iter().zip(&st.lists) {
            let gi = if l.kind == ListKind::Block { 0 } else { 1 };
            let mut sub = vec![];
            if !l.description.is_empty() {
                sub.push(l.description.clone());
            }
            match (&ls.error, ls.updated) {
                (Some(e), _) => sub.push(format!("⚠ {e}")),
                (None, Some(t)) => sub.push(format!("{} domains, {}", ls.domains, ago(t))),
                (None, None) if l.enabled => sub.push("waiting for download".into()),
                _ => {}
            }
            if !l.builtin {
                sub.push(l.url.clone());
            }
            let row = adw::ActionRow::builder()
                .title(glib::markup_escape_text(&l.name))
                .subtitle(glib::markup_escape_text(&sub.join(" · ")))
                .subtitle_lines(3)
                .build();
            let sw = gtk::Switch::builder().active(l.enabled).valign(gtk::Align::Center).build();
            let (pc, id) = (self.clone(), l.id.clone());
            sw.connect_active_notify(move |s| {
                let (id, on) = (id.clone(), s.is_active());
                pc.edit(move |c| {
                    if let Some(l) = c.lists.iter_mut().find(|l| l.id == id) {
                        l.enabled = on;
                    }
                });
            });
            if !l.builtin {
                let del = gtk::Button::builder().icon_name("user-trash-symbolic").valign(gtk::Align::Center).css_classes(["flat"]).build();
                let (pc, id) = (self.clone(), l.id.clone());
                del.connect_clicked(move |_| {
                    let id = id.clone();
                    pc.edit(move |c| c.lists.retain(|l| l.id != id));
                });
                row.add_suffix(&del);
            }
            row.add_suffix(&sw);
            row.set_activatable_widget(Some(&sw));
            self.groups[gi].add(&row);
            self.rows[gi].borrow_mut().push(row.upcast());
        }
        for (gi, domains) in [(2usize, &st.config.allow), (3, &st.config.block)] {
            for d in domains {
                let row = adw::ActionRow::builder().title(glib::markup_escape_text(d)).build();
                let del = gtk::Button::builder().icon_name("user-trash-symbolic").valign(gtk::Align::Center).css_classes(["flat"]).build();
                let (pc, d) = (self.clone(), d.clone());
                del.connect_clicked(move |_| {
                    let d = d.clone();
                    pc.edit(move |c| {
                        if gi == 2 {
                            c.allow.retain(|x| *x != d);
                        } else {
                            c.block.retain(|x| *x != d);
                        }
                    });
                });
                row.add_suffix(&del);
                self.groups[gi].add(&row);
                self.rows[gi].borrow_mut().push(row.upcast());
            }
        }
    }

    fn edit(self: &Rc<Self>, f: impl FnOnce(&mut AdblockConfig) + 'static) {
        let mut cfg = self.state.borrow().config.clone();
        f(&mut cfg);
        let pc = self.clone();
        glib::spawn_future_local(async move {
            let Some(proxy) = pc.ui.proxy() else { return };
            if let Err(e) = proxy.set_adblock_config(&serde_json::to_string(&cfg).unwrap_or_default()).await {
                pc.toast(&error_text(&e));
            }
            pc.load(false).await;
        });
    }

    fn add_list(self: &Rc<Self>, kind: ListKind) {
        let list = gtk::ListBox::builder().selection_mode(gtk::SelectionMode::None).css_classes(["boxed-list"]).build();
        let url = adw::EntryRow::builder().title("URL").build();
        let name = adw::EntryRow::builder().title("Name (optional)").build();
        list.append(&url);
        list.append(&name);
        let heading = if kind == ListKind::Block { "Add a block list" } else { "Add an allow list" };
        let dialog = adw::MessageDialog::builder()
            .transient_for(&self.win)
            .modal(true)
            .heading(heading)
            .body("Hosts files, plain domain lists and ||domain^ filters are supported.")
            .extra_child(&list)
            .build();
        dialog.add_responses(&[("cancel", "Cancel"), ("ok", "Add")]);
        dialog.set_response_appearance("ok", adw::ResponseAppearance::Suggested);
        let pc = self.clone();
        dialog.connect_response(Some("ok"), move |_, _| {
            let u = url.text().trim().to_string();
            if !(u.starts_with("https://") || u.starts_with("http://")) {
                return pc.toast("the URL must start with https:// or http://");
            }
            let n = name.text().trim().to_string();
            pc.edit(move |c| {
                let mut id = format!("custom-{}", c.lists.len());
                let mut k = 1;
                while c.lists.iter().any(|l| l.id == id) {
                    id = format!("custom-{}-{k}", c.lists.len());
                    k += 1;
                }
                c.lists.push(FilterList {
                    id,
                    name: if n.is_empty() { u.clone() } else { n },
                    url: u,
                    kind,
                    enabled: true,
                    builtin: false,
                    description: String::new(),
                });
            });
        });
        dialog.present();
    }

    fn check(self: &Rc<Self>, domain: String) {
        if domain.is_empty() {
            return;
        }
        let pc = self.clone();
        glib::spawn_future_local(async move {
            let Some(proxy) = pc.ui.proxy() else { return };
            match proxy.check_domain(&domain).await.map_err(|e| error_text(&e)).and_then(|s| parse::<DomainCheck>(&s)) {
                Ok(r) => {
                    let (title, sub) = if r.blocked {
                        (
                            format!("{} is blocked", r.domain),
                            format!(
                                "Matched {} in {}",
                                r.matched.unwrap_or_default(),
                                if r.sources.is_empty() { "the blocklist".into() } else { r.sources.join(", ") }
                            ),
                        )
                    } else if let Some(a) = r.allowed_by {
                        (format!("{} is allowed", r.domain), format!("Allowlist entry {a}"))
                    } else {
                        (format!("{} is not blocked", r.domain), String::new())
                    };
                    pc.check_result.set_title(&glib::markup_escape_text(&title));
                    pc.check_result.set_subtitle(&glib::markup_escape_text(&sub));
                }
                Err(e) => pc.toast(&e),
            }
        });
    }
}

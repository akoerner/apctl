//! The per-device menu on client rows: pause, route, speed limit and block.

use std::rc::Rc;

use adw::prelude::*;
use apctl_common::{next_local_time, now_unix, Client, DeviceRule, RouteMode, SpeedLimit};
use gtk::glib;

use crate::{Cmd, Ui};

/// Time of the next morning pause end.
const MORNING_HOUR: u64 = 7;

fn fmt_clock(t: u64) -> String {
    glib::DateTime::from_unix_local(t as i64)
        .ok()
        .and_then(|d| d.format(if t.saturating_sub(now_unix()) < 86400 { "%H:%M" } else { "%a %H:%M" }).ok())
        .map(|s| s.to_string())
        .unwrap_or_default()
}

pub fn rate_label(kbit: u32) -> String {
    if kbit >= 1000 {
        format!("{} Mbit/s", (kbit as f64 / 100.0).round() / 10.0)
    } else {
        format!("{kbit} kbit/s")
    }
}

/// Short notes for a client's subtitle, e.g. "paused until 18:30", "via VPN".
pub fn rule_notes(r: &DeviceRule) -> Vec<String> {
    let mut v = Vec::new();
    let now = now_unix();
    if r.paused(now) {
        v.push(match r.paused_until {
            Some(t) if t > 0 => format!("paused until {}", fmt_clock(t)),
            _ => "paused".into(),
        });
    }
    match r.route {
        Some(RouteMode::Vpn) => v.push("via VPN".into()),
        Some(RouteMode::Uplink) => v.push("via uplink".into()),
        Some(RouteMode::Local) => v.push("no internet".into()),
        None => {}
    }
    if !r.limit.is_none() {
        let part = |k: Option<u32>| k.map(rate_label).unwrap_or_else(|| "∞".into());
        v.push(format!("limited ↓{} ↑{}", part(r.limit.down_kbit), part(r.limit.up_kbit)));
    }
    v
}

fn heading(text: &str) -> gtk::Label {
    gtk::Label::builder().label(text).xalign(0.0).css_classes(["heading"]).margin_top(6).margin_start(6).build()
}

fn item(label: &str) -> gtk::Button {
    let b = gtk::Button::builder().css_classes(["flat"]).build();
    b.set_child(Some(&gtk::Label::builder().label(label).xalign(0.0).build()));
    b
}

pub fn menu_button(ui: &Rc<Ui>, profile: &str, c: &Client, hotspot_route: RouteMode, bridged: bool) -> gtk::MenuButton {
    let btn = gtk::MenuButton::builder()
        .icon_name("view-more-symbolic")
        .tooltip_text("Pause, route, limit or block this device")
        .valign(gtk::Align::Center)
        .css_classes(["flat"])
        .build();
    let pop = gtk::Popover::new();
    let col = gtk::Box::builder().orientation(gtk::Orientation::Vertical).spacing(2).width_request(260).build();
    let rule = c.rule.clone().unwrap_or(DeviceRule { mac: c.mac.clone(), ..Default::default() });
    let send = {
        let (ui, profile, pop) = (ui.clone(), profile.to_string(), pop.clone());
        Rc::new(move |r: DeviceRule| {
            pop.popdown();
            ui.send(Cmd::SetDevice(profile.clone(), r));
        })
    };

    if bridged {
        col.append(
            &gtk::Label::builder()
                .label("Pausing, routing and speed limits are not available in bridged mode: this computer does not route the hotspot's traffic.")
                .wrap(true)
                .max_width_chars(34)
                .xalign(0.0)
                .css_classes(["dim-label"])
                .margin_start(6)
                .margin_end(6)
                .margin_top(6)
                .build(),
        );
    } else {
        col.append(&heading("Internet"));
        let now = now_unix();
        let pauses: Vec<(String, Option<u64>)> = if rule.paused(now) {
            vec![("Resume".into(), None)]
        } else {
            vec![
                ("Pause for 30 minutes".into(), Some(now + 1800)),
                ("Pause for 1 hour".into(), Some(now + 3600)),
                (format!("Pause until {}", fmt_clock(next_local_time(now, MORNING_HOUR, 0))), Some(next_local_time(now, MORNING_HOUR, 0))),
                ("Pause until resumed".into(), Some(0)),
            ]
        };
        for (label, until) in pauses {
            let b = item(&label);
            let (send, r) = (send.clone(), rule.clone());
            b.connect_clicked(move |_| send(DeviceRule { paused_until: until, ..r.clone() }));
            col.append(&b);
        }

        col.append(&gtk::Separator::new(gtk::Orientation::Horizontal));
        col.append(&heading("Route"));
        let mut group: Option<gtk::CheckButton> = None;
        let choices: [(String, Option<RouteMode>); 4] = [
            (format!("Like the hotspot: {}", hotspot_route.label()), None),
            ("No internet".into(), Some(RouteMode::Local)),
            ("Uplink, bypassing the VPN".into(), Some(RouteMode::Uplink)),
            ("VPN".into(), Some(RouteMode::Vpn)),
        ];
        for (label, route) in choices {
            let cb = gtk::CheckButton::builder().label(label).active(rule.route == route).margin_start(6).build();
            if let Some(g) = &group {
                cb.set_group(Some(g));
            } else {
                group = Some(cb.clone());
            }
            let (send, r) = (send.clone(), rule.clone());
            cb.connect_toggled(move |b| {
                if b.is_active() && r.route != route {
                    send(DeviceRule { route, ..r.clone() });
                }
            });
            col.append(&cb);
        }

        col.append(&gtk::Separator::new(gtk::Orientation::Horizontal));
        let limit_btn = item(if rule.limit.is_none() { "Limit speed…" } else { "Change speed limit…" });
        let (ui2, r, pop2, send2) = (ui.clone(), rule.clone(), pop.clone(), send.clone());
        limit_btn.connect_clicked(move |_| {
            pop2.popdown();
            ask_limit(&ui2, &r, send2.clone());
        });
        col.append(&limit_btn);
    }

    col.append(&gtk::Separator::new(gtk::Orientation::Horizontal));
    let block = item("Block from this hotspot…");
    if let Some(l) = block.child() {
        l.add_css_class("error");
    }
    let (ui2, profile2, mac, name, pop2) = (ui.clone(), profile.to_string(), c.mac.clone(), c.hostname.clone(), pop.clone());
    block.connect_clicked(move |_| {
        pop2.popdown();
        let who = name.clone().map_or(mac.clone(), |n| format!("{n} ({mac})"));
        let dialog = adw::MessageDialog::new(
            Some(&ui2.window),
            Some("Block this device?"),
            Some(&format!("{who} is disconnected now and cannot join again, even with the password. Unblock it in the hotspot settings.")),
        );
        dialog.add_responses(&[("cancel", "Cancel"), ("block", "Block")]);
        dialog.set_response_appearance("block", adw::ResponseAppearance::Destructive);
        let (u, p, m) = (ui2.clone(), profile2.clone(), mac.clone());
        dialog.connect_response(None, move |_, resp| {
            if resp == "block" {
                u.send(Cmd::SetMacAccess(p.clone(), m.clone(), "blocked".into()));
            }
        });
        dialog.present();
    });
    col.append(&block);

    pop.set_child(Some(&col));
    btn.set_popover(Some(&pop));
    btn
}

fn ask_limit(ui: &Rc<Ui>, rule: &DeviceRule, send: Rc<dyn Fn(DeviceRule)>) {
    let win = adw::Window::builder().title("Speed limit").modal(true).transient_for(&ui.window).default_width(380).build();
    let header = adw::HeaderBar::builder().show_end_title_buttons(false).show_start_title_buttons(false).build();
    let cancel = gtk::Button::with_label("Cancel");
    let save = gtk::Button::with_label("Apply");
    save.add_css_class("suggested-action");
    header.pack_start(&cancel);
    header.pack_end(&save);
    let group = adw::PreferencesGroup::builder()
        .description("For this device's internet traffic. 0 = no limit. Traffic above the limit is dropped, which TCP slows down to.")
        .build();
    let row = |title: &str, kbit: Option<u32>| {
        let r = adw::SpinRow::with_range(0.0, 10_000.0, 0.5);
        r.set_title(title);
        r.set_digits(1);
        r.set_value(kbit.map_or(0.0, |k| k as f64 / 1000.0));
        group.add(&r);
        r
    };
    let down = row("Download (Mbit/s)", rule.limit.down_kbit);
    let up = row("Upload (Mbit/s)", rule.limit.up_kbit);
    let page = adw::PreferencesPage::new();
    page.add(&group);
    let view = adw::ToolbarView::new();
    view.add_top_bar(&header);
    view.set_content(Some(&page));
    win.set_content(Some(&view));
    let w = win.clone();
    cancel.connect_clicked(move |_| w.close());
    let (w, r) = (win.clone(), rule.clone());
    save.connect_clicked(move |_| {
        let kbit = |s: &adw::SpinRow| Some((s.value() * 1000.0).round() as u32).filter(|k| *k > 0);
        let limit = SpeedLimit { down_kbit: kbit(&down).map(|k| k.max(64)), up_kbit: kbit(&up).map(|k| k.max(64)) };
        send(DeviceRule { limit, ..r.clone() });
        w.close();
    });
    win.present();
}

use std::rc::Rc;

use adw::prelude::*;
use apctl_common::{error_text, parse, Profile, Security};
use gtk::glib;

use crate::Ui;

/// Shows a scannable "join this network" code with the SSID and password.
pub fn open(ui: &Rc<Ui>, name: &str) {
    let (ui, name) = (ui.clone(), name.to_string());
    glib::spawn_future_local(async move {
        let Some(proxy) = ui.proxy() else { return };
        let p = match proxy.get_profile(&name).await.map_err(|e| error_text(&e)).and_then(|s| parse::<Profile>(&s)) {
            Ok(p) => p,
            Err(e) => return ui.toast(&e),
        };
        let code = match qrcode::QrCode::new(p.wifi_qr_payload()) {
            Ok(c) => c,
            Err(e) => return ui.toast(&format!("cannot build QR code: {e}")),
        };
        let width = code.width();
        let dark: Vec<bool> = code.to_colors().into_iter().map(|c| c == qrcode::Color::Dark).collect();

        let win = adw::Window::builder().title("Join network").modal(true).transient_for(&ui.window).default_width(380).build();
        let header = adw::HeaderBar::new();
        let area = gtk::DrawingArea::builder().content_width(300).content_height(300).halign(gtk::Align::Center).build();
        area.set_draw_func(move |_, cr, w, h| {
            let quiet = 4.0;
            let n = width as f64 + 2.0 * quiet;
            let module = (w.min(h) as f64 / n).floor().max(1.0);
            let size = module * n;
            let (ox, oy) = (((w as f64 - size) / 2.0).floor(), ((h as f64 - size) / 2.0).floor());
            cr.set_source_rgb(1.0, 1.0, 1.0);
            cr.rectangle(ox, oy, size, size);
            let _ = cr.fill();
            cr.set_source_rgb(0.0, 0.0, 0.0);
            for (i, d) in dark.iter().enumerate() {
                if *d {
                    let (x, y) = ((i % width) as f64 + quiet, (i / width) as f64 + quiet);
                    cr.rectangle(ox + x * module, oy + y * module, module, module);
                }
            }
            let _ = cr.fill();
        });

        let hint = gtk::Label::builder()
            .label("Scan with the phone's camera or the Wi-Fi \"Add network\" QR option")
            .wrap(true)
            .justify(gtk::Justification::Center)
            .css_classes(["dim-label"])
            .build();
        let list = gtk::ListBox::builder().selection_mode(gtk::SelectionMode::None).css_classes(["boxed-list"]).build();
        let mut rows = vec![("Network", p.ssid.clone())];
        if p.security != Security::Open {
            rows.push(("Password", p.passphrase.clone()));
        }
        for (title, value) in rows {
            let row = adw::ActionRow::builder()
                .title(title)
                .subtitle(glib::markup_escape_text(&value))
                .subtitle_selectable(true)
                .css_classes(["property"])
                .build();
            let copy = gtk::Button::builder().icon_name("edit-copy-symbolic").valign(gtk::Align::Center).css_classes(["flat"]).build();
            let (u, v, t) = (ui.clone(), value.clone(), title);
            copy.connect_clicked(move |b| {
                b.clipboard().set_text(&v);
                u.toast(&format!("{t} copied"));
            });
            row.add_suffix(&copy);
            list.append(&row);
        }
        let content = gtk::Box::builder().orientation(gtk::Orientation::Vertical).spacing(18).build();
        for m in [&area.clone().upcast::<gtk::Widget>(), hint.upcast_ref(), list.upcast_ref()] {
            content.append(m);
        }
        content.set_margin_top(12);
        content.set_margin_bottom(24);
        content.set_margin_start(24);
        content.set_margin_end(24);
        let view = adw::ToolbarView::new();
        view.add_top_bar(&header);
        view.set_content(Some(&content));
        win.set_content(Some(&view));
        win.present();
    });
}

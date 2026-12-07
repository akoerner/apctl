use std::cell::RefCell;
use std::net::Ipv4Addr;
use std::rc::Rc;

use adw::prelude::*;
use apctl_common::{
    error_text, normalize_mac, parse, valid_dns_name, valid_label, Band, Client, ConflictPolicy, DnsRecord, Interfaces, Profile,
    Reservation, RouteMode, Security, Sharing,
};
use crate::Badge;
use gtk::glib;
use ipnet::Ipv4Net;

use crate::Ui;

fn vpn_carries(v: &apctl_common::VpnIface) -> String {
    if !v.up {
        "not connected".into()
    } else if v.full_tunnel {
        "carries all traffic".into()
    } else {
        format!("only carries {}", v.networks.first().map(String::as_str).unwrap_or("some networks"))
    }
}

fn combo<T: Copy + PartialEq>(title: &str, items: &[T], label: fn(&T) -> &'static str, cur: T) -> adw::ComboRow {
    let labels: Vec<&str> = items.iter().map(label).collect();
    let row = adw::ComboRow::builder().title(title).model(&gtk::StringList::new(&labels)).build();
    row.set_selected(items.iter().position(|i| *i == cur).unwrap_or(0) as u32);
    row
}

fn slug(ssid: &str, taken: &[String]) -> String {
    let mut base: String = ssid
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' })
        .collect::<String>()
        .split('-')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    base.truncate(28);
    if base.is_empty() {
        base = "hotspot".into();
    }
    let mut name = base.clone();
    let mut n = 2;
    while taken.contains(&name) {
        name = format!("{base}-{n}");
        n += 1;
    }
    name
}

async fn interfaces(ui: &Rc<Ui>) -> Interfaces {
    match ui.proxy() {
        Some(p) => p.interfaces().await.ok().and_then(|s| parse(&s).ok()).unwrap_or_default(),
        None => Interfaces::default(),
    }
}

const AUTO_OFF: &[u32] = &[0, 5, 10, 15, 30, 60, 120];

fn auto_off_label(m: u32) -> String {
    match m {
        0 => "Never".into(),
        m if m % 60 == 0 => format!("After {} h without clients", m / 60),
        m => format!("After {m} min without clients"),
    }
}

/// Reserve (or change) a fixed address and name for a connected client.
pub fn reserve_client(ui: &Rc<Ui>, profile: &str, c: &Client) {
    let (ui, profile, c) = (ui.clone(), profile.to_string(), c.clone());
    let current = ui.status.borrow().as_ref().and_then(|st| st.session(&profile).map(|s| s.address));
    let ip = c.ip.map(|i| i.to_string()).unwrap_or_default();
    let name = c.hostname.clone().unwrap_or_default();
    let heading = format!("Reserve an address for {}", c.mac);
    let parent = ui.window.clone();
    ask(&parent, &heading, &[("IP address", &ip), ("Name (optional)", &name)], move |v| {
        let new_ip: Ipv4Addr = v[0].parse().map_err(|_| "invalid IP address")?;
        if let Some(net) = current {
            if !net.contains(&new_ip) || new_ip == net.addr() || new_ip == net.network() || new_ip == net.broadcast() {
                return Err(format!("{new_ip} is not a usable address in {}", net.trunc()));
            }
        }
        let hostname = (!v[1].is_empty()).then(|| v[1].to_ascii_lowercase());
        if hostname.as_deref().is_some_and(|h| !valid_label(h)) {
            return Err("names may contain letters, digits and '-' only".into());
        }
        let (ui, profile, mac) = (ui.clone(), profile.clone(), c.mac.clone());
        let sends_name = c.name_source.as_deref() == Some("dhcp");
        glib::spawn_future_local(async move {
            let Some(proxy) = ui.proxy() else { return };
            let mut p = match proxy.get_profile(&profile).await.map_err(|e| error_text(&e)).and_then(|s| parse::<Profile>(&s)) {
                Ok(p) => p,
                Err(e) => return ui.toast(&e),
            };
            p.reservations.retain(|r| r.mac != mac && r.ip != new_ip);
            p.reservations.push(Reservation { mac: mac.clone(), ip: new_ip, hostname });
            let unstable = apctl_common::is_random_mac(&mac) && !sends_name;
            match proxy.save_profile(&serde_json::to_string(&p).unwrap_or_default()).await {
                Ok(_) if unstable => ui.toast(
                    "Saved, but this device uses a randomized MAC and sends no name, so it can't be recognized next time. \
                     On the phone, open this Wi-Fi network's settings and set Privacy to \"Use device MAC\".",
                ),
                Ok(_) => ui.toast(&format!("{mac} will get {new_ip}")),
                Err(e) => ui.toast(&error_text(&e)),
            }
            ui.refresh().await;
        });
        Ok(())
    });
}

/// Small form dialog: returns the entered values when the user confirms.
fn ask(parent: &impl IsA<gtk::Window>, heading: &str, fields: &[(&str, &str)], done: impl Fn(Vec<String>) -> Result<(), String> + 'static) {
    let list = gtk::ListBox::builder().selection_mode(gtk::SelectionMode::None).css_classes(["boxed-list"]).build();
    let rows: Vec<adw::EntryRow> = fields
        .iter()
        .map(|(title, text)| {
            let r = adw::EntryRow::builder().title(*title).text(*text).build();
            list.append(&r);
            r
        })
        .collect();
    let error = gtk::Label::builder().css_classes(["error"]).wrap(true).visible(false).build();
    let content = gtk::Box::new(gtk::Orientation::Vertical, 12);
    content.append(&list);
    content.append(&error);
    let dialog = adw::MessageDialog::builder().transient_for(parent).modal(true).heading(heading).extra_child(&content).build();
    dialog.add_responses(&[("cancel", "Cancel"), ("ok", "Add")]);
    dialog.set_response_appearance("ok", adw::ResponseAppearance::Suggested);
    dialog.set_close_response("cancel");
    dialog.set_response_enabled("ok", true);
    let d = dialog.clone();
    dialog.connect_response(Some("ok"), move |_, _| {
        let vals: Vec<String> = rows.iter().map(|r| r.text().trim().to_string()).collect();
        if let Err(e) = done(vals) {
            error.set_label(&e);
            error.set_visible(true);
            d.present();
        }
    });
    dialog.present();
}

fn parse_reservation(v: &[String]) -> Result<Reservation, String> {
    let mac = normalize_mac(&v[0]).ok_or("invalid MAC address")?;
    let ip: Ipv4Addr = v[1].parse().map_err(|_| "invalid IP address")?;
    let hostname = (!v[2].is_empty()).then(|| v[2].to_ascii_lowercase());
    if hostname.as_deref().is_some_and(|h| !valid_label(h)) {
        return Err("names may contain letters, digits and '-' only".into());
    }
    Ok(Reservation { mac, ip, hostname })
}

fn parse_record(v: &[String]) -> Result<DnsRecord, String> {
    let name = v[0].to_ascii_lowercase();
    if !valid_dns_name(&name) {
        return Err("invalid name".into());
    }
    let ip: Ipv4Addr = v[1].parse().map_err(|_| "invalid IP address")?;
    Ok(DnsRecord { name, ip })
}

/// Asks for the PIN a device shows for WPS PIN pairing.
pub fn ask_wps_pin(ui: &Rc<Ui>, profile: &str) {
    let (u, name) = (ui.clone(), profile.to_string());
    let parent = ui.window.clone();
    ask(&parent, "WPS PIN from the device", &[("PIN (4 or 8 digits)", "")], move |v| {
        let pin: String = v[0].chars().filter(|c| c.is_ascii_digit()).collect();
        if pin.len() != 4 && pin.len() != 8 {
            return Err("the PIN has 4 or 8 digits".into());
        }
        u.send(crate::Cmd::WpsPin(name.clone(), pin));
        u.toast("PIN accepted for 2 minutes; start WPS PIN on the device");
        Ok(())
    });
}

pub fn open_new(ui: &Rc<Ui>) {
    let ui = ui.clone();
    glib::spawn_future_local(async move {
        let ifs = interfaces(&ui).await;
        let mut p = Profile::new("", "", "");
        if let Some(w) = ifs.wifi.iter().find(|w| w.sharing().0 == Sharing::Yes).or(ifs.wifi.iter().find(|w| w.concurrent_ap)).or(ifs.wifi.first()) {
            p.iface = w.name.clone();
        }
        if let Some(v) = ifs.vpns.iter().find(|v| v.up && v.full_tunnel).or(ifs.vpns.iter().find(|v| v.up)) {
            p.vpn_iface = v.name.clone();
        } else if let Some(v) = ifs.vpn.first() {
            p.vpn_iface = v.clone();
        }
        show(&ui, p, true, ifs);
    });
}

pub fn open_existing(ui: &Rc<Ui>, name: &str) {
    let ui = ui.clone();
    let name = name.to_string();
    glib::spawn_future_local(async move {
        let Some(proxy) = ui.proxy() else { return };
        let p = match proxy.get_profile(&name).await.map_err(|e| error_text(&e)).and_then(|s| parse::<Profile>(&s)) {
            Ok(p) => p,
            Err(e) => {
                ui.toast(&e);
                return;
            }
        };
        let ifs = interfaces(&ui).await;
        show(&ui, p, false, ifs);
    });
}

fn show(ui: &Rc<Ui>, base: Profile, is_new: bool, ifs: Interfaces) {
    let win = adw::Window::builder()
        .title(if is_new { "New hotspot" } else { "Edit hotspot" })
        .modal(true)
        .transient_for(&ui.window)
        .default_width(460)
        .default_height(720)
        .build();
    let header = adw::HeaderBar::builder().show_end_title_buttons(false).show_start_title_buttons(false).build();
    let cancel = gtk::Button::with_label("Cancel");
    let save = gtk::Button::with_label(if is_new { "Create" } else { "Save" });
    save.add_css_class("suggested-action");
    header.pack_start(&cancel);
    header.pack_end(&save);

    let page = adw::PreferencesPage::new();

    let net = adw::PreferencesGroup::builder().title("Network").build();
    let ssid = adw::EntryRow::builder().title("Network name (SSID)").text(&base.ssid).build();
    let security = combo("Security", Security::ALL, Security::label, base.security);
    let password = adw::PasswordEntryRow::builder().title("Password").text(&base.passphrase).build();
    let hidden = adw::SwitchRow::builder().title("Hidden network").active(base.hidden).build();
    let wps = adw::SwitchRow::builder()
        .title("Allow WPS")
        .subtitle("Push button or the device's PIN; needs WPA2 or WPA2/WPA3")
        .active(base.wps)
        .build();
    for w in [ssid.upcast_ref::<gtk::Widget>(), security.upcast_ref(), password.upcast_ref(), hidden.upcast_ref(), wps.upcast_ref()] {
        net.add(w);
    }
    let wps_ok = |s: Security| matches!(s, Security::Wpa2 | Security::Wpa2Wpa3);
    wps.set_sensitive(wps_ok(base.security));
    let wps2 = wps.clone();
    security.connect_selected_notify(move |c| {
        let ok = Security::ALL.get(c.selected() as usize).is_some_and(|s| wps_ok(*s));
        wps2.set_sensitive(ok);
        if !ok {
            wps2.set_active(false);
        }
    });
    let badge = Badge::new();
    security.add_suffix(&badge.widget);
    let rate = {
        let (badge, security, password) = (badge.clone(), security.clone(), password.clone());
        move || {
            let sec = Security::ALL.get(security.selected() as usize).copied().unwrap_or_default();
            badge.security(apctl_common::assess_security(sec, password.text().chars().count()));
        }
    };
    rate();
    security.connect_selected_notify({
        let rate = rate.clone();
        move |_| rate()
    });
    password.connect_changed(move |_| rate());
    password.set_visible(base.security != Security::Open);
    let pw = password.clone();
    security.connect_selected_notify(move |c| pw.set_visible(Security::ALL.get(c.selected() as usize) != Some(&Security::Open)));

    let routing = adw::PreferencesGroup::builder()
        .title("Routing")
        .description("Clients use the DNS servers below directly, so DNS follows the same route as everything else.")
        .build();
    let route = combo("Internet for clients", RouteMode::ALL, RouteMode::label, base.route);
    let vpn = adw::EntryRow::builder().title("VPN interface").text(&base.vpn_iface).build();
    if !ifs.vpn.is_empty() {
        let menu_btn = gtk::MenuButton::builder().icon_name("pan-down-symbolic").valign(gtk::Align::Center).tooltip_text("Detected").build();
        menu_btn.add_css_class("flat");
        let pop_box = gtk::Box::new(gtk::Orientation::Vertical, 0);
        let pop = gtk::Popover::builder().child(&pop_box).build();
        for name in &ifs.vpn {
            let label = gtk::Label::builder().xalign(0.0).build();
            match ifs.vpns.iter().find(|v| &v.name == name) {
                Some(v) => label.set_markup(&format!(
                    "<b>{}</b>  <span weight=\"normal\">{}  <span alpha=\"60%\">{}</span></span>",
                    glib::markup_escape_text(&v.name),
                    glib::markup_escape_text(&v.provider),
                    vpn_carries(v)
                )),
                None => label.set_text(name),
            }
            let b = gtk::Button::builder().child(&label).build();
            b.add_css_class("flat");
            let (v, n, p) = (vpn.clone(), name.clone(), pop.clone());
            b.connect_clicked(move |_| {
                v.set_text(&n);
                p.popdown();
            });
            pop_box.append(&b);
        }
        menu_btn.set_popover(Some(&pop));
        vpn.add_suffix(&menu_btn);
    }
    let dns = adw::EntryRow::builder()
        .title("DNS servers (comma separated)")
        .text(base.dns.iter().map(|d| d.to_string()).collect::<Vec<_>>().join(", "))
        .build();
    let address = adw::EntryRow::builder()
        .title("Gateway address (empty = automatic)")
        .text(base.address.map(|a| a.to_string()).unwrap_or_default())
        .build();
    let isolate = adw::SwitchRow::builder().title("Isolate clients from each other").active(base.isolate_clients).build();
    let max = adw::SpinRow::with_range(0.0, 2007.0, 1.0);
    max.set_title("Maximum clients");
    max.set_subtitle("0 = unlimited");
    max.set_value(base.max_clients.unwrap_or(0) as f64);
    let vpn_info = adw::ActionRow::builder().subtitle_lines(4).build();
    vpn_info.add_css_class("property");
    let vpn_warn = gtk::Image::from_icon_name("network-vpn-symbolic");
    vpn_info.add_prefix(&vpn_warn);
    for w in [route.upcast_ref::<gtk::Widget>(), vpn.upcast_ref(), vpn_info.upcast_ref(), dns.upcast_ref(), address.upcast_ref(), isolate.upcast_ref(), max.upcast_ref()] {
        routing.add(w);
    }
    let sync_vpn = {
        let (vpn, info, warn, route, vpns) = (vpn.clone(), vpn_info.clone(), vpn_warn.clone(), route.clone(), ifs.vpns.clone());
        move || {
            let on = RouteMode::ALL.get(route.selected() as usize) == Some(&RouteMode::Vpn);
            vpn.set_visible(on);
            let found = vpns.iter().find(|v| v.name == vpn.text().as_str());
            info.set_visible(on && found.is_some());
            if let Some(v) = found {
                info.set_title(&glib::markup_escape_text(&format!("{}, {}", v.provider, vpn_carries(v))));
                info.set_subtitle(&glib::markup_escape_text(v.note.as_deref().unwrap_or("")));
                let bad = !v.up || v.note.is_some();
                warn.set_icon_name(Some(if bad { "dialog-warning-symbolic" } else { "network-vpn-symbolic" }));
                if bad {
                    warn.add_css_class("warning");
                } else {
                    warn.remove_css_class("warning");
                }
            }
        }
    };
    sync_vpn();
    route.connect_selected_notify({
        let f = sync_vpn.clone();
        move |_| f()
    });
    vpn.connect_changed(move |_| sync_vpn());

    let radio = adw::PreferencesGroup::builder().title("Radio").build();
    let mut iface_names: Vec<String> = ifs.wifi.iter().map(|w| w.name.clone()).collect();
    if !iface_names.contains(&base.iface) {
        iface_names.push(base.iface.clone());
    }
    if !iface_names.iter().any(|n| n == "auto") {
        iface_names.push("auto".into());
    }
    let iface_labels: Vec<&str> = iface_names.iter().map(String::as_str).collect();
    let iface = adw::ComboRow::builder().title("Wi-Fi interface").model(&gtk::StringList::new(&iface_labels)).build();
    iface.set_selected(iface_names.iter().position(|n| *n == base.iface).unwrap_or(0) as u32);
    let iface_badge = Badge::new();
    iface.add_suffix(&iface_badge.widget);
    let describe = {
        let ifs = ifs.clone();
        let names = iface_names.clone();
        move |row: &adw::ComboRow| {
            let name = names.get(row.selected() as usize).cloned().unwrap_or_default();
            let w = ifs.wifi.iter().find(|w| w.name == name);
            iface_badge.widget.set_visible(w.is_some());
            let text = match w {
                _ if name == "auto" => "Pick a spare adapter when starting (dedicated mode only)".into(),
                Some(w) => {
                    let (sharing, why) = w.sharing();
                    iface_badge.sharing((sharing, &why));
                    format!("{}: {why}", w.phy)
                }
                None => "not present right now".into(),
            };
            row.set_subtitle(&text);
        }
    };
    describe(&iface);
    iface.connect_selected_notify(describe);
    let dedicated = adw::SwitchRow::builder()
        .title("Dedicated adapter")
        .subtitle("Use a separate adapter (e.g. a USB dongle) entirely as the access point")
        .active(base.dedicated)
        .build();
    let band = combo("Band", Band::ALL, Band::label, base.band);
    let channel = adw::SpinRow::with_range(0.0, 177.0, 1.0);
    channel.set_title("Channel without uplink");
    channel.set_subtitle("0 = automatic; ignored while following the uplink");
    channel.set_value(base.channel.unwrap_or(0) as f64);
    let conflict = combo("If the uplink's channel can't host the AP", ConflictPolicy::ALL, ConflictPolicy::label, base.on_conflict);
    let yield_row = adw::SwitchRow::builder()
        .title("Pause when Wi-Fi drops")
        .subtitle("Lets the uplink reconnect on another channel")
        .active(base.yield_to_uplink)
        .build();
    let country = adw::EntryRow::builder().title("Country code (e.g. DE)").text(base.country.clone().unwrap_or_default()).build();
    for w in [iface.upcast_ref::<gtk::Widget>(), dedicated.upcast_ref(), band.upcast_ref(), channel.upcast_ref(), conflict.upcast_ref(), yield_row.upcast_ref(), country.upcast_ref()] {
        radio.add(w);
    }

    let local = adw::PreferencesGroup::builder()
        .title("Local network")
        .description("Clients use the hotspot as their DNS server; device names resolve under the domain.")
        .build();
    let domain = adw::EntryRow::builder().title("Domain").text(&base.domain).build();
    let force_dns = adw::SwitchRow::builder()
        .title("Enforce hotspot DNS")
        .subtitle("Redirect hard-coded DNS servers and block DNS-over-TLS")
        .active(base.force_dns)
        .build();
    let vpn_dns = adw::SwitchRow::builder()
        .title("Use the VPN's DNS")
        .subtitle("While routing via the VPN, resolve names like this computer does, including VPN-only hosts")
        .active(base.vpn_dns)
        .build();
    let host_access = adw::SwitchRow::builder()
        .title("Devices can reach this computer")
        .subtitle("Off: only DHCP, DNS and ping, as on a guest network")
        .active(base.host_access)
        .build();
    let host_broadcasts = adw::SwitchRow::builder()
        .title("Include this computer in LAN discovery")
        .subtitle("Repeat this computer's broadcasts on the hotspot, so apps and games on devices find it")
        .active(base.host_broadcasts)
        .build();
    host_access.bind_property("active", &host_broadcasts, "sensitive").sync_create().build();
    let home_network = adw::SwitchRow::builder()
        .title("Share the home network")
        .subtitle("Devices find and use printers, TVs and consoles on the network this computer is connected to, also via the VPN")
        .active(base.home_network)
        .build();
    let adblock = adw::SwitchRow::builder().title("Block ads and trackers").subtitle("Lists are managed under Ad blocking… in the menu").active(base.adblock).build();
    let mut auto_off_vals: Vec<u32> = AUTO_OFF.to_vec();
    let cur_off = base.auto_off_minutes.unwrap_or(0);
    if !auto_off_vals.contains(&cur_off) {
        auto_off_vals.push(cur_off);
    }
    let auto_off_labels: Vec<String> = auto_off_vals.iter().map(|m| auto_off_label(*m)).collect();
    let auto_off_refs: Vec<&str> = auto_off_labels.iter().map(String::as_str).collect();
    let auto_off = adw::ComboRow::builder().title("Turn off automatically").model(&gtk::StringList::new(&auto_off_refs)).build();
    auto_off.set_selected(auto_off_vals.iter().position(|m| *m == cur_off).unwrap_or(0) as u32);
    for w in [
        domain.upcast_ref::<gtk::Widget>(),
        force_dns.upcast_ref(),
        vpn_dns.upcast_ref(),
        host_access.upcast_ref(),
        host_broadcasts.upcast_ref(),
        home_network.upcast_ref(),
        adblock.upcast_ref(),
        auto_off.upcast_ref(),
    ] {
        local.add(w);
    }

    let limit_group = adw::PreferencesGroup::builder()
        .title("Speed limit")
        .description("Caps the hotspot's internet traffic. Single devices can be limited from their menu in the main window. 0 = no limit.")
        .build();
    let mbit_row = |title: &str, kbit: Option<u32>| {
        let r = adw::SpinRow::with_range(0.0, 10_000.0, 0.5);
        r.set_title(title);
        r.set_digits(1);
        r.set_value(kbit.map_or(0.0, |k| k as f64 / 1000.0));
        r
    };
    let lim_down = mbit_row("Download (Mbit/s)", base.limit.down_kbit);
    let lim_up = mbit_row("Upload (Mbit/s)", base.limit.up_kbit);
    limit_group.add(&lim_down);
    limit_group.add(&lim_up);

    let access_group = adw::PreferencesGroup::builder()
        .title("Who can join")
        .description(
            "Blocked devices are turned away even with the password. Phones with a private (randomized) MAC use a \
             different address per network: block or allow the address shown for this hotspot.",
        )
        .build();
    let allow_only = adw::SwitchRow::builder()
        .title("Only allowed devices")
        .subtitle("Everyone not on the allowed list is turned away")
        .active(base.mac_allow_only)
        .build();
    access_group.add(&allow_only);

    let bridge_group = adw::PreferencesGroup::builder()
        .title("Bridged mode")
        .description("Put devices directly on a wired network, as if plugged into its router.")
        .build();
    let bridged = adw::SwitchRow::builder()
        .title("Bridge to an existing network")
        .subtitle("Devices get their addresses from that network's router")
        .active(base.bridged)
        .build();
    let mut bridge_names: Vec<String> = ifs.bridges.iter().map(|b| b.name.clone()).collect();
    if !base.bridge.is_empty() && !bridge_names.contains(&base.bridge) {
        bridge_names.push(base.bridge.clone());
    }
    let bridge_labels: Vec<String> = bridge_names
        .iter()
        .map(|n| match ifs.bridges.iter().find(|b| &b.name == n) {
            Some(b) if !b.ports.is_empty() => format!("{n} ({})", b.ports.join(", ")),
            Some(_) => format!("{n} (no ports)"),
            None => format!("{n} (not found)"),
        })
        .collect();
    let bridge_refs: Vec<&str> = bridge_labels.iter().map(String::as_str).collect();
    let bridge = adw::ComboRow::builder().title("Bridge").model(&gtk::StringList::new(&bridge_refs)).build();
    bridge.set_selected(bridge_names.iter().position(|n| *n == base.bridge).unwrap_or(0) as u32);
    let guide_text = match ifs.wired.first() {
        _ if !ifs.bridges.is_empty() => String::new(),
        Some(eth) => format!(
            "There is no bridge yet. Create one on your wired connection {eth} with NetworkManager, then reopen this window:\n\n\
             nmcli con add type bridge ifname br0 con-name br0 stp no\n\
             nmcli con add type bridge-slave ifname {eth} master br0\n\
             nmcli con up br0\n\n\
             This computer then reaches the network through br0 instead of {eth}."
        ),
        None => "Bridging needs a wired connection. A Wi-Fi connection cannot carry other devices' traffic \
                 (except in 4-address mode, which few routers support). Connect this computer by Ethernet first."
            .into(),
    };
    let guide = adw::ActionRow::builder()
        .title("How to set it up")
        .subtitle(glib::markup_escape_text(&guide_text))
        .subtitle_selectable(true)
        .subtitle_lines(0)
        .build();
    guide.set_visible(!guide_text.is_empty());
    bridge.set_visible(!bridge_names.is_empty());
    bridge_group.add(&bridged);
    bridge_group.add(&bridge);
    bridge_group.add(&guide);

    let leases_group = adw::PreferencesGroup::builder()
        .title("Reserved addresses")
        .description("Devices with these MAC addresses always get the same IP and name.")
        .build();
    let add_lease = gtk::Button::builder().icon_name("list-add-symbolic").tooltip_text("Reserve an address").css_classes(["flat"]).build();
    leases_group.set_header_suffix(Some(&add_lease));
    let leases: Rc<RefCell<Vec<Reservation>>> = Rc::new(RefCell::new(base.reservations.clone()));
    let lease_rows: Rc<RefCell<Vec<adw::ActionRow>>> = Rc::default();

    let records_group = adw::PreferencesGroup::builder()
        .title("DNS names")
        .description("Extra names clients can resolve, e.g. a printer on your home network.")
        .build();
    let add_record = gtk::Button::builder().icon_name("list-add-symbolic").tooltip_text("Add a name").css_classes(["flat"]).build();
    records_group.set_header_suffix(Some(&add_record));
    let records: Rc<RefCell<Vec<DnsRecord>>> = Rc::new(RefCell::new(base.dns_records.clone()));
    let record_rows: Rc<RefCell<Vec<adw::ActionRow>>> = Rc::default();

    type Edit<T> = Rc<dyn Fn(usize, T)>;
    fn render_list<T: Clone + 'static>(
        group: &adw::PreferencesGroup,
        rows: &Rc<RefCell<Vec<adw::ActionRow>>>,
        items: &Rc<RefCell<Vec<T>>>,
        text: fn(&T) -> (String, String),
        edit: &Edit<T>,
    ) {
        for r in rows.borrow_mut().drain(..) {
            group.remove(&r);
        }
        let snapshot = items.borrow().clone();
        for (i, it) in snapshot.iter().enumerate() {
            let (title, sub) = text(it);
            let row = adw::ActionRow::builder()
                .title(glib::markup_escape_text(&title))
                .subtitle(glib::markup_escape_text(&sub))
                .subtitle_selectable(true)
                .activatable(true)
                .tooltip_text("Click to edit")
                .build();
            let (ed, it2) = (edit.clone(), it.clone());
            row.connect_activated(move |_| ed(i, it2.clone()));
            let del = gtk::Button::builder().icon_name("user-trash-symbolic").valign(gtk::Align::Center).css_classes(["flat"]).build();
            let (g, rs, its, ed) = (group.clone(), rows.clone(), items.clone(), edit.clone());
            del.connect_clicked(move |_| {
                its.borrow_mut().remove(i);
                render_list(&g, &rs, &its, text, &ed);
            });
            row.add_suffix(&del);
            group.add(&row);
            rows.borrow_mut().push(row);
        }
    }
    let mac_text: fn(&String) -> (String, String) =
        |m| (m.clone(), if apctl_common::is_random_mac(m) { "private (randomized) address".into() } else { String::new() });
    let mac_list = |title: &str, desc: &str, macs: &[String]| {
        let group = adw::PreferencesGroup::builder().title(title).description(desc).build();
        let add = gtk::Button::builder().icon_name("list-add-symbolic").tooltip_text("Add a device").css_classes(["flat"]).build();
        group.set_header_suffix(Some(&add));
        let items: Rc<RefCell<Vec<String>>> = Rc::new(RefCell::new(macs.to_vec()));
        let rows: Rc<RefCell<Vec<adw::ActionRow>>> = Rc::default();
        let slot: Rc<RefCell<Option<Edit<String>>>> = Rc::default();
        let (g, rs, its, sl, w) = (group.clone(), rows.clone(), items.clone(), slot.clone(), win.clone());
        let ed: Edit<String> = Rc::new(move |i, m: String| {
            let (g, rs, its, sl) = (g.clone(), rs.clone(), its.clone(), sl.clone());
            ask(&w, "Edit device", &[("MAC address", m.as_str())], move |v| {
                let mac = normalize_mac(&v[0]).ok_or("invalid MAC address")?;
                if let Some(x) = its.borrow_mut().get_mut(i) {
                    *x = mac;
                }
                if let Some(e) = sl.borrow().as_ref() {
                    render_list(&g, &rs, &its, mac_text, e);
                }
                Ok(())
            });
        });
        *slot.borrow_mut() = Some(ed.clone());
        render_list(&group, &rows, &items, mac_text, &ed);
        let (g, rs, its, w) = (group.clone(), rows.clone(), items.clone(), win.clone());
        add.connect_clicked(move |_| {
            let (g, rs, its, ed) = (g.clone(), rs.clone(), its.clone(), ed.clone());
            ask(&w, "Add a device", &[("MAC address", "")], move |v| {
                let mac = normalize_mac(&v[0]).ok_or("invalid MAC address")?;
                if !its.borrow().contains(&mac) {
                    its.borrow_mut().push(mac);
                }
                render_list(&g, &rs, &its, mac_text, &ed);
                Ok(())
            });
        });
        (group, items)
    };
    let (allowed_group, allowed) = mac_list("Allowed devices", "Used when only allowed devices may join.", &base.allowed_macs);
    let (blocked_group, blocked) = mac_list("Blocked devices", "Never allowed to join this hotspot.", &base.blocked_macs);
    let lease_text: fn(&Reservation) -> (String, String) =
        |r| (r.hostname.clone().unwrap_or_else(|| r.mac.clone()), format!("{} → {}", r.mac, r.ip));
    let record_text: fn(&DnsRecord) -> (String, String) = |d| (d.name.clone(), d.ip.to_string());
    let lease_edit: Rc<RefCell<Option<Edit<Reservation>>>> = Rc::default();
    let record_edit: Rc<RefCell<Option<Edit<DnsRecord>>>> = Rc::default();
    {
        let (g, rs, its, slot, w) = (leases_group.clone(), lease_rows.clone(), leases.clone(), lease_edit.clone(), win.clone());
        let ed: Edit<Reservation> = Rc::new(move |i, r: Reservation| {
            let (g, rs, its, slot) = (g.clone(), rs.clone(), its.clone(), slot.clone());
            let fields = [("MAC address", r.mac.clone()), ("IP address", r.ip.to_string()), ("Name (optional)", r.hostname.clone().unwrap_or_default())];
            let refs: Vec<(&str, &str)> = fields.iter().map(|(a, b)| (*a, b.as_str())).collect();
            ask(&w, "Edit reservation", &refs, move |v| {
                let new = parse_reservation(&v)?;
                let mut list = its.borrow_mut();
                if i < list.len() {
                    list[i] = new;
                }
                drop(list);
                if let Some(e) = slot.borrow().as_ref() {
                    render_list(&g, &rs, &its, lease_text, e);
                }
                Ok(())
            });
        });
        *lease_edit.borrow_mut() = Some(ed.clone());
        render_list(&leases_group, &lease_rows, &leases, lease_text, &ed);
    }
    {
        let (g, rs, its, slot, w) = (records_group.clone(), record_rows.clone(), records.clone(), record_edit.clone(), win.clone());
        let ed: Edit<DnsRecord> = Rc::new(move |i, d: DnsRecord| {
            let (g, rs, its, slot) = (g.clone(), rs.clone(), its.clone(), slot.clone());
            let fields = [("Name", d.name.clone()), ("IP address", d.ip.to_string())];
            let refs: Vec<(&str, &str)> = fields.iter().map(|(a, b)| (*a, b.as_str())).collect();
            ask(&w, "Edit DNS name", &refs, move |v| {
                let new = parse_record(&v)?;
                let mut list = its.borrow_mut();
                if i < list.len() {
                    list[i] = new;
                }
                drop(list);
                if let Some(e) = slot.borrow().as_ref() {
                    render_list(&g, &rs, &its, record_text, e);
                }
                Ok(())
            });
        });
        *record_edit.borrow_mut() = Some(ed.clone());
        render_list(&records_group, &record_rows, &records, record_text, &ed);
    }

    // Bridged hotspots leave addressing, DNS and routing to the network's router.
    let routed_only: Vec<gtk::Widget> = vec![
        route.clone().upcast(),
        vpn.clone().upcast(),
        vpn_info.clone().upcast(),
        dns.clone().upcast(),
        address.clone().upcast(),
        domain.clone().upcast(),
        force_dns.clone().upcast(),
        vpn_dns.clone().upcast(),
        host_access.clone().upcast(),
        home_network.clone().upcast(),
        adblock.clone().upcast(),
        limit_group.clone().upcast(),
        leases_group.clone().upcast(),
        records_group.clone().upcast(),
    ];
    let host_bc = host_broadcasts.clone();
    let groups_desc: Vec<(adw::PreferencesGroup, String)> = [&routing, &local, &limit_group, &leases_group, &records_group]
        .iter()
        .map(|g| ((*g).clone(), g.description().map(|d| d.to_string()).unwrap_or_default()))
        .collect();
    let (b_combo, b_guide, ha) = (bridge.clone(), guide.clone(), host_access.clone());
    let sync_bridged = move |on: bool| {
        for w in &routed_only {
            w.set_sensitive(!on);
        }
        host_bc.set_sensitive(!on && ha.is_active());
        for (g, d) in &groups_desc {
            let note = "Greyed out in bridged mode: the network's router handles this.";
            g.set_description(Some(if on { note } else { d.as_str() }));
        }
        b_combo.set_sensitive(on);
        b_guide.set_sensitive(true);
    };
    sync_bridged(base.bridged);
    bridged.connect_active_notify(move |r| sync_bridged(r.is_active()));

    page.add(&net);
    page.add(&bridge_group);
    page.add(&routing);
    page.add(&local);
    page.add(&limit_group);
    page.add(&access_group);
    page.add(&allowed_group);
    page.add(&blocked_group);
    page.add(&leases_group);
    page.add(&records_group);
    page.add(&radio);

    let toasts = adw::ToastOverlay::new();
    toasts.set_child(Some(&page));
    let view = adw::ToolbarView::new();
    view.add_top_bar(&header);
    view.set_content(Some(&toasts));
    win.set_content(Some(&view));

    let w = win.clone();
    cancel.connect_clicked(move |_| w.close());

    let (w, g, rs, its, slot) = (win.clone(), leases_group.clone(), lease_rows.clone(), leases.clone(), lease_edit.clone());
    add_lease.connect_clicked(move |_| {
        let (g, rs, its, slot) = (g.clone(), rs.clone(), its.clone(), slot.clone());
        ask(&w, "Reserve an address", &[("MAC address", ""), ("IP address", ""), ("Name (optional)", "")], move |v| {
            let r = parse_reservation(&v)?;
            its.borrow_mut().retain(|x| x.mac != r.mac);
            its.borrow_mut().push(r);
            if let Some(e) = slot.borrow().as_ref() {
                render_list(&g, &rs, &its, lease_text, e);
            }
            Ok(())
        });
    });
    let (w, g, rs, its, slot) = (win.clone(), records_group.clone(), record_rows.clone(), records.clone(), record_edit.clone());
    add_record.connect_clicked(move |_| {
        let (g, rs, its, slot) = (g.clone(), rs.clone(), its.clone(), slot.clone());
        ask(&w, "Add a DNS name", &[("Name, e.g. printer or nas.home", ""), ("IP address", "")], move |v| {
            let d = parse_record(&v)?;
            its.borrow_mut().retain(|x| x.name != d.name);
            its.borrow_mut().push(d);
            if let Some(e) = slot.borrow().as_ref() {
                render_list(&g, &rs, &its, record_text, e);
            }
            Ok(())
        });
    });

    // The profile as currently shown in the editor, for both Save and Export.
    let collect = {
        let ui = ui.clone();
        Rc::new(move || -> Result<Profile, String> {
            let err = Err::<Profile, String>;
            let mut p = base.clone();
            p.ssid = ssid.text().to_string();
            if is_new {
                let taken: Vec<String> = ui.status.borrow().as_ref().map(|s| s.profiles.iter().map(|p| p.name.clone()).collect()).unwrap_or_default();
                p.name = slug(&p.ssid, &taken);
            }
            p.security = Security::ALL[security.selected() as usize];
            p.passphrase = password.text().to_string();
            p.hidden = hidden.is_active();
            p.wps = wps.is_active();
            p.dedicated = dedicated.is_active();
            p.route = RouteMode::ALL[route.selected() as usize];
            p.vpn_iface = vpn.text().trim().to_string();
            p.dns = match dns
                .text()
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.parse::<Ipv4Addr>().map_err(|_| format!("invalid DNS server '{s}'")))
                .collect::<Result<Vec<_>, _>>()
            {
                Ok(d) => d,
                Err(e) => return err(e),
            };
            let addr = address.text().trim().to_string();
            p.address = if addr.is_empty() {
                None
            } else {
                match addr.parse::<Ipv4Net>() {
                    Ok(a) => Some(a),
                    Err(_) => return err(format!("invalid address '{addr}', expected e.g. 10.77.0.1/24")),
                }
            };
            p.isolate_clients = isolate.is_active();
            p.max_clients = Some(max.value() as u32).filter(|n| *n > 0);
            p.iface = iface_names.get(iface.selected() as usize).cloned().unwrap_or_default();
            p.band = Band::ALL[band.selected() as usize];
            p.channel = Some(channel.value() as u32).filter(|c| *c > 0);
            p.on_conflict = ConflictPolicy::ALL[conflict.selected() as usize];
            p.yield_to_uplink = yield_row.is_active();
            let c = country.text().trim().to_ascii_uppercase();
            p.country = (!c.is_empty()).then_some(c);
            p.domain = domain.text().trim().to_ascii_lowercase();
            p.force_dns = force_dns.is_active();
            p.vpn_dns = vpn_dns.is_active();
            p.host_broadcasts = host_broadcasts.is_active();
            p.host_access = host_access.is_active();
            p.adblock = adblock.is_active();
            p.auto_off_minutes = auto_off_vals.get(auto_off.selected() as usize).copied().filter(|m| *m > 0);
            p.reservations = leases.borrow().clone();
            p.dns_records = records.borrow().clone();
            p.home_network = home_network.is_active();
            let kbit = |r: &adw::SpinRow| Some((r.value() * 1000.0).round() as u32).filter(|k| *k > 0);
            p.limit = apctl_common::SpeedLimit { down_kbit: kbit(&lim_down), up_kbit: kbit(&lim_up) };
            p.mac_allow_only = allow_only.is_active();
            p.allowed_macs = allowed.borrow().clone();
            p.blocked_macs = blocked.borrow().clone();
            if p.mac_allow_only && p.allowed_macs.is_empty() {
                return err("Add at least one allowed device, or nobody can join".into());
            }
            p.bridged = bridged.is_active();
            if let Some(n) = bridge_names.get(bridge.selected() as usize) {
                p.bridge = n.clone();
            }
            if p.bridged && p.bridge.is_empty() {
                return err("Bridged mode needs a bridge; see How to set it up".into());
            }

            if let Err(e) = p.validate() {
                if !(p.address.is_none() && e.contains("address")) {
                    return err(e);
                }
            }
            Ok(p)
        })
    };

    if !is_new {
        let export = gtk::Button::builder().label("Export…").tooltip_text("Save this profile to a JSON file").build();
        header.pack_end(&export);
        let (win, toasts, collect) = (win.clone(), toasts.clone(), collect.clone());
        export.connect_clicked(move |_| {
            let p = match collect() {
                Ok(p) => p,
                Err(e) => return toasts.add_toast(adw::Toast::new(&glib::markup_escape_text(&e))),
            };
            let (win, toasts) = (win.clone(), toasts.clone());
            glib::spawn_future_local(async move {
                if let Some(msg) = crate::io_ui::save_bundle(&win, vec![p], "Export profile").await {
                    toasts.add_toast(adw::Toast::new(&glib::markup_escape_text(&msg)));
                }
            });
        });
    }

    let ui = ui.clone();
    let w = win.clone();
    save.connect_clicked(move |btn| {
        let err = |m: String| toasts.add_toast(adw::Toast::new(&glib::markup_escape_text(&m)));
        let p = match collect() {
            Ok(p) => p,
            Err(e) => return err(e),
        };
        let Some(proxy) = ui.proxy() else { return err("hotspot service unavailable".into()) };
        let json = serde_json::to_string(&p).unwrap_or_default();
        btn.set_sensitive(false);
        let (ui, w, btn, toasts) = (ui.clone(), w.clone(), btn.clone(), toasts.clone());
        glib::spawn_future_local(async move {
            match proxy.save_profile(&json).await {
                Ok(_) => {
                    w.close();
                    ui.refresh().await;
                }
                Err(e) => {
                    btn.set_sensitive(true);
                    toasts.add_toast(adw::Toast::new(&glib::markup_escape_text(&error_text(&e))));
                }
            }
        });
    });

    win.present();
}

#[cfg(test)]
mod tests {
    #[test]
    fn slugs() {
        assert_eq!(super::slug("My Café AP!", &[]), "my-caf-ap");
        assert_eq!(super::slug("home", &["home".into()]), "home-2");
        assert_eq!(super::slug("✨", &[]), "hotspot");
    }
}

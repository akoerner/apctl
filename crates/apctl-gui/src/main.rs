mod adblock_ui;
mod devices;
mod editor;
mod io_ui;
mod metrics_ui;
mod qr_ui;
mod settings;
mod tray;
mod usage_ui;

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;
use std::time::Duration;

use adw::prelude::*;
use apctl_common::{
    error_text, freq_band, freq_to_channel, parse, Band, Client, DaemonProxy, DeviceRule, Event, ProfileSummary, RouteMode,
    SecurityStrength, SessionState, SessionStatus, Sharing, Status,
};
use futures_util::StreamExt;
use gtk::glib;

const APP_ID: &str = "org.apctl.Gui";

/// State colors shared by toggles and the tray icon: on, off, problem.
pub const COLOR_ON: (u8, u8, u8) = (0x26, 0xa2, 0x69);
pub const COLOR_OFF: (u8, u8, u8) = (0xc0, 0x1c, 0x28);
pub const COLOR_PROBLEM: (u8, u8, u8) = (0xc8, 0x88, 0x00);

#[derive(Clone, Copy)]
enum Level {
    Good,
    Warn,
    Bad,
}

/// A colored pill: green, amber or red, with an icon and a tooltip explaining it.
#[derive(Clone)]
struct Badge {
    widget: gtk::Box,
    icon: gtk::Image,
    label: gtk::Label,
}

impl Badge {
    fn new() -> Self {
        let widget = gtk::Box::builder()
            .spacing(4)
            .valign(gtk::Align::Center)
            .css_classes(["apctl-badge"])
            .build();
        let icon = gtk::Image::builder().pixel_size(12).build();
        let label = gtk::Label::new(None);
        widget.append(&icon);
        widget.append(&label);
        Self { widget, icon, label }
    }

    fn show(&self, level: Level, icon: &str, text: &str, tooltip: &str) {
        let class = match level {
            Level::Good => "good",
            Level::Warn => "warn",
            Level::Bad => "bad",
        };
        for c in ["good", "warn", "bad"] {
            self.widget.remove_css_class(c);
        }
        self.widget.add_css_class(class);
        self.icon.set_icon_name(Some(icon));
        self.label.set_label(text);
        self.widget.set_tooltip_text(Some(tooltip));
        self.widget.update_property(&[gtk::accessible::Property::Label(tooltip)]);
    }

    fn security(&self, (strength, why): (SecurityStrength, &str)) {
        let (level, icon, text) = match strength {
            SecurityStrength::Strong => (Level::Good, "security-high-symbolic", "Strong"),
            SecurityStrength::Weak => (Level::Warn, "security-medium-symbolic", "Weak"),
            SecurityStrength::None => (Level::Bad, "security-low-symbolic", "No security"),
        };
        self.show(level, icon, text, &format!("{}: {why}", strength.label()));
    }

    fn sharing(&self, (sharing, why): (Sharing, &str)) {
        let (level, icon, text) = match sharing {
            Sharing::Yes => (Level::Good, "network-wireless-symbolic", "Shares Wi-Fi"),
            Sharing::NotOnThisChannel => (Level::Warn, "dialog-warning-symbolic", "Not on this channel"),
            Sharing::ApOnly => (Level::Warn, "dialog-warning-symbolic", "AP only"),
            Sharing::NoAp => (Level::Bad, "action-unavailable-symbolic", "No AP mode"),
        };
        self.show(level, icon, text, why);
    }
}

fn install_css() {
    let hex = |c: (u8, u8, u8)| format!("#{:02x}{:02x}{:02x}", c.0, c.1, c.2);
    let css = format!(
        "switch:checked {{ background-color: {on}; }}
         switch.apctl-state:checked, row.apctl-state switch:checked {{ background-color: {on}; }}
         switch.apctl-state:not(:checked), row.apctl-state switch:not(:checked) {{ background-color: {off}; }}
         switch.apctl-state.apctl-problem, row.apctl-state.apctl-problem switch {{ background-color: {problem}; }}
         .apctl-badge {{ border-radius: 999px; padding: 2px 8px; font-weight: bold; font-size: smaller; }}
         .apctl-badge.good {{ background-color: {on}; color: white; }}
         .apctl-badge.warn {{ background-color: {problem}; color: #1d1d1d; }}
         .apctl-badge.bad {{ background-color: {off}; color: white; }}",
        on = hex(COLOR_ON),
        off = hex(COLOR_OFF),
        problem = hex(COLOR_PROBLEM),
    );
    let provider = gtk::CssProvider::new();
    provider.load_from_data(&css);
    if let Some(display) = gtk::gdk::Display::default() {
        gtk::style_context_add_provider_for_display(&display, &provider, gtk::STYLE_PROVIDER_PRIORITY_APPLICATION);
    }
}

pub enum TrayUpdate {
    Status(Option<Status>),
    WindowVisible(bool),
    Notifications(bool),
    Autostart(bool),
}

pub enum Cmd {
    Start(String),
    Stop(String),
    SetRoute(String, RouteMode),
    SetHostInternet(bool),
    SetAdblock(String, bool),
    SetHostAdblock(bool),
    StopAll,
    ShowQr(String),
    WpsPushButton(String),
    WpsPin(String, String),
    WpsCancel(String),
    ShowWindow,
    HideWindow,
    OpenStats,
    OpenAdblock,
    OpenUsage,
    OpenPreferences,
    SetNotifications(bool),
    SetAutostart(bool),
    SetDevice(String, DeviceRule),
    /// Profile, MAC, and "blocked", "allowed" or "none".
    SetMacAccess(String, String, String),
    /// The panel's StatusNotifier watcher appeared (true) or went away (false).
    TrayHost(bool),
    Quit,
}

struct ProfileRow {
    expander: adw::ExpanderRow,
    switch: gtk::Switch,
    security: Badge,
    route: adw::ComboRow,
    adblock: adw::SwitchRow,
    uplink: adw::ActionRow,
    network: adw::ActionRow,
    connect: adw::ActionRow,
    wps_btn: gtk::MenuButton,
    settings: adw::ActionRow,
    client_rows: RefCell<Vec<adw::ActionRow>>,
    clients_key: RefCell<Vec<String>>,
    /// Profile and device settings the client rows' menus were built for.
    clients_ctx: RefCell<String>,
}

pub struct Ui {
    pub app: adw::Application,
    pub settings: RefCell<settings::GuiSettings>,
    pub window: adw::ApplicationWindow,
    toasts: adw::ToastOverlay,
    stack: gtk::Stack,
    unavailable: adw::StatusPage,
    banner: adw::Banner,
    host_row: adw::SwitchRow,
    host_adblock: adw::SwitchRow,
    group: adw::PreferencesGroup,
    empty_row: adw::ActionRow,
    rows: RefCell<BTreeMap<String, ProfileRow>>,
    order: RefCell<Vec<String>>,
    pub status: RefCell<Option<Status>>,
    proxy: RefCell<Option<DaemonProxy<'static>>>,
    updating: Cell<bool>,
    /// Tray updates go through a worker thread so a slow tray host never blocks the UI.
    tray: RefCell<Option<std::sync::mpsc::Sender<TrayUpdate>>>,
    tray_host: Cell<bool>,
    cmd_tx: async_channel::Sender<Cmd>,
}

fn fmt_freq(freq: u32) -> String {
    let band = match freq_band(freq) {
        Some(Band::G5) => "5 GHz",
        Some(_) => "2.4 GHz",
        None => "6 GHz",
    };
    format!("channel {} ({band})", freq_to_channel(freq).unwrap_or(0))
}

fn client_subtitle(c: &Client) -> String {
    let mut sub = vec![c.ip.map(|i| i.to_string()).unwrap_or_else(|| "no address".into()), c.mac.clone()];
    if let Some(secs) = c.connected_secs {
        sub.push(format!("connected {}", fmt_duration(secs)));
    }
    sub.push(format!("↓{} ↑{}", usage_ui::fmt_bytes(c.down_bytes), usage_ui::fmt_bytes(c.up_bytes)));
    if let Some(r) = &c.rule {
        sub.extend(devices::rule_notes(r));
    }
    match c.name_source.as_deref() {
        Some("mdns") => sub.push("name via mDNS".into()),
        Some("dhcp") => sub.push("name via DHCP".into()),
        Some(_) => {}
        None => sub.push("device sent no name".into()),
    }
    if apctl_common::is_random_mac(&c.mac) {
        sub.push("randomized MAC".into());
    }
    sub.join(" · ")
}

fn fmt_duration(secs: u64) -> String {
    match secs {
        s if s < 60 => format!("{s}s"),
        s if s < 3600 => format!("{}m", s / 60),
        s => format!("{}h {}m", s / 3600, (s % 3600) / 60),
    }
}

fn route_short(r: RouteMode) -> &'static str {
    match r {
        RouteMode::Local => "no internet",
        RouteMode::Uplink => "direct",
        RouteMode::Vpn => "via VPN",
    }
}

fn subtitle(p: &ProfileSummary, s: Option<&SessionStatus>) -> String {
    let Some(s) = s else {
        let mut t = format!("Off · {}", route_short(p.route));
        if let Some(n) = &p.note {
            t = format!("Off · {n}");
        }
        return glib::markup_escape_text(&t).to_string();
    };
    let mut parts = Vec::new();
    match s.state {
        SessionState::Running => {
            parts.push("On".to_string());
            if let Some(f) = s.freq {
                parts.push(format!("ch {}", freq_to_channel(f).unwrap_or(0)));
            }
            parts.push(match s.clients.len() {
                1 => "1 client".into(),
                n => format!("{n} clients"),
            });
            if let Some(d) = &s.dns_problem {
                parts.push(format!("DNS problem: {d}"));
            } else if s.route == RouteMode::Vpn && !s.vpn_up {
                parts.push(format!("{} down, clients offline", s.vpn_iface));
            } else {
                parts.push(route_short(s.route).into());
            }
            if s.adblock {
                parts.push("ad blocking".into());
            }
            if let Some(secs) = s.auto_off_in.filter(|_| s.clients.is_empty()) {
                parts.push(format!("off in {}", fmt_duration(secs)));
            }
        }
        other => {
            let label = match other {
                SessionState::Starting => "Starting",
                SessionState::Yielding => "Paused",
                SessionState::Waiting => "Waiting",
                _ => "Error",
            };
            parts.push(match &s.message {
                Some(m) => format!("{label}: {m}"),
                None => label.into(),
            });
        }
    }
    glib::markup_escape_text(&parts.join(" · ")).to_string()
}

impl Ui {
    fn new(app: &adw::Application, cmd_tx: async_channel::Sender<Cmd>) -> Rc<Self> {
        let window = adw::ApplicationWindow::builder().application(app).title("Hotspot").default_width(480).default_height(700).build();

        let header = adw::HeaderBar::new();
        let add_btn = gtk::Button::from_icon_name("list-add-symbolic");
        add_btn.set_tooltip_text(Some("New hotspot"));
        header.pack_start(&add_btn);
        let menu = gtk::gio::Menu::new();
        menu.append(Some("Ad blocking…"), Some("app.adblock"));
        menu.append(Some("Statistics…"), Some("app.stats"));
        menu.append(Some("Data usage…"), Some("app.usage"));
        menu.append(Some("Preferences…"), Some("app.preferences"));
        menu.append(Some("Import profiles…"), Some("app.import"));
        menu.append(Some("Export profiles…"), Some("app.export"));
        menu.append(Some("Turn all off"), Some("app.stop-all"));
        menu.append(Some("Quit"), Some("app.quit"));
        let menu_btn = gtk::MenuButton::builder().icon_name("open-menu-symbolic").menu_model(&menu).build();
        header.pack_end(&menu_btn);

        let banner = adw::Banner::new("");
        let host_row = adw::SwitchRow::builder()
            .title("Internet for this computer")
            .subtitle("When off, only VPN handshakes and hotspot traffic leave this machine")
            .build();
        let host_adblock = adw::SwitchRow::builder().title("Block ads on this computer").css_classes(["apctl-state"]).build();
        host_row.add_css_class("apctl-state");
        let host_group = adw::PreferencesGroup::builder().title("This computer").build();
        host_group.add(&host_row);
        host_group.add(&host_adblock);

        let group = adw::PreferencesGroup::builder().title("Hotspots").build();
        let empty_row = adw::ActionRow::builder().title("No hotspots yet").subtitle("Create one with the + button").build();
        group.add(&empty_row);

        let page = adw::PreferencesPage::new();
        page.add(&host_group);
        page.add(&group);

        let unavailable = adw::StatusPage::builder()
            .icon_name("network-wireless-offline-symbolic")
            .title("Hotspot service unavailable")
            .description("Start it with <tt>sudo systemctl enable --now apctld</tt>")
            .build();

        let stack = gtk::Stack::new();
        stack.add_named(&page, Some("main"));
        stack.add_named(&unavailable, Some("unavailable"));
        stack.set_visible_child_name("unavailable");

        let toasts = adw::ToastOverlay::new();
        toasts.set_child(Some(&stack));
        let view = adw::ToolbarView::new();
        view.add_top_bar(&header);
        view.add_top_bar(&banner);
        view.set_content(Some(&toasts));
        window.set_content(Some(&view));

        let ui = Rc::new(Ui {
            app: app.clone(),
            settings: RefCell::new(settings::GuiSettings::load()),
            window,
            toasts,
            stack,
            unavailable,
            banner,
            host_row,
            host_adblock,
            group,
            empty_row,
            rows: RefCell::new(BTreeMap::new()),
            order: RefCell::new(Vec::new()),
            status: RefCell::new(None),
            proxy: RefCell::new(None),
            updating: Cell::new(false),
            tray: RefCell::new(None),
            tray_host: Cell::new(false),
            cmd_tx,
        });

        let u = ui.clone();
        ui.host_row.connect_active_notify(move |r| {
            if !u.updating.get() {
                u.send(Cmd::SetHostInternet(r.is_active()));
            }
        });
        let u = ui.clone();
        ui.host_adblock.connect_active_notify(move |r| {
            if !u.updating.get() {
                u.send(Cmd::SetHostAdblock(r.is_active()));
            }
        });
        let u = ui.clone();
        add_btn.connect_clicked(move |_| editor::open_new(&u));
        ui
    }

    pub fn send(&self, c: Cmd) {
        let _ = self.cmd_tx.try_send(c);
    }

    pub fn toast(&self, msg: &str) {
        let t = adw::Toast::new(&glib::markup_escape_text(msg));
        t.set_timeout(6);
        self.toasts.add_toast(t);
    }

    pub fn proxy(&self) -> Option<DaemonProxy<'static>> {
        self.proxy.borrow().clone()
    }

    async fn connect(self: &Rc<Self>) -> Result<DaemonProxy<'static>, String> {
        if let Some(p) = self.proxy() {
            return Ok(p);
        }
        let conn = zbus::Connection::system().await.map_err(|e| e.to_string())?;
        let p = DaemonProxy::new(&conn).await.map_err(|e| error_text(&e))?;
        *self.proxy.borrow_mut() = Some(p.clone());
        let u = self.clone();
        let sp = p.clone();
        glib::spawn_future_local(async move {
            if let Ok(mut signals) = sp.receive_status_changed().await {
                while signals.next().await.is_some() {
                    u.refresh().await;
                }
            }
        });
        let (u, sp) = (self.clone(), p.clone());
        glib::spawn_future_local(async move {
            if let Ok(mut events) = sp.receive_hotspot_event().await {
                while let Some(sig) = events.next().await {
                    let Ok(args) = sig.args() else { continue };
                    let Ok(e) = parse::<Event>(args.event_json()) else { continue };
                    if u.settings.borrow().wants(e.kind) {
                        settings::notify(&u.app, &e);
                    }
                }
            }
        });
        Ok(p)
    }

    pub async fn refresh(self: &Rc<Self>) {
        let res = match self.connect().await {
            Ok(p) => p.status().await.map_err(|e| error_text(&e)).and_then(|s| parse::<Status>(&s)),
            Err(e) => Err(e),
        };
        match res {
            Ok(st) => self.apply(st),
            Err(e) => {
                *self.status.borrow_mut() = None;
                self.unavailable.set_description(Some(&format!(
                    "{}\n\nStart it with <tt>sudo systemctl enable --now apctld</tt>",
                    glib::markup_escape_text(&e)
                )));
                self.stack.set_visible_child_name("unavailable");
                self.update_tray();
            }
        }
    }

    pub async fn run(self: &Rc<Self>, cmd: Cmd) {
        let Ok(p) = self.connect().await else {
            self.toast("Hotspot service unavailable");
            return;
        };
        let r = match &cmd {
            Cmd::Start(n) => p.start(n).await,
            Cmd::Stop(n) => p.stop(n).await,
            Cmd::SetRoute(n, m) => p.set_route(n, m.as_str()).await,
            Cmd::SetHostInternet(on) => p.set_host_internet(*on).await,
            Cmd::SetAdblock(n, on) => p.set_profile_adblock(n, *on).await,
            Cmd::SetHostAdblock(on) => p.set_host_adblock(*on).await,
            Cmd::StopAll => p.stop_all().await,
            Cmd::WpsPushButton(n) => p.wps_push_button(n).await,
            Cmd::WpsPin(n, pin) => p.wps_pin(n, pin).await,
            Cmd::WpsCancel(n) => p.wps_cancel(n).await,
            Cmd::SetDevice(n, r) => match serde_json::to_string(r) {
                Ok(j) => p.set_device(n, &j).await,
                Err(e) => Err(zbus::Error::Failure(e.to_string())),
            },
            Cmd::SetMacAccess(n, mac, list) => {
                let r = p.set_mac_access(n, mac, list).await;
                if r.is_ok() {
                    self.toast(&match list.as_str() {
                        "blocked" => format!("{mac} is blocked from this hotspot"),
                        "allowed" => format!("{mac} may join this hotspot"),
                        _ => format!("{mac} is no longer blocked"),
                    });
                }
                r
            }
            Cmd::ShowQr(_) => Ok(()),
            Cmd::ShowWindow
            | Cmd::HideWindow
            | Cmd::OpenStats
            | Cmd::OpenAdblock
            | Cmd::OpenUsage
            | Cmd::OpenPreferences
            | Cmd::SetNotifications(_)
            | Cmd::SetAutostart(_)
            | Cmd::TrayHost(_)
            | Cmd::Quit => Ok(()),
        };
        if let Err(e) = r {
            self.toast(&error_text(&e));
        }
        self.refresh().await;
    }

    fn apply(self: &Rc<Self>, st: Status) {
        self.updating.set(true);
        self.stack.set_visible_child_name("main");
        self.banner.set_title(&glib::markup_escape_text(&st.warnings.join("\n")));
        self.banner.set_revealed(!st.warnings.is_empty());
        self.host_row.set_active(st.host_internet);
        self.host_adblock.set_active(st.host_dns.enabled);
        let hd = &st.host_dns;
        let sub = match (hd.enabled, &hd.problem, hd.active) {
            (false, _, _) => "Uses the same block lists as the hotspots".to_string(),
            (true, Some(p), _) => format!("Not active: {p}"),
            (true, None, true) => format!("Active via {}", hd.method.as_deref().unwrap_or("?")),
            (true, None, false) => "Starting…".into(),
        };
        self.host_adblock.set_subtitle(&glib::markup_escape_text(&sub));
        if hd.enabled && (hd.problem.is_some() || !hd.active) {
            self.host_adblock.add_css_class("apctl-problem");
        } else {
            self.host_adblock.remove_css_class("apctl-problem");
        }

        let names: Vec<String> = st.profiles.iter().map(|p| p.name.clone()).collect();
        if *self.order.borrow() != names {
            for (_, r) in std::mem::take(&mut *self.rows.borrow_mut()) {
                self.group.remove(&r.expander);
            }
            for p in &st.profiles {
                let row = self.build_row(p);
                self.group.add(&row.expander);
                self.rows.borrow_mut().insert(p.name.clone(), row);
            }
            *self.order.borrow_mut() = names;
        }
        self.empty_row.set_visible(st.profiles.is_empty());
        for p in &st.profiles {
            if let Some(row) = self.rows.borrow().get(&p.name) {
                self.update_row(row, p, st.session(&p.name));
            }
        }
        *self.status.borrow_mut() = Some(st);
        self.updating.set(false);
        self.update_tray();
    }

    fn build_row(self: &Rc<Self>, p: &ProfileSummary) -> ProfileRow {
        let expander = adw::ExpanderRow::builder().title(glib::markup_escape_text(&p.ssid)).build();
        let switch = gtk::Switch::builder().valign(gtk::Align::Center).css_classes(["apctl-state"]).build();
        let security = Badge::new();
        expander.add_suffix(&switch);
        expander.add_suffix(&security.widget);

        let labels: Vec<&str> = RouteMode::ALL.iter().map(|m| m.label()).collect();
        let route = adw::ComboRow::builder().title("Internet for clients").model(&gtk::StringList::new(&labels)).build();
        let adblock = adw::SwitchRow::builder().title("Block ads and trackers").css_classes(["apctl-state"]).build();
        let uplink = adw::ActionRow::builder().title("Uplink").subtitle_selectable(true).build();
        let network = adw::ActionRow::builder().title("Network").subtitle_selectable(true).build();
        let copy_gw = gtk::Button::builder()
            .icon_name("edit-copy-symbolic")
            .tooltip_text("Copy gateway address")
            .valign(gtk::Align::Center)
            .css_classes(["flat"])
            .build();
        network.add_suffix(&copy_gw);
        let (u, name) = (self.clone(), p.name.clone());
        copy_gw.connect_clicked(move |b| {
            let addr = u.status.borrow().as_ref().and_then(|st| st.session(&name).map(|s| s.address.addr().to_string()));
            if let Some(a) = addr {
                metrics_ui::copy_to_clipboard(b, &a);
                u.toast(&format!("Copied {a}"));
            }
        });
        let connect = adw::ActionRow::builder().title("Connect a device").build();
        let qr_btn = gtk::Button::builder().label("QR code").valign(gtk::Align::Center).build();
        let (u, name) = (self.clone(), p.name.clone());
        qr_btn.connect_clicked(move |_| qr_ui::open(&u, &name));
        let wps_box = gtk::Box::builder().orientation(gtk::Orientation::Vertical).spacing(4).build();
        let wps_btn = gtk::MenuButton::builder().label("WPS").valign(gtk::Align::Center).visible(false).build();
        let pop = gtk::Popover::builder().child(&wps_box).build();
        wps_btn.set_popover(Some(&pop));
        let entries: [(&str, u8); 3] = [("Push button (2 minutes)", 0), ("Enter the device's PIN…", 1), ("Cancel WPS", 2)];
        for (label, kind) in entries {
            let b = gtk::Button::builder().label(label).css_classes(["flat"]).build();
            let (u, name, pop) = (self.clone(), p.name.clone(), pop.clone());
            b.connect_clicked(move |_| {
                pop.popdown();
                match kind {
                    0 => u.send(Cmd::WpsPushButton(name.clone())),
                    1 => editor::ask_wps_pin(&u, &name),
                    _ => u.send(Cmd::WpsCancel(name.clone())),
                }
            });
            wps_box.append(&b);
        }
        connect.add_suffix(&qr_btn);
        connect.add_suffix(&wps_btn);
        let settings = adw::ActionRow::builder().title("Profile").build();
        let edit = gtk::Button::builder().label("Edit…").valign(gtk::Align::Center).build();
        let delete = gtk::Button::builder().icon_name("user-trash-symbolic").valign(gtk::Align::Center).tooltip_text("Delete").build();
        delete.add_css_class("flat");
        let export = gtk::Button::builder().label("Export…").valign(gtk::Align::Center).tooltip_text("Save this profile to a JSON file").build();
        settings.add_suffix(&edit);
        settings.add_suffix(&export);
        settings.add_suffix(&delete);
        for r in [&route.clone().upcast::<gtk::Widget>(), adblock.upcast_ref(), uplink.upcast_ref(), network.upcast_ref(), connect.upcast_ref(), settings.upcast_ref()] {
            expander.add_row(r);
        }

        let name = p.name.clone();
        let u = self.clone();
        switch.connect_active_notify(move |s| {
            if !u.updating.get() {
                u.send(if s.is_active() { Cmd::Start(name.clone()) } else { Cmd::Stop(name.clone()) });
            }
        });
        let name = p.name.clone();
        let u = self.clone();
        route.connect_selected_notify(move |c| {
            if !u.updating.get() {
                if let Some(m) = RouteMode::ALL.get(c.selected() as usize) {
                    u.send(Cmd::SetRoute(name.clone(), *m));
                }
            }
        });
        let name = p.name.clone();
        let u = self.clone();
        adblock.connect_active_notify(move |r| {
            if !u.updating.get() {
                u.send(Cmd::SetAdblock(name.clone(), r.is_active()));
            }
        });
        let name = p.name.clone();
        let u = self.clone();
        edit.connect_clicked(move |_| editor::open_existing(&u, &name));
        let name = p.name.clone();
        let ssid = p.ssid.clone();
        let u = self.clone();
        delete.connect_clicked(move |_| u.confirm_delete(&name, &ssid));
        let (u, name) = (self.clone(), p.name.clone());
        export.connect_clicked(move |_| io_ui::export_one(&u, &name));

        ProfileRow {
            expander,
            switch,
            security,
            route,
            adblock,
            uplink,
            network,
            connect,
            wps_btn,
            settings,
            client_rows: RefCell::new(Vec::new()),
            clients_key: RefCell::new(Vec::new()),
            clients_ctx: RefCell::new(String::new()),
        }
    }

    fn update_row(self: &Rc<Self>, row: &ProfileRow, p: &ProfileSummary, s: Option<&SessionStatus>) {
        row.expander.set_title(&glib::markup_escape_text(&p.ssid));
        row.expander.set_subtitle(&subtitle(p, s));
        row.security.security(p.strength());
        row.switch.set_active(s.is_some());
        let problem = s.is_some_and(|s| matches!(s.state, SessionState::Error | SessionState::Waiting) || s.dns_problem.is_some());
        if problem {
            row.switch.add_css_class("apctl-problem");
        } else {
            row.switch.remove_css_class("apctl-problem");
        }
        let route = s.map_or(p.route, |s| s.route);
        row.route.set_selected(RouteMode::ALL.iter().position(|m| *m == route).unwrap_or(0) as u32);
        let vpn_note = match s {
            Some(s) if s.route == RouteMode::Vpn => {
                let name = match &s.vpn_provider {
                    Some(p) => format!("{} ({p})", s.vpn_iface),
                    None => s.vpn_iface.clone(),
                };
                let mut t = match (&s.vpn_dns, s.vpn_up) {
                    (Some(d), true) => format!("{name} is up · DNS {d}"),
                    (None, true) => format!("{name} is up"),
                    (_, false) => format!("{name} is not connected, clients are offline"),
                };
                if let Some(n) = s.vpn_note.as_ref().filter(|_| s.vpn_up) {
                    t.push_str(&format!("\n{n}"));
                }
                t
            }
            _ => String::new(),
        };
        let bridged = s.is_some_and(|s| s.bridged);
        let vpn_note = if bridged { "Handled by the bridged network's router".to_string() } else { vpn_note };
        row.route.set_subtitle(&glib::markup_escape_text(&vpn_note));
        row.route.set_sensitive(!bridged);
        row.adblock.set_active(p.adblock);
        row.adblock.set_sensitive(!bridged);
        row.adblock.set_subtitle(if bridged { "Not available in bridged mode" } else { "" });

        let uplink = match s {
            None => format!("{} (hotspot off)", p.iface),
            Some(s) => match &s.uplink {
                Some(l) => format!("{} → {} · {}", l.iface, l.ssid.as_deref().unwrap_or("?"), fmt_freq(l.freq)),
                None => format!("{}: Wi-Fi not connected", p.iface),
            },
        };
        row.uplink.set_subtitle(&glib::markup_escape_text(&uplink));
        row.uplink.set_visible(s.is_some());
        let network = s.map_or(String::new(), |s| {
            let today = format!(" · today ↓{} ↑{}", usage_ui::fmt_bytes(s.down_today), usage_ui::fmt_bytes(s.up_today));
            if s.bridged {
                return format!("bridged on {}{}{today}", s.ap_iface, s.freq.map(|f| format!(" · {}", fmt_freq(f))).unwrap_or_default());
            }
            format!(
                "{} on {} · names under .{}{}{today}",
                s.address,
                s.ap_iface,
                s.domain,
                s.freq.map(|f| format!(" · {}", fmt_freq(f))).unwrap_or_default()
            )
        });
        row.network.set_subtitle(&glib::markup_escape_text(&network));
        row.network.set_visible(s.is_some());
        let running = s.is_some_and(|s| s.state == SessionState::Running);
        row.wps_btn.set_visible(running && s.is_some_and(|s| s.wps_enabled));
        let connect_sub = match s.and_then(|s| s.wps_state.as_deref()) {
            Some("waiting") => "WPS active: press WPS on the device (2 minutes)".to_string(),
            Some(st) => format!("WPS {st}"),
            None if running => "Scan the QR code, or use WPS if enabled".into(),
            None => "Scan the QR code to join once the hotspot is on".into(),
        };
        row.connect.set_subtitle(&connect_sub);

        let clients = s.map(|s| s.clients.clone()).unwrap_or_default();
        let key: Vec<String> = clients
            .iter()
            .map(|c| format!("{}|{:?}|{:?}|{}|{:?}|{}", c.mac, c.ip, c.hostname, c.reserved, c.rule, c.new_device))
            .collect();
        let ctx = s.map_or(String::new(), |s| format!("{}|{}", s.route, s.bridged));
        if *row.clients_key.borrow() == key && *row.clients_ctx.borrow() == ctx {
            for (r, c) in row.client_rows.borrow().iter().zip(&clients) {
                r.set_subtitle(&glib::markup_escape_text(&client_subtitle(c)));
            }
            return;
        }
        for r in row.client_rows.borrow_mut().drain(..) {
            row.expander.remove(&r);
        }
        row.expander.remove(&row.settings);
        for c in &clients {
            let domain = s.map(|s| s.domain.clone()).unwrap_or_default();
            let bridged = s.is_some_and(|s| s.bridged);
            let title = match &c.hostname {
                Some(h) if !bridged => format!("{h}.{domain}"),
                Some(h) => h.clone(),
                None => c.mac.clone(),
            };
            let r = adw::ActionRow::builder()
                .title(glib::markup_escape_text(&title))
                .subtitle(glib::markup_escape_text(&client_subtitle(c)))
                .title_selectable(true)
                .subtitle_selectable(true)
                .build();
            let paused = c.rule.as_ref().is_some_and(|x| x.paused(apctl_common::now_unix()));
            r.add_prefix(&gtk::Image::from_icon_name(if paused { "media-playback-pause-symbolic" } else { "computer-symbolic" }));
            if c.new_device {
                r.add_suffix(&gtk::Label::builder().label("new").css_classes(["accent", "caption-heading"]).build());
            }
            if c.reserved {
                r.add_suffix(&gtk::Label::builder().label("reserved").css_classes(["dim-label", "caption"]).build());
            }
            let copy_mac = gtk::Button::builder()
                .icon_name("edit-copy-symbolic")
                .tooltip_text("Copy MAC address")
                .valign(gtk::Align::Center)
                .css_classes(["flat"])
                .build();
            let (u, mac) = (self.clone(), c.mac.clone());
            copy_mac.connect_clicked(move |b| {
                metrics_ui::copy_to_clipboard(b, &mac);
                u.toast(&format!("Copied {mac}"));
            });
            if let Some(ip) = c.ip {
                let copy = gtk::Button::builder()
                    .icon_name("edit-copy-symbolic")
                    .tooltip_text("Copy IP address")
                    .valign(gtk::Align::Center)
                    .css_classes(["flat"])
                    .build();
                let u = self.clone();
                copy.connect_clicked(move |b| {
                    metrics_ui::copy_to_clipboard(b, &ip.to_string());
                    u.toast(&format!("Copied {ip}"));
                });
                r.add_suffix(&copy);
                r.add_suffix(&copy_mac);
                let reserve = gtk::Button::builder()
                    .icon_name("view-pin-symbolic")
                    .tooltip_text(if c.reserved { "Change the reserved address or name" } else { "Reserve an address for this device" })
                    .valign(gtk::Align::Center)
                    .css_classes(["flat"])
                    .build();
                let (u, name, client) = (self.clone(), p.name.clone(), c.clone());
                reserve.connect_clicked(move |_| editor::reserve_client(&u, &name, &client));
                reserve.set_visible(!bridged);
                r.add_suffix(&reserve);
            } else {
                r.add_suffix(&copy_mac);
            }
            let route = s.map_or(p.route, |s| s.route);
            r.add_suffix(&devices::menu_button(self, &p.name, c, route, bridged));
            row.expander.add_row(&r);
            row.client_rows.borrow_mut().push(r);
        }
        row.expander.add_row(&row.settings);
        *row.clients_key.borrow_mut() = key;
        *row.clients_ctx.borrow_mut() = ctx;
    }

    fn confirm_delete(self: &Rc<Self>, name: &str, ssid: &str) {
        let dialog = adw::MessageDialog::new(Some(&self.window), Some("Delete hotspot?"), Some(&format!("“{ssid}” will be stopped and removed.")));
        dialog.add_responses(&[("cancel", "Cancel"), ("delete", "Delete")]);
        dialog.set_response_appearance("delete", adw::ResponseAppearance::Destructive);
        dialog.set_default_response(Some("cancel"));
        let u = self.clone();
        let name = name.to_string();
        dialog.connect_response(None, move |_, resp| {
            if resp != "delete" {
                return;
            }
            let u = u.clone();
            let name = name.clone();
            glib::spawn_future_local(async move {
                if let Some(p) = u.proxy() {
                    if let Err(e) = p.delete_profile(&name).await {
                        u.toast(&error_text(&e));
                    }
                }
                u.refresh().await;
            });
        });
        dialog.present();
    }

    pub fn update_tray(&self) {
        if let Some(tx) = self.tray.borrow().as_ref() {
            let _ = tx.send(TrayUpdate::Status(self.status.borrow().clone()));
            let _ = tx.send(TrayUpdate::Notifications(self.settings.borrow().notifications));
            let _ = tx.send(TrayUpdate::Autostart(settings::autostart::enabled()));
        }
    }

    fn tray_window_visible(&self, v: bool) {
        if let Some(tx) = self.tray.borrow().as_ref() {
            let _ = tx.send(TrayUpdate::WindowVisible(v));
        }
    }

    fn hide(&self) {
        self.window.set_visible(false);
        self.tray_window_visible(false);
    }

    fn show(&self) {
        self.tray_window_visible(true);
        self.window.set_visible(true);
        self.window.present();
    }
}

/// A StatusNotifier host (panel tray) is present on the session bus.
fn tray_host_present() -> bool {
    let Ok(conn) = gtk::gio::bus_get_sync(gtk::gio::BusType::Session, gtk::gio::Cancellable::NONE) else { return false };
    conn.call_sync(
        Some("org.freedesktop.DBus"),
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
        "NameHasOwner",
        Some(&("org.kde.StatusNotifierWatcher",).to_variant()),
        Some(glib::VariantTy::new("(b)").expect("valid type")),
        gtk::gio::DBusCallFlags::NONE,
        1000,
        gtk::gio::Cancellable::NONE,
    )
    .ok()
    .and_then(|v| v.get::<(bool,)>())
    .is_some_and(|(b,)| b)
}

/// Started from a terminal: relaunch detached so the shell gets its prompt back.
fn detach_from_terminal() {
    use std::io::IsTerminal;
    use std::os::unix::process::CommandExt;
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--foreground") || std::env::var_os("APCTL_GUI_DETACHED").is_some() || !std::io::stdin().is_terminal() {
        return;
    }
    let Ok(exe) = std::env::current_exe() else { return };
    let mut cmd = std::process::Command::new(exe);
    cmd.args(&args[1..])
        .env("APCTL_GUI_DETACHED", "1")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    if cmd.spawn().is_ok() {
        std::process::exit(0);
    }
}

fn spawn_tray(tx: async_channel::Sender<Cmd>) -> Option<std::sync::mpsc::Sender<TrayUpdate>> {
    use ksni::blocking::TrayMethods;
    let tray = tray::Tray { status: None, window_visible: true, notifications: true, autostart: settings::autostart::enabled(), tx };
    let handle = match tray.assume_sni_available(true).spawn() {
        Ok(h) => h,
        Err(e) => {
            eprintln!("apctl-gui: tray icon unavailable: {e}");
            return None;
        }
    };
    let (utx, urx) = std::sync::mpsc::channel::<TrayUpdate>();
    std::thread::spawn(move || {
        while let Ok(u) = urx.recv() {
            handle.update(move |t| match u {
                TrayUpdate::Status(s) => t.status = s,
                TrayUpdate::WindowVisible(v) => t.window_visible = v,
                TrayUpdate::Notifications(v) => t.notifications = v,
                TrayUpdate::Autostart(v) => t.autostart = v,
            });
        }
    });
    Some(utx)
}

fn main() -> glib::ExitCode {
    detach_from_terminal();
    let hidden = std::env::args().any(|a| a == "--hidden");
    let app = adw::Application::builder().application_id(APP_ID).build();
    let ui_cell: Rc<RefCell<Option<Rc<Ui>>>> = Rc::new(RefCell::new(None));

    let cell = ui_cell.clone();
    app.connect_activate(move |app| {
        if let Some(ui) = cell.borrow().as_ref() {
            ui.show();
            return;
        }
        install_css();
        let (tx, rx) = async_channel::unbounded::<Cmd>();
        let ui = Ui::new(app, tx.clone());
        *cell.borrow_mut() = Some(ui.clone());

        // The tray is registered even without a host yet, since panels can start later;
        // closing the window only hides to the tray while a host is actually there.
        *ui.tray.borrow_mut() = spawn_tray(tx.clone());
        std::mem::forget(app.hold());
        let has_host = tray_host_present();
        ui.tray_host.set(has_host);
        if !has_host {
            // Panels often start after autostarted apps; only warn if none shows up.
            let u = ui.clone();
            glib::spawn_future_local(async move {
                glib::timeout_future(Duration::from_secs(5)).await;
                if !u.tray_host.get() && !tray_host_present() {
                    u.show();
                    u.toast("No system tray found: closing the window quits. Add a Status Notifier tray to your panel (LXQt: Status Notifier widget; GNOME: AppIndicator extension; i3: snixembed).");
                } else {
                    u.tray_host.set(true);
                }
            });
        }
        let (u, a) = (ui.clone(), app.clone());
        ui.window.connect_close_request(move |_| {
            if u.tray.borrow().is_some() && (u.tray_host.get() || tray_host_present()) {
                u.hide();
            } else {
                a.quit();
            }
            glib::Propagation::Stop
        });

        let quit = gtk::gio::SimpleAction::new("quit", None);
        let a = app.clone();
        quit.connect_activate(move |_, _| a.quit());
        app.add_action(&quit);
        app.set_accels_for_action("app.quit", &["<Ctrl>q"]);
        let stop_all = gtk::gio::SimpleAction::new("stop-all", None);
        let u = ui.clone();
        stop_all.connect_activate(move |_, _| {
            let u = u.clone();
            glib::spawn_future_local(async move {
                if let Some(p) = u.proxy() {
                    if let Err(e) = p.stop_all().await {
                        u.toast(&error_text(&e));
                    }
                }
                u.refresh().await;
            });
        });
        app.add_action(&stop_all);
        for (name, f) in [("import", io_ui::import as fn(&Rc<Ui>)), ("export", io_ui::export)] {
            let action = gtk::gio::SimpleAction::new(name, None);
            let u = ui.clone();
            action.connect_activate(move |_, _| f(&u));
            app.add_action(&action);
        }
        let stats = gtk::gio::SimpleAction::new("stats", None);
        let u = ui.clone();
        stats.connect_activate(move |_, _| metrics_ui::open(&u));
        app.add_action(&stats);
        let adblock = gtk::gio::SimpleAction::new("adblock", None);
        let u = ui.clone();
        adblock.connect_activate(move |_, _| adblock_ui::open(&u));
        app.add_action(&adblock);
        let usage = gtk::gio::SimpleAction::new("usage", None);
        let u = ui.clone();
        usage.connect_activate(move |_, _| usage_ui::open(&u));
        app.add_action(&usage);
        let preferences = gtk::gio::SimpleAction::new("preferences", None);
        let u = ui.clone();
        preferences.connect_activate(move |_, _| settings::open(&u));
        app.add_action(&preferences);
        app.set_accels_for_action("app.preferences", &["<Control>comma"]);
        let show = gtk::gio::SimpleAction::new("show-window", None);
        let u = ui.clone();
        show.connect_activate(move |_, _| u.show());
        app.add_action(&show);
        // Buttons on device notifications carry "profile<TAB>mac".
        for (name, list) in [("block-device", "blocked"), ("allow-device", "allowed")] {
            let action = gtk::gio::SimpleAction::new(name, Some(glib::VariantTy::STRING));
            let u = ui.clone();
            action.connect_activate(move |_, v| {
                let Some(arg) = v.and_then(|v| v.get::<String>()) else { return };
                if let Some((profile, mac)) = arg.split_once('\t') {
                    u.send(Cmd::SetMacAccess(profile.into(), mac.into(), list.into()));
                }
            });
            app.add_action(&action);
        }

        let u = ui.clone();
        glib::spawn_future_local(async move {
            while let Ok(cmd) = rx.recv().await {
                match cmd {
                    Cmd::ShowWindow => u.show(),
                    Cmd::TrayHost(present) => {
                        u.tray_host.set(present);
                        if !present && !u.window.is_visible() {
                            u.show();
                        }
                    }
                    Cmd::HideWindow => u.hide(),
                    Cmd::ShowQr(name) => {
                        u.show();
                        qr_ui::open(&u, &name);
                    }
                    Cmd::OpenStats => {
                        u.show();
                        metrics_ui::open(&u);
                    }
                    Cmd::OpenAdblock => {
                        u.show();
                        adblock_ui::open(&u);
                    }
                    Cmd::OpenUsage => {
                        u.show();
                        usage_ui::open(&u);
                    }
                    Cmd::OpenPreferences => {
                        u.show();
                        settings::open(&u);
                    }
                    Cmd::SetNotifications(on) => {
                        let mut st = u.settings.borrow().clone();
                        st.notifications = on;
                        if let Err(e) = st.save() {
                            u.toast(&e);
                        }
                        *u.settings.borrow_mut() = st;
                        u.update_tray();
                    }
                    Cmd::SetAutostart(on) => {
                        if on != settings::autostart::enabled() {
                            match settings::autostart::set(on) {
                                Ok(()) if on => u.toast("The tray icon will start when you log in"),
                                Ok(()) => u.toast("The tray icon will no longer start at login"),
                                Err(e) => u.toast(&format!("Changing start at login: {e}")),
                            }
                        }
                        u.update_tray();
                    }
                    Cmd::Quit => u.app.quit(),
                    other => {
                        let u = u.clone();
                        glib::spawn_future_local(async move { u.run(other).await });
                    }
                }
            }
        });

        let u = ui.clone();
        glib::spawn_future_local(async move {
            loop {
                u.refresh().await;
                glib::timeout_future(Duration::from_secs(5)).await;
            }
        });

        if !hidden || !has_host {
            ui.show();
        } else {
            ui.tray_window_visible(false);
        }
    });

    app.run_with_args(&std::env::args().filter(|a| a != "--hidden" && a != "--foreground").collect::<Vec<_>>())
}

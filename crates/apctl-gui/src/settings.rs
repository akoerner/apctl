//! Per-user GUI settings (notifications, start at login) and the Preferences window.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::rc::Rc;

use adw::prelude::*;
use apctl_common::{Event, EventKind};
use gtk::gio;
use serde::{Deserialize, Serialize};

use crate::{Cmd, Ui};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct GuiSettings {
    pub notifications: bool,
    /// Per event kind; absent kinds use [`EventKind::default_on`].
    #[serde(default)]
    pub events: BTreeMap<String, bool>,
}

impl Default for GuiSettings {
    fn default() -> Self {
        GuiSettings { notifications: true, events: BTreeMap::new() }
    }
}

fn config_home() -> PathBuf {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| PathBuf::from("."))
}

fn path() -> PathBuf {
    config_home().join("apctl").join("gui.json")
}

/// The tray at login, through XDG autostart. The user's file shadows the one
/// `make install AUTOSTART=1` puts in /etc/xdg/autostart, so it can also turn that off.
pub mod autostart {
    use super::*;

    const FILE: &str = "apctl-gui.desktop";

    fn user_file() -> PathBuf {
        config_home().join("autostart").join(FILE)
    }

    fn system_file() -> Option<PathBuf> {
        let dirs = std::env::var("XDG_CONFIG_DIRS").ok().filter(|d| !d.is_empty()).unwrap_or_else(|| "/etc/xdg".into());
        dirs.split(':').map(|d| PathBuf::from(d).join("autostart").join(FILE)).find(|p| p.is_file())
    }

    pub(crate) fn file_enabled(text: &str) -> bool {
        let key = |k: &str| {
            text.lines().find_map(|l| l.trim().strip_prefix(k).and_then(|v| v.trim_start().strip_prefix('='))).map(str::trim)
        };
        key("Hidden") != Some("true") && key("X-GNOME-Autostart-enabled") != Some("false")
    }

    pub fn enabled() -> bool {
        match std::fs::read_to_string(user_file()) {
            Ok(t) => file_enabled(&t),
            Err(_) => system_file().is_some(),
        }
    }

    fn exec() -> String {
        let in_path = std::env::var_os("PATH")
            .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join("apctl-gui").is_file()));
        let prog = if in_path {
            "apctl-gui".to_string()
        } else {
            std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_else(|_| "apctl-gui".into())
        };
        format!("{prog} --hidden")
    }

    pub fn set(on: bool) -> Result<(), String> {
        let p = user_file();
        let err = |e: std::io::Error| format!("{}: {e}", p.display());
        if !on && system_file().is_none() {
            return match std::fs::remove_file(&p) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(err(e)),
                _ => Ok(()),
            };
        }
        if let Some(dir) = p.parent() {
            std::fs::create_dir_all(dir).map_err(err)?;
        }
        let text = format!(
            "[Desktop Entry]\nType=Application\nName=Hotspot (tray)\nExec={}\nIcon=network-wireless-hotspot-symbolic\n\
             Terminal=false\nNoDisplay=true\nX-GNOME-Autostart-enabled={on}\nHidden={}\n",
            exec(),
            !on
        );
        std::fs::write(&p, text).map_err(err)
    }
}

impl GuiSettings {
    pub fn load() -> Self {
        std::fs::read_to_string(path()).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
    }

    pub fn save(&self) -> Result<(), String> {
        let p = path();
        if let Some(dir) = p.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        let text = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        std::fs::write(&p, text).map_err(|e| format!("{}: {e}", p.display()))
    }

    pub fn kind_on(&self, k: EventKind) -> bool {
        self.events.get(k.as_str()).copied().unwrap_or(k.default_on())
    }

    pub fn wants(&self, k: EventKind) -> bool {
        self.notifications && self.kind_on(k)
    }
}

/// Shows an event as a desktop notification, with Block or Allow for device events.
pub fn notify(app: &adw::Application, e: &Event) {
    let n = gio::Notification::new(&e.title);
    n.set_body(Some(&e.body));
    n.set_default_action("app.show-window");
    if matches!(e.kind, EventKind::HotspotProblem | EventKind::VpnDown | EventKind::DeviceBlocked) {
        n.set_priority(gio::NotificationPriority::High);
    }
    if let (Some(p), Some(m)) = (&e.profile, &e.mac) {
        let target = format!("{p}\t{m}").to_variant();
        match e.kind {
            EventKind::NewDevice | EventKind::DeviceConnected => n.add_button_with_target_value("Block", "app.block-device", Some(&target)),
            EventKind::DeviceBlocked => n.add_button_with_target_value("Allow", "app.allow-device", Some(&target)),
            _ => {}
        }
    }
    // One notification per device or hotspot and kind; a newer one replaces it.
    let id = format!("{}-{}-{}", e.kind.as_str(), e.profile.as_deref().unwrap_or(""), e.mac.as_deref().unwrap_or(""));
    app.send_notification(Some(&id), &n);
}

pub fn open(ui: &Rc<Ui>) {
    let win = adw::Window::builder().title("Preferences").transient_for(&ui.window).default_width(440).default_height(680).build();
    let header = adw::HeaderBar::new();
    let page = adw::PreferencesPage::new();
    let cur = ui.settings.borrow().clone();

    let general = adw::PreferencesGroup::new();
    let login = adw::SwitchRow::builder()
        .title("Start at login")
        .subtitle("Puts the tray icon in the panel when you log in, without opening this window")
        .active(autostart::enabled())
        .build();
    general.add(&login);
    let u = ui.clone();
    login.connect_active_notify(move |r| u.send(Cmd::SetAutostart(r.is_active())));
    page.add(&general);

    let main = adw::PreferencesGroup::builder()
        .title("Notifications")
        .description("Shown by your desktop while the Hotspot app runs, also when its window is closed to the tray.")
        .build();
    let master = adw::SwitchRow::builder().title("Show notifications").active(cur.notifications).build();
    main.add(&master);
    let test = gtk::Button::builder().label("Send a test notification").halign(gtk::Align::Start).margin_top(12).build();
    main.add(&test);

    let kinds = adw::PreferencesGroup::builder().title("Notify me when").build();
    let mut rows = Vec::new();
    for k in EventKind::ALL {
        let r = adw::SwitchRow::builder().title(k.label()).active(cur.kind_on(k)).build();
        master.bind_property("active", &r, "sensitive").sync_create().build();
        kinds.add(&r);
        rows.push((k, r));
    }
    page.add(&main);
    page.add(&kinds);

    let save = {
        let (ui, master) = (ui.clone(), master.clone());
        let rows: Vec<(EventKind, adw::SwitchRow)> = rows.clone();
        Rc::new(move || {
            let mut s = ui.settings.borrow().clone();
            s.notifications = master.is_active();
            for (k, r) in &rows {
                if r.is_active() == k.default_on() {
                    s.events.remove(k.as_str());
                } else {
                    s.events.insert(k.as_str().into(), r.is_active());
                }
            }
            if let Err(e) = s.save() {
                ui.toast(&format!("Saving notification settings: {e}"));
            }
            *ui.settings.borrow_mut() = s;
            ui.update_tray();
        })
    };
    let s = save.clone();
    master.connect_active_notify(move |_| s());
    for (_, r) in &rows {
        let s = save.clone();
        r.connect_active_notify(move |_| s());
    }
    let u = ui.clone();
    test.connect_clicked(move |_| {
        notify(
            &u.app,
            &Event {
                kind: EventKind::NewDevice,
                profile: None,
                mac: None,
                title: "Hotspot notifications work".into(),
                body: "You will be told about the events switched on here.".into(),
            },
        );
    });

    let w = win.downgrade();
    let key = gtk::EventControllerKey::new();
    key.connect_key_pressed(move |_, k, _, _| {
        if k == gtk::gdk::Key::Escape {
            if let Some(w) = w.upgrade() {
                w.close();
            }
        }
        gtk::glib::Propagation::Proceed
    });
    win.add_controller(key);

    let view = adw::ToolbarView::new();
    view.add_top_bar(&header);
    view.set_content(Some(&page));
    win.set_content(Some(&view));
    win.present();
}

#[cfg(test)]
mod tests {
    #[test]
    fn autostart_keys() {
        use super::autostart::file_enabled;
        assert!(file_enabled("[Desktop Entry]\nExec=apctl-gui --hidden\n"));
        assert!(!file_enabled("[Desktop Entry]\nHidden=true\n"));
        assert!(!file_enabled("[Desktop Entry]\nX-GNOME-Autostart-enabled = false\n"));
    }

    #[test]
    fn autostart_overrides_system_file() {
        use super::autostart::{enabled, set};
        let dir = std::env::temp_dir().join(format!("apctl-autostart-{}", std::process::id()));
        let sys = dir.join("sys/autostart");
        std::fs::create_dir_all(&sys).unwrap();
        std::env::set_var("XDG_CONFIG_HOME", dir.join("home"));
        std::env::set_var("XDG_CONFIG_DIRS", dir.join("sys"));
        assert!(!enabled());
        std::fs::write(sys.join("apctl-gui.desktop"), "[Desktop Entry]\nExec=apctl-gui --hidden\n").unwrap();
        assert!(enabled());
        set(false).unwrap();
        assert!(!enabled());
        set(true).unwrap();
        assert!(enabled());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

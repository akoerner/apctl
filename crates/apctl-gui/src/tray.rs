use apctl_common::{RouteMode, SecurityStrength, SessionState, Status};
use ksni::menu::{CheckmarkItem, RadioGroup, RadioItem, StandardItem, SubMenu};
use ksni::{Icon, MenuItem, ToolTip};

use crate::Cmd;

pub struct Tray {
    pub status: Option<Status>,
    pub window_visible: bool,
    pub notifications: bool,
    pub autostart: bool,
    pub tx: async_channel::Sender<Cmd>,
}

impl Tray {
    fn send(&self, c: Cmd) {
        let _ = self.tx.try_send(c);
    }

    fn running(&self) -> usize {
        self.status.as_ref().map_or(0, |s| s.sessions.iter().filter(|x| x.state == SessionState::Running).count())
    }

    fn has_error(&self) -> bool {
        self.status.as_ref().is_some_and(|s| s.sessions.iter().any(|x| x.state == SessionState::Error || x.dns_problem.is_some()))
    }
}

fn state_label(s: SessionState) -> &'static str {
    match s {
        SessionState::Starting => "starting",
        SessionState::Running => "on",
        SessionState::Yielding => "paused",
        SessionState::Waiting => "waiting",
        SessionState::Error => "error",
    }
}

/// Draws the tray icon (rounded tile with Wi-Fi arcs) as ARGB32, so it shows even
/// when the panel's icon theme has no hotspot icon.
pub fn render_icon(size: i32, bg: (u8, u8, u8)) -> Icon {
    let s = size as f64;
    let (cx, cy) = (0.5 * s, 0.70 * s);
    let half = 0.46 * s;
    let corner = 0.22 * s;
    let stroke = 0.085 * s;
    let max_angle = 47f64.to_radians();
    let mut data = Vec::with_capacity((size * size * 4) as usize);
    for py in 0..size {
        for px in 0..size {
            let (x, y) = (px as f64 + 0.5, py as f64 + 0.5);
            let qx = ((x - 0.5 * s).abs() - (half - corner)).max(0.0);
            let qy = ((y - 0.5 * s).abs() - (half - corner)).max(0.0);
            let d_bg = (qx * qx + qy * qy).sqrt() - corner;
            let bg_cov = (0.5 - d_bg).clamp(0.0, 1.0);

            let (dx, dy) = (x - cx, y - cy);
            let r = (dx * dx + dy * dy).sqrt();
            let mut d_fg = r - 0.075 * s;
            let angle = dx.atan2(-dy);
            for radius in [0.24 * s, 0.40 * s] {
                let d = if angle.abs() <= max_angle {
                    (r - radius).abs() - stroke / 2.0
                } else {
                    let a = max_angle.copysign(angle);
                    let (ex, ey) = (cx + radius * a.sin(), cy - radius * a.cos());
                    ((x - ex).powi(2) + (y - ey).powi(2)).sqrt() - stroke / 2.0
                };
                d_fg = d_fg.min(d);
            }
            let fg_cov = (0.5 - d_fg).clamp(0.0, 1.0) * bg_cov;
            let mix = |c: u8| (c as f64 * (1.0 - fg_cov) + 255.0 * fg_cov).round() as u8;
            data.extend([(bg_cov * 255.0).round() as u8, mix(bg.0), mix(bg.1), mix(bg.2)]);
        }
    }
    Icon { width: size, height: size, data }
}

impl ksni::Tray for Tray {
    const MENU_ON_ACTIVATE: bool = false;

    fn id(&self) -> String {
        "apctl".into()
    }

    fn title(&self) -> String {
        "Hotspot".into()
    }

    fn category(&self) -> ksni::Category {
        ksni::Category::Hardware
    }

    fn icon_pixmap(&self) -> Vec<Icon> {
        let bg = match (self.has_error(), self.running() > 0) {
            (true, _) => crate::COLOR_PROBLEM,
            (false, true) => crate::COLOR_ON,
            (false, false) => crate::COLOR_OFF,
        };
        [22, 32, 48, 64].into_iter().map(|s| render_icon(s, bg)).collect()
    }

    fn tool_tip(&self) -> ToolTip {
        let description = match &self.status {
            None => "Hotspot service not reachable".to_string(),
            Some(st) if st.sessions.is_empty() => "No hotspot running".into(),
            Some(st) => st
                .sessions
                .iter()
                .map(|s| format!("{}: {}, {} client(s), {}", s.ssid, state_label(s.state), s.clients.len(), s.route))
                .collect::<Vec<_>>()
                .join("\n"),
        };
        ToolTip { title: "Hotspot".into(), description, icon_pixmap: Vec::new(), ..Default::default() }
    }

    fn watcher_online(&self) {
        self.send(Cmd::TrayHost(true));
    }

    /// Keep the service alive so the icon returns when the panel restarts.
    fn watcher_offline(&self, _reason: ksni::OfflineReason) -> bool {
        self.send(Cmd::TrayHost(false));
        true
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        self.send(if self.window_visible { Cmd::HideWindow } else { Cmd::ShowWindow });
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let mut items: Vec<MenuItem<Self>> = Vec::new();
        let n = self.running();
        items.push(
            StandardItem {
                label: match n {
                    0 => "No hotspot running".into(),
                    1 => "1 hotspot running".into(),
                    n => format!("{n} hotspots running"),
                },
                enabled: false,
                ..Default::default()
            }
            .into(),
        );
        items.push(MenuItem::Separator);

        if let Some(st) = &self.status {
            for p in &st.profiles {
                let session = st.session(&p.name);
                let active = session.is_some();
                let route = session.map_or(p.route, |s| s.route);
                let adblock = session.map_or(p.adblock, |s| s.adblock);
                let label = match session {
                    Some(s) if s.state == SessionState::Running => format!("{} (on, {} clients)", p.ssid, s.clients.len()),
                    Some(s) => format!("{} ({})", p.ssid, state_label(s.state)),
                    None => p.ssid.clone(),
                };
                let (n1, n2, n3) = (p.name.clone(), p.name.clone(), p.name.clone());
                let (strength, why) = p.strength();
                let sec_icon = match strength {
                    SecurityStrength::Strong => "security-high",
                    SecurityStrength::Weak => "security-medium",
                    SecurityStrength::None => "security-low",
                };
                items.push(
                    SubMenu {
                        label,
                        submenu: vec![
                            StandardItem {
                                label: format!("{}: {why}", strength.label()),
                                icon_name: sec_icon.into(),
                                enabled: false,
                                ..Default::default()
                            }
                            .into(),
                            MenuItem::Separator,
                            CheckmarkItem {
                                label: "Enabled".into(),
                                checked: active,
                                activate: Box::new(move |t: &mut Self| {
                                    t.send(if active { Cmd::Stop(n1.clone()) } else { Cmd::Start(n1.clone()) })
                                }),
                                ..Default::default()
                            }
                            .into(),
                            CheckmarkItem {
                                label: "Block ads and trackers".into(),
                                checked: adblock,
                                activate: Box::new(move |t: &mut Self| t.send(Cmd::SetAdblock(n2.clone(), !adblock))),
                                ..Default::default()
                            }
                            .into(),
                            StandardItem {
                                label: "Show QR code…".into(),
                                activate: {
                                    let n = p.name.clone();
                                    Box::new(move |t: &mut Self| t.send(Cmd::ShowQr(n.clone())))
                                },
                                ..Default::default()
                            }
                            .into(),
                            StandardItem {
                                label: "WPS push button".into(),
                                visible: session.is_some_and(|s| s.state == SessionState::Running && s.wps_enabled),
                                activate: {
                                    let n = p.name.clone();
                                    Box::new(move |t: &mut Self| t.send(Cmd::WpsPushButton(n.clone())))
                                },
                                ..Default::default()
                            }
                            .into(),
                            MenuItem::Separator,
                            RadioGroup {
                                selected: RouteMode::ALL.iter().position(|m| *m == route).unwrap_or(0),
                                select: Box::new(move |t: &mut Self, i| {
                                    if let Some(m) = RouteMode::ALL.get(i) {
                                        t.send(Cmd::SetRoute(n3.clone(), *m));
                                    }
                                }),
                                options: RouteMode::ALL.iter().map(|m| RadioItem { label: m.label().into(), ..Default::default() }).collect(),
                            }
                            .into(),
                        ],
                        ..Default::default()
                    }
                    .into(),
                );
            }
            if st.profiles.is_empty() {
                items.push(StandardItem { label: "No hotspots configured".into(), enabled: false, ..Default::default() }.into());
            }
            if !st.sessions.is_empty() {
                items.push(
                    StandardItem {
                        label: "Turn all off".into(),
                        activate: Box::new(|t: &mut Self| t.send(Cmd::StopAll)),
                        ..Default::default()
                    }
                    .into(),
                );
            }
            items.push(MenuItem::Separator);
            let host = st.host_internet;
            items.push(
                CheckmarkItem {
                    label: "Internet for this computer".into(),
                    checked: host,
                    activate: Box::new(move |t: &mut Self| t.send(Cmd::SetHostInternet(!host))),
                    ..Default::default()
                }
                .into(),
            );
            let host_ab = st.host_dns.enabled;
            items.push(
                CheckmarkItem {
                    label: "Block ads on this computer".into(),
                    checked: host_ab,
                    activate: Box::new(move |t: &mut Self| t.send(Cmd::SetHostAdblock(!host_ab))),
                    ..Default::default()
                }
                .into(),
            );
            items.push(MenuItem::Separator);
        }
        let visible = self.window_visible;
        items.push(
            StandardItem {
                label: if visible { "Hide window".into() } else { "Open Hotspot".into() },
                activate: Box::new(move |t: &mut Self| t.send(if visible { Cmd::HideWindow } else { Cmd::ShowWindow })),
                ..Default::default()
            }
            .into(),
        );
        items.push(
            StandardItem {
                label: "Statistics…".into(),
                activate: Box::new(|t: &mut Self| t.send(Cmd::OpenStats)),
                ..Default::default()
            }
            .into(),
        );
        items.push(
            StandardItem {
                label: "Data usage…".into(),
                activate: Box::new(|t: &mut Self| t.send(Cmd::OpenUsage)),
                ..Default::default()
            }
            .into(),
        );
        items.push(
            StandardItem {
                label: "Ad blocking…".into(),
                activate: Box::new(|t: &mut Self| t.send(Cmd::OpenAdblock)),
                ..Default::default()
            }
            .into(),
        );
        let notes = self.notifications;
        items.push(
            CheckmarkItem {
                label: "Notifications".into(),
                checked: notes,
                activate: Box::new(move |t: &mut Self| t.send(Cmd::SetNotifications(!notes))),
                ..Default::default()
            }
            .into(),
        );
        let login = self.autostart;
        items.push(
            CheckmarkItem {
                label: "Start at login".into(),
                checked: login,
                activate: Box::new(move |t: &mut Self| t.send(Cmd::SetAutostart(!login))),
                ..Default::default()
            }
            .into(),
        );
        items.push(MenuItem::Separator);
        items.push(
            StandardItem {
                label: "Quit".into(),
                activate: Box::new(|t: &mut Self| t.send(Cmd::Quit)),
                ..Default::default()
            }
            .into(),
        );
        items
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn icon_has_opaque_tile_and_white_arcs() {
        let i = super::render_icon(32, (0x25, 0x7d, 0xe0));
        assert_eq!(i.data.len(), 32 * 32 * 4);
        let px = |x: usize, y: usize| &i.data[(y * 32 + x) * 4..(y * 32 + x) * 4 + 4];
        assert_eq!(px(0, 0)[0], 0, "corner outside the rounded tile is transparent");
        assert_eq!(px(16, 4), &[255, 0x25, 0x7d, 0xe0], "top of the tile is background");
        assert_eq!(px(16, 22), &[255, 255, 255, 255], "centre dot is white");
    }
}

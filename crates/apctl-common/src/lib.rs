use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};

pub const BUS_NAME: &str = "org.apctl.Daemon";
pub const OBJECT_PATH: &str = "/org/apctl/Daemon";
pub const INTERFACE: &str = "org.apctl.Daemon1";
pub const POLKIT_ACTION: &str = "org.apctl.manage";

macro_rules! str_enum {
    ($name:ident { $($variant:ident => $s:literal),+ $(,)? }) => {
        impl $name {
            pub const ALL: &'static [$name] = &[$($name::$variant),+];
            pub fn as_str(&self) -> &'static str {
                match self { $($name::$variant => $s),+ }
            }
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.pad(self.as_str()) }
        }
        impl FromStr for $name {
            type Err = String;
            fn from_str(s: &str) -> Result<Self, String> {
                match s {
                    $($s => Ok($name::$variant),)+
                    _ => Err(format!("invalid {}: '{}' (expected one of: {})",
                        stringify!($name).to_lowercase(), s, [$($s),+].join(", "))),
                }
            }
        }
    };
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum RouteMode {
    /// AP clients reach only the host (DHCP); no forwarding.
    #[serde(rename = "local")]
    Local,
    /// Forward via the normal uplink, bypassing the VPN.
    #[serde(rename = "uplink")]
    Uplink,
    /// Forward only through the VPN interface (kill switch).
    #[default]
    #[serde(rename = "vpn")]
    Vpn,
}
str_enum!(RouteMode { Local => "local", Uplink => "uplink", Vpn => "vpn" });

impl RouteMode {
    pub fn label(&self) -> &'static str {
        match self {
            RouteMode::Local => "No internet (local only)",
            RouteMode::Uplink => "Direct via uplink",
            RouteMode::Vpn => "Through VPN only",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Security {
    #[default]
    #[serde(rename = "wpa2")]
    Wpa2,
    #[serde(rename = "wpa2-wpa3")]
    Wpa2Wpa3,
    #[serde(rename = "wpa3")]
    Wpa3,
    #[serde(rename = "open")]
    Open,
    /// WPA1+WPA2 with TKIP and CCMP, EAPOL v1 and no rekeying, for old or picky clients.
    #[serde(rename = "legacy")]
    Legacy,
}
str_enum!(Security { Wpa2 => "wpa2", Wpa2Wpa3 => "wpa2-wpa3", Wpa3 => "wpa3", Open => "open", Legacy => "legacy" });

impl Security {
    pub fn label(&self) -> &'static str {
        match self {
            Security::Wpa2 => "WPA2-Personal",
            Security::Wpa2Wpa3 => "WPA2/WPA3 transition",
            Security::Wpa3 => "WPA3-Personal (SAE)",
            Security::Open => "Open (no password)",
            Security::Legacy => "WPA/WPA2 legacy (picky devices)",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum SecurityStrength {
    None,
    Weak,
    Strong,
}

impl SecurityStrength {
    pub fn label(&self) -> &'static str {
        match self {
            SecurityStrength::None => "No security",
            SecurityStrength::Weak => "Weak security",
            SecurityStrength::Strong => "Strong security",
        }
    }
}

/// Shorter WPA2 passphrases fall to offline dictionary attacks on a captured handshake.
pub const STRONG_PASSPHRASE_LEN: usize = 12;

/// Rates how well a network is protected and why. WPA3 (SAE) resists offline guessing,
/// so a short password only weakens modes that still let WPA2-PSK clients join.
pub fn assess_security(security: Security, passphrase_len: usize) -> (SecurityStrength, &'static str) {
    let short = passphrase_len < STRONG_PASSPHRASE_LEN;
    match security {
        Security::Open => (SecurityStrength::None, "Open network: anyone can join and traffic is unencrypted"),
        Security::Legacy => (SecurityStrength::Weak, "Legacy mode allows WPA1/TKIP for picky devices"),
        Security::Wpa2 | Security::Wpa2Wpa3 if short => {
            (SecurityStrength::Weak, "Password under 12 characters can be cracked offline")
        }
        Security::Wpa2 => (SecurityStrength::Strong, "WPA2 with AES and a long password"),
        Security::Wpa2Wpa3 => (SecurityStrength::Strong, "WPA2/WPA3 with a long password"),
        Security::Wpa3 => (SecurityStrength::Strong, "WPA3 (SAE)"),
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Band {
    #[default]
    #[serde(rename = "auto")]
    Auto,
    #[serde(rename = "2.4")]
    G2,
    #[serde(rename = "5")]
    G5,
}
str_enum!(Band { Auto => "auto", G2 => "2.4", G5 => "5" });

impl Band {
    pub fn label(&self) -> &'static str {
        match self {
            Band::Auto => "Automatic (follow Wi-Fi uplink)",
            Band::G2 => "2.4 GHz",
            Band::G5 => "5 GHz",
        }
    }
}

/// What to do when the uplink sits on a channel the AP cannot use.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ConflictPolicy {
    #[serde(rename = "fail")]
    Fail,
    /// Restrict the NetworkManager uplink connection to 2.4 GHz while the hotspot runs.
    #[default]
    #[serde(rename = "force-2g")]
    Force2g,
    /// Disconnect the Wi-Fi uplink and run the AP on its own channel.
    #[serde(rename = "standalone")]
    Standalone,
}
str_enum!(ConflictPolicy { Fail => "fail", Force2g => "force-2g", Standalone => "standalone" });

impl ConflictPolicy {
    pub fn label(&self) -> &'static str {
        match self {
            ConflictPolicy::Fail => "Stop and report",
            ConflictPolicy::Force2g => "Move Wi-Fi uplink to 2.4 GHz",
            ConflictPolicy::Standalone => "Drop Wi-Fi uplink",
        }
    }
}

fn default_true() -> bool {
    true
}
fn default_iface() -> String {
    "wlan0".into()
}
fn default_vpn() -> String {
    "wg0".into()
}
fn default_domain() -> String {
    "lan".into()
}
fn default_dns() -> Vec<Ipv4Addr> {
    vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(9, 9, 9, 9)]
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Profile {
    pub name: String,
    pub ssid: String,
    #[serde(default)]
    pub passphrase: String,
    #[serde(default)]
    pub security: Security,
    /// Wireless interface whose radio hosts the AP (usually the uplink interface).
    #[serde(default = "default_iface")]
    pub iface: String,
    #[serde(default)]
    pub band: Band,
    /// Channel used when there is no Wi-Fi uplink to follow.
    #[serde(default)]
    pub channel: Option<u32>,
    #[serde(default)]
    pub on_conflict: ConflictPolicy,
    #[serde(default)]
    pub route: RouteMode,
    #[serde(default = "default_vpn")]
    pub vpn_iface: String,
    /// Gateway address and prefix, e.g. 10.77.0.1/24. Assigned automatically when empty.
    #[serde(default)]
    pub address: Option<Ipv4Net>,
    /// DNS servers handed to clients. Their traffic follows the selected route.
    #[serde(default = "default_dns")]
    pub dns: Vec<Ipv4Addr>,
    #[serde(default)]
    pub isolate_clients: bool,
    #[serde(default)]
    pub hidden: bool,
    #[serde(default)]
    pub country: Option<String>,
    #[serde(default)]
    pub max_clients: Option<u32>,
    /// Briefly stop the AP when the uplink drops so it can reconnect on another channel.
    #[serde(default = "default_true")]
    pub yield_to_uplink: bool,
    /// Local DNS domain for client names, e.g. phone.lan.
    #[serde(default = "default_domain")]
    pub domain: String,
    /// Redirect clients' plain DNS to the hotspot resolver and block DNS-over-TLS.
    #[serde(default = "default_true")]
    pub force_dns: bool,
    /// While routing through the VPN, resolve like the host does: use the DNS servers and
    /// domains configured for the VPN interface.
    #[serde(default = "default_true")]
    pub vpn_dns: bool,
    /// Repeat this computer's UDP broadcasts on the hotspot, so LAN discovery in apps and
    /// games running here reaches the devices.
    #[serde(default)]
    pub host_broadcasts: bool,
    /// Devices may reach any service on this computer. Off leaves them only DHCP, DNS and
    /// ping, as on a guest network.
    #[serde(default = "default_true")]
    pub host_access: bool,
    #[serde(default)]
    pub adblock: bool,
    /// Turn the hotspot off after this many minutes without any connected client.
    #[serde(default)]
    pub auto_off_minutes: Option<u32>,
    /// Allow WPS push-button and client-PIN joins (the AP PIN stays locked).
    #[serde(default)]
    pub wps: bool,
    /// Use the whole adapter as the AP (e.g. a USB dongle) instead of a virtual interface
    /// next to a client connection. With `iface = "auto"` a spare AP-capable adapter is picked.
    #[serde(default)]
    pub dedicated: bool,
    #[serde(default)]
    pub reservations: Vec<Reservation>,
    #[serde(default)]
    pub dns_records: Vec<DnsRecord>,
    /// Only devices on `allowed_macs` may join.
    #[serde(default)]
    pub mac_allow_only: bool,
    #[serde(default)]
    pub allowed_macs: Vec<String>,
    /// Devices that may never join, whatever `mac_allow_only` says.
    #[serde(default)]
    pub blocked_macs: Vec<String>,
    /// Pauses, route overrides and speed limits for single devices.
    #[serde(default)]
    pub devices: Vec<DeviceRule>,
    /// Speed cap for the whole hotspot.
    #[serde(default)]
    pub limit: SpeedLimit,
    /// Devices can discover and use the network this computer is connected to
    /// (printers, TVs, consoles), also while the hotspot routes through the VPN.
    #[serde(default)]
    pub home_network: bool,
    /// Join the hotspot to an existing bridge: devices land on that network directly and
    /// get addresses from its router. Routing, DNS and ad blocking are then the router's job.
    #[serde(default)]
    pub bridged: bool,
    #[serde(default)]
    pub bridge: String,
}

/// Speed caps in kbit/s; `None` is unlimited.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct SpeedLimit {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub down_kbit: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub up_kbit: Option<u32>,
}

impl SpeedLimit {
    pub fn is_none(&self) -> bool {
        self.down_kbit.is_none() && self.up_kbit.is_none()
    }
}

/// Settings for one device on a hotspot.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct DeviceRule {
    pub mac: String,
    /// Internet paused until this Unix time; 0 pauses until resumed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused_until: Option<u64>,
    /// Route for this device instead of the hotspot's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<RouteMode>,
    #[serde(default, skip_serializing_if = "SpeedLimit::is_none")]
    pub limit: SpeedLimit,
}

impl DeviceRule {
    pub fn paused(&self, now: u64) -> bool {
        self.paused_until.is_some_and(|t| t == 0 || t > now)
    }

    /// Nothing left to apply: no pause in effect, no route, no limit.
    pub fn is_empty(&self, now: u64) -> bool {
        !self.paused(now) && self.route.is_none() && self.limit.is_none()
    }
}

pub fn now_unix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Unix time of the last local midnight, so "today" follows the user's clock.
pub fn local_midnight(now: u64) -> u64 {
    let t = now as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::localtime_r(&t, &mut tm) }.is_null() {
        return now - now % 86400;
    }
    now.saturating_sub((tm.tm_hour * 3600 + tm.tm_min * 60 + tm.tm_sec) as u64)
}

/// The next time the local clock shows `hour:minute`.
pub fn next_local_time(now: u64, hour: u64, minute: u64) -> u64 {
    let at = local_midnight(now) + hour * 3600 + minute * 60;
    if at > now {
        at
    } else {
        at + 86400
    }
}

/// Fixed address (and optional name) for a client MAC.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Reservation {
    pub mac: String,
    pub ip: Ipv4Addr,
    #[serde(default)]
    pub hostname: Option<String>,
}

impl Reservation {
    pub fn matches_by_name(&self) -> bool {
        self.hostname.is_some() && is_random_mac(&self.mac)
    }
}

/// Locally administered (randomized) MAC address.
pub fn is_random_mac(mac: &str) -> bool {
    mac.get(0..2).and_then(|b| u8::from_str_radix(b, 16).ok()).is_some_and(|b| b & 0x02 != 0)
}

/// Extra name served by the hotspot resolver. Names without a dot also resolve under the domain.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct DnsRecord {
    pub name: String,
    pub ip: Ipv4Addr,
}

impl Profile {
    pub fn new(name: &str, ssid: &str, passphrase: &str) -> Self {
        Profile {
            name: name.into(),
            ssid: ssid.into(),
            passphrase: passphrase.into(),
            security: Security::default(),
            iface: default_iface(),
            band: Band::default(),
            channel: None,
            on_conflict: ConflictPolicy::default(),
            route: RouteMode::default(),
            vpn_iface: default_vpn(),
            address: None,
            dns: default_dns(),
            isolate_clients: false,
            hidden: false,
            country: None,
            max_clients: None,
            yield_to_uplink: true,
            domain: default_domain(),
            force_dns: true,
            vpn_dns: true,
            host_broadcasts: false,
            host_access: true,
            adblock: false,
            auto_off_minutes: None,
            wps: false,
            dedicated: false,
            reservations: Vec::new(),
            dns_records: Vec::new(),
            mac_allow_only: false,
            allowed_macs: Vec::new(),
            blocked_macs: Vec::new(),
            devices: Vec::new(),
            limit: SpeedLimit::default(),
            home_network: false,
            bridged: false,
            bridge: String::new(),
        }
    }

    pub fn device(&self, mac: &str) -> Option<&DeviceRule> {
        self.devices.iter().find(|d| d.mac.eq_ignore_ascii_case(mac))
    }

    /// Replaces the rule for its MAC; an empty rule removes it.
    pub fn set_device(&mut self, rule: DeviceRule) {
        let now = now_unix();
        self.devices.retain(|d| !d.mac.eq_ignore_ascii_case(&rule.mac));
        if !rule.is_empty(now) {
            self.devices.push(rule);
        }
    }

    pub fn is_blocked(&self, mac: &str) -> bool {
        self.blocked_macs.iter().any(|m| m.eq_ignore_ascii_case(mac))
    }

    pub fn is_allowed(&self, mac: &str) -> bool {
        self.allowed_macs.iter().any(|m| m.eq_ignore_ascii_case(mac))
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.name.is_empty()
            || self.name.len() > 32
            || !self.name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err("name must be 1-32 characters of [A-Za-z0-9_-]".into());
        }
        if self.ssid.is_empty() || self.ssid.len() > 32 {
            return Err("SSID must be 1-32 bytes".into());
        }
        if self.ssid.chars().any(char::is_control) {
            return Err("SSID must not contain control characters".into());
        }
        if self.security != Security::Open {
            let n = self.passphrase.len();
            if !(8..=63).contains(&n) || !self.passphrase.chars().all(|c| (' '..='~').contains(&c)) {
                return Err("password must be 8-63 printable ASCII characters".into());
            }
        }
        if !valid_ifname(&self.iface) {
            return Err(format!("invalid Wi-Fi interface name '{}'", self.iface));
        }
        if self.iface == "auto" && !self.dedicated {
            return Err("iface \"auto\" is only for dedicated adapters".into());
        }
        if self.iface.starts_with("apctl") {
            return Err("the Wi-Fi interface must be a physical interface, not an apctl AP".into());
        }
        if self.route == RouteMode::Vpn && !valid_ifname(&self.vpn_iface) {
            return Err(format!("invalid VPN interface name '{}'", self.vpn_iface));
        }
        if let Some(net) = self.address {
            if !(8..=30).contains(&net.prefix_len()) {
                return Err("address prefix must be between /8 and /30".into());
            }
            if net.addr() == net.network() || net.addr() == net.broadcast() {
                return Err("address must be a host address, e.g. 10.77.0.1/24".into());
            }
            if !net.addr().is_private() {
                return Err("address must be in a private range".into());
            }
        }
        if let Some(c) = &self.country {
            if c.len() != 2 || !c.chars().all(|c| c.is_ascii_uppercase()) {
                return Err("country must be a two-letter uppercase code, e.g. DE".into());
            }
        }
        if let Some(ch) = self.channel {
            if channel_to_freq(ch, self.band).is_none() {
                return Err(format!("channel {ch} is not valid for band {}", self.band));
            }
        }
        if !valid_dns_name(&self.domain) {
            return Err(format!("invalid domain '{}'", self.domain));
        }
        if self.wps && matches!(self.security, Security::Open | Security::Wpa3 | Security::Legacy) {
            return Err("WPS needs WPA2 or WPA2/WPA3 security".into());
        }
        if self.auto_off_minutes == Some(0) {
            return Err("auto-off must be at least 1 minute (or unset)".into());
        }
        let mut macs = std::collections::HashSet::new();
        let mut ips = std::collections::HashSet::new();
        for r in &self.reservations {
            if normalize_mac(&r.mac).as_deref() != Some(r.mac.as_str()) {
                return Err(format!("invalid MAC address '{}' (use aa:bb:cc:dd:ee:ff)", r.mac));
            }
            if !macs.insert(&r.mac) {
                return Err(format!("MAC {} is reserved twice", r.mac));
            }
            if !ips.insert(r.ip) {
                return Err(format!("address {} is reserved twice", r.ip));
            }
            if let Some(h) = &r.hostname {
                if !valid_label(h) {
                    return Err(format!("invalid hostname '{h}' (letters, digits and '-', no dots)"));
                }
            }
            if let Some(net) = self.address {
                if !net.contains(&r.ip) || r.ip == net.addr() || r.ip == net.network() || r.ip == net.broadcast() {
                    return Err(format!("reserved address {} is not a usable host in {}", r.ip, net.trunc()));
                }
            }
        }
        for d in &self.dns_records {
            if !valid_dns_name(&d.name) {
                return Err(format!("invalid DNS name '{}'", d.name));
            }
        }
        for m in self.allowed_macs.iter().chain(&self.blocked_macs).chain(self.devices.iter().map(|d| &d.mac)) {
            if normalize_mac(m).as_deref() != Some(m.as_str()) {
                return Err(format!("invalid MAC address '{m}' (expected aa:bb:cc:dd:ee:ff)"));
            }
        }
        if let Some(m) = self.blocked_macs.iter().find(|m| self.is_allowed(m)) {
            return Err(format!("{m} is both allowed and blocked"));
        }
        for l in std::iter::once(&self.limit).chain(self.devices.iter().map(|d| &d.limit)) {
            if l.down_kbit.into_iter().chain(l.up_kbit).any(|k| k < 64) {
                return Err("speed limits must be at least 64 kbit/s".into());
            }
        }
        if self.bridged && !valid_ifname(&self.bridge) {
            return Err("bridged mode needs the name of an existing bridge, e.g. br0".into());
        }
        Ok(())
    }

    pub fn reservation(&self, mac: &str) -> Option<&Reservation> {
        self.reservations.iter().find(|r| r.mac.eq_ignore_ascii_case(mac))
    }

    /// The reservation a client gets: by MAC, or by reported hostname for reservations
    /// whose MAC is randomized (phones may pick a new one per network or per day).
    pub fn reservation_for(&self, mac: &str, hostname: Option<&str>) -> Option<&Reservation> {
        self.reservation(mac).or_else(|| {
            let h = hostname?;
            self.reservations.iter().find(|r| r.matches_by_name() && r.hostname.as_deref().is_some_and(|n| n.eq_ignore_ascii_case(h)))
        })
    }

    /// Payload for a "join this Wi-Fi" QR code (the WIFI: scheme phones understand).
    pub fn wifi_qr_payload(&self) -> String {
        fn esc(s: &str) -> String {
            s.chars().fold(String::new(), |mut o, c| {
                if matches!(c, '\\' | ';' | ',' | ':' | '"') {
                    o.push('\\');
                }
                o.push(c);
                o
            })
        }
        let t = match self.security {
            Security::Open => "nopass",
            Security::Wpa3 => "SAE",
            _ => "WPA",
        };
        let mut s = format!("WIFI:T:{t};S:{};", esc(&self.ssid));
        if self.security != Security::Open {
            s.push_str(&format!("P:{};", esc(&self.passphrase)));
        }
        if self.hidden {
            s.push_str("H:true;");
        }
        s.push(';');
        s
    }

    pub fn summary(&self, active: bool) -> ProfileSummary {
        ProfileSummary {
            name: self.name.clone(),
            ssid: self.ssid.clone(),
            iface: self.iface.clone(),
            route: self.route,
            security: self.security,
            adblock: self.adblock,
            active,
            note: None,
            strength: Some(self.strength().0),
        }
    }

    pub fn strength(&self) -> (SecurityStrength, &'static str) {
        assess_security(self.security, self.passphrase.chars().count())
    }
}

pub fn valid_ifname(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 15
        && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

pub fn valid_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        && !s.starts_with('-')
        && !s.ends_with('-')
}

pub fn valid_dns_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 253 && s.split('.').all(valid_label)
}

/// Lowercase colon-separated form, or None if it is not a MAC address.
pub fn normalize_mac(s: &str) -> Option<String> {
    let hex: String = s.chars().filter(|c| !matches!(c, ':' | '-' | '.')).collect();
    if hex.len() != 12 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let lower = hex.to_ascii_lowercase();
    Some((0..6).map(|i| &lower[i * 2..i * 2 + 2]).collect::<Vec<_>>().join(":"))
}

pub fn freq_to_channel(freq: u32) -> Option<u32> {
    match freq {
        2484 => Some(14),
        2412..=2472 => Some((freq - 2407) / 5),
        5160..=5885 => Some((freq - 5000) / 5),
        5955..=7115 => Some((freq - 5950) / 5),
        _ => None,
    }
}

/// Only 2.4 and 5 GHz are considered: a 6 GHz AP is not attempted.
pub fn channel_to_freq(ch: u32, band: Band) -> Option<u32> {
    let g2 = || match ch {
        1..=13 => Some(2407 + ch * 5),
        14 => Some(2484),
        _ => None,
    };
    let g5 = || match ch {
        32..=177 => Some(5000 + ch * 5),
        _ => None,
    };
    match band {
        Band::G2 => g2(),
        Band::G5 => g5(),
        Band::Auto => g2().or_else(g5),
    }
}

pub fn freq_band(freq: u32) -> Option<Band> {
    match freq {
        2400..=2500 => Some(Band::G2),
        5150..=5925 => Some(Band::G5),
        _ => None,
    }
}

/// File format for exported profiles.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ProfileBundle {
    pub format: String,
    pub version: u32,
    pub profiles: Vec<Profile>,
}

pub const BUNDLE_FORMAT: &str = "apctl-profiles";

impl ProfileBundle {
    pub fn new(profiles: Vec<Profile>) -> Self {
        ProfileBundle { format: BUNDLE_FORMAT.into(), version: 1, profiles }
    }

    /// Accepts an exported bundle, a plain array of profiles, or a single profile.
    pub fn parse(text: &str) -> Result<Vec<Profile>, String> {
        let v: serde_json::Value = serde_json::from_str(text).map_err(|e| format!("not valid JSON: {e}"))?;
        let list = if v.get("profiles").is_some() {
            serde_json::from_value::<ProfileBundle>(v).map(|b| b.profiles)
        } else if v.is_array() {
            serde_json::from_value::<Vec<Profile>>(v)
        } else {
            serde_json::from_value::<Profile>(v).map(|p| vec![p])
        }
        .map_err(|e| format!("not an apctl profile file: {e}"))?;
        if list.is_empty() {
            return Err("the file contains no profiles".into());
        }
        Ok(list)
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SessionState {
    Starting,
    Running,
    /// AP paused so the Wi-Fi uplink can reconnect on another channel.
    Yielding,
    /// Waiting for a precondition (uplink, interface) before retrying.
    Waiting,
    Error,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Link {
    pub iface: String,
    pub ssid: Option<String>,
    pub freq: u32,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Client {
    pub mac: String,
    pub ip: Option<Ipv4Addr>,
    pub hostname: Option<String>,
    pub connected_secs: Option<u64>,
    #[serde(default)]
    pub reserved: bool,
    /// Where `hostname` came from: "reserved", "dhcp" or "mdns".
    #[serde(default)]
    pub name_source: Option<String>,
    /// First time this device joined this hotspot.
    #[serde(default)]
    pub new_device: bool,
    /// Bytes to and from the device during this connection.
    #[serde(default)]
    pub down_bytes: u64,
    #[serde(default)]
    pub up_bytes: u64,
    #[serde(default)]
    pub rule: Option<DeviceRule>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct SessionStatus {
    pub profile: String,
    pub ssid: String,
    pub ap_iface: String,
    pub state: SessionState,
    pub message: Option<String>,
    pub freq: Option<u32>,
    pub route: RouteMode,
    pub vpn_iface: String,
    pub vpn_up: bool,
    pub address: Ipv4Net,
    pub uplink: Option<Link>,
    pub clients: Vec<Client>,
    #[serde(default = "default_domain")]
    pub domain: String,
    #[serde(default)]
    pub adblock: bool,
    /// Seconds until auto-off, counting while no client is connected.
    #[serde(default)]
    pub auto_off_in: Option<u64>,
    /// Why clients cannot resolve names right now, from the periodic DNS check.
    #[serde(default)]
    pub dns_problem: Option<String>,
    /// The VPN's DNS in use for clients, e.g. "10.8.0.1 for corp.example".
    #[serde(default)]
    pub vpn_dns: Option<String>,
    #[serde(default)]
    pub wps_enabled: bool,
    /// "waiting", "connected", "timed out", "failed" or "cancelled" for the last WPS attempt.
    #[serde(default)]
    pub wps_state: Option<String>,
    #[serde(default)]
    pub bridged: bool,
    #[serde(default)]
    pub home_network: bool,
    #[serde(default)]
    pub limit: SpeedLimit,
    #[serde(default)]
    pub mac_allow_only: bool,
    #[serde(default)]
    pub blocked_macs: Vec<String>,
    /// Bytes through the hotspot today (local time).
    #[serde(default)]
    pub down_today: u64,
    #[serde(default)]
    pub up_today: u64,
    /// e.g. "OpenVPN", "Tailscale", "WireGuard".
    #[serde(default)]
    pub vpn_provider: Option<String>,
    /// Why routing through the VPN gives limited or no internet, e.g. no Tailscale exit node.
    #[serde(default)]
    pub vpn_note: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ProfileSummary {
    pub name: String,
    pub ssid: String,
    pub iface: String,
    pub route: RouteMode,
    pub security: Security,
    #[serde(default)]
    pub adblock: bool,
    pub active: bool,
    /// Why the hotspot last stopped on its own, e.g. auto-off.
    #[serde(default)]
    pub note: Option<String>,
    /// Absent from older daemons; see [`ProfileSummary::strength`].
    #[serde(default)]
    pub strength: Option<SecurityStrength>,
}

impl ProfileSummary {
    /// The daemon's rating, which knows the password length, or a rating from the
    /// security mode alone when talking to an older daemon.
    pub fn strength(&self) -> (SecurityStrength, &'static str) {
        let short = self.strength == Some(SecurityStrength::Weak);
        assess_security(self.security, if short { 0 } else { STRONG_PASSPHRASE_LEN })
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Status {
    pub host_internet: bool,
    pub default_iface: Option<String>,
    pub sessions: Vec<SessionStatus>,
    pub profiles: Vec<ProfileSummary>,
    pub warnings: Vec<String>,
    #[serde(default)]
    pub adblock: AdblockSummary,
    #[serde(default)]
    pub host_dns: HostDnsStatus,
}

/// Ad blocking for this computer's own DNS lookups.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct HostDnsStatus {
    pub enabled: bool,
    pub active: bool,
    /// "systemd-resolved" or "redirect".
    pub method: Option<String>,
    pub problem: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct AdblockSummary {
    pub domains: usize,
    pub updating: bool,
    /// Unix time of the last successful update of any list.
    pub last_update: Option<u64>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ListKind {
    Block,
    Allow,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct FilterList {
    pub id: String,
    pub name: String,
    pub url: String,
    pub kind: ListKind,
    pub enabled: bool,
    #[serde(default)]
    pub builtin: bool,
    #[serde(default)]
    pub description: String,
}

fn default_update_hours() -> u32 {
    24
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct AdblockConfig {
    /// Re-download lists older than this; 0 disables automatic updates.
    #[serde(default = "default_update_hours")]
    pub update_hours: u32,
    /// Domains never blocked (subdomains included).
    #[serde(default)]
    pub allow: Vec<String>,
    /// Domains always blocked (subdomains included).
    #[serde(default)]
    pub block: Vec<String>,
    /// Also block for this computer's own lookups.
    #[serde(default)]
    pub host: bool,
    pub lists: Vec<FilterList>,
}

impl Default for AdblockConfig {
    fn default() -> Self {
        AdblockConfig { update_hours: default_update_hours(), allow: Vec::new(), block: Vec::new(), host: false, lists: catalog() }
    }
}

impl AdblockConfig {
    /// Adds catalog entries missing from an older config, disabled.
    pub fn merge_catalog(&mut self) {
        for c in catalog() {
            if !self.lists.iter().any(|l| l.id == c.id) {
                self.lists.push(FilterList { enabled: false, ..c });
            }
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        let mut ids = std::collections::HashSet::new();
        for l in &self.lists {
            if !ids.insert(&l.id) || l.id.is_empty() {
                return Err(format!("duplicate or empty list id '{}'", l.id));
            }
            if !(l.url.starts_with("https://") || l.url.starts_with("http://")) {
                return Err(format!("list '{}': URL must start with http:// or https://", l.name));
            }
            if l.url.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err(format!("list '{}': URL contains whitespace", l.name));
            }
        }
        for d in self.allow.iter().chain(&self.block) {
            if !valid_dns_name(d) {
                return Err(format!("invalid domain '{d}'"));
            }
        }
        Ok(())
    }
}

/// Popular, maintained lists. A few are enabled by default.
pub fn catalog() -> Vec<FilterList> {
    let l = |id: &str, name: &str, url: &str, kind, enabled, description: &str| FilterList {
        id: id.into(),
        name: name.into(),
        url: url.into(),
        kind,
        enabled,
        builtin: true,
        description: description.into(),
    };
    use ListKind::*;
    vec![
        l("stevenblack", "StevenBlack Unified", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", Block, true,
          "Ads and malware; the Pi-hole default"),
        l("hagezi-pro", "HaGeZi Multi Pro", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt", Block, true,
          "Ads, tracking, telemetry, phishing, malware"),
        l("hagezi-light", "HaGeZi Multi Light", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt", Block, false,
          "Smaller, very few false positives"),
        l("hagezi-tif", "HaGeZi Threat Intelligence", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif-onlydomains.txt", Block, false,
          "Malware, phishing and scam domains (large)"),
        l("oisd-big", "OISD Big", "https://raw.githubusercontent.com/sjhgvr/oisd/main/domainswild2_big.txt", Block, false,
          "Broad ad and malware list with few false positives"),
        l("adguard-dns", "AdGuard DNS filter", "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt", Block, false,
          "AdGuard's ad and tracker filter"),
        l("windows-telemetry", "Windows/Office telemetry", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/native.winoffice-onlydomains.txt", Block, false,
          "Microsoft telemetry endpoints"),
        l("smart-tv", "Smart TV tracking", "https://raw.githubusercontent.com/Perflyst/PiHoleBlocklist/master/SmartTV.txt", Block, false,
          "Samsung, LG and other TV telemetry"),
        l("anudeep-allow", "Commonly allowed domains", "https://raw.githubusercontent.com/anudeepND/whitelist/master/domains/whitelist.txt", Allow, true,
          "Prevents breakage of common services"),
    ]
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct ListState {
    pub id: String,
    pub domains: usize,
    pub updated: Option<u64>,
    pub error: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct AdblockStatus {
    pub config: AdblockConfig,
    pub lists: Vec<ListState>,
    pub summary: AdblockSummary,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum QueryStatus {
    Blocked,
    Forwarded,
    Cached,
    Local,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct QueryEvent {
    /// Unix time.
    pub t: u64,
    pub client: String,
    pub domain: String,
    pub qtype: String,
    pub status: QueryStatus,
    /// Hotspot profile name, or "host" for this computer.
    pub source: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct MetricPoint {
    pub t: u64,
    pub total: u64,
    pub blocked: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct DomainCount {
    pub domain: String,
    pub count: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ClientCount {
    pub client: String,
    pub name: Option<String>,
    pub total: u64,
    pub blocked: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct MetricsReport {
    pub range: String,
    pub step_secs: u64,
    pub series: Vec<MetricPoint>,
    /// Totals within the range.
    pub total: u64,
    pub blocked: u64,
    /// Top lists and client counts accumulate since this Unix time.
    pub since: u64,
    pub top_blocked: Vec<DomainCount>,
    pub top_allowed: Vec<DomainCount>,
    pub clients: Vec<ClientCount>,
    pub recent: Vec<QueryEvent>,
    pub blocklist_domains: usize,
}

pub const METRIC_RANGES: &[&str] = &["1h", "24h", "7d", "30d"];

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Default)]
pub struct UsagePoint {
    pub t: u64,
    pub down: u64,
    pub up: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct DeviceUsage {
    pub mac: String,
    pub name: Option<String>,
    pub down: u64,
    pub up: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct HotspotUsage {
    pub profile: String,
    pub down: u64,
    pub up: u64,
    pub series: Vec<UsagePoint>,
    pub devices: Vec<DeviceUsage>,
}

/// Data through the hotspots over a range ("24h", "7d", "30d").
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct UsageReport {
    pub range: String,
    pub step_secs: u64,
    pub hotspots: Vec<HotspotUsage>,
}

/// Something worth telling the user about, sent as the daemon's `HotspotEvent` signal.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
pub enum EventKind {
    DeviceConnected,
    DeviceDisconnected,
    NewDevice,
    DeviceBlocked,
    HotspotStarted,
    HotspotStopped,
    HotspotProblem,
    VpnDown,
    VpnUp,
    BlocklistFailed,
}

impl EventKind {
    pub const ALL: [EventKind; 10] = [
        EventKind::NewDevice,
        EventKind::DeviceConnected,
        EventKind::DeviceDisconnected,
        EventKind::DeviceBlocked,
        EventKind::HotspotStarted,
        EventKind::HotspotStopped,
        EventKind::HotspotProblem,
        EventKind::VpnDown,
        EventKind::VpnUp,
        EventKind::BlocklistFailed,
    ];

    pub fn label(&self) -> &'static str {
        match self {
            EventKind::NewDevice => "A new device joins",
            EventKind::DeviceConnected => "A device connects",
            EventKind::DeviceDisconnected => "A device disconnects",
            EventKind::DeviceBlocked => "A blocked device tries to join",
            EventKind::HotspotStarted => "A hotspot starts",
            EventKind::HotspotStopped => "A hotspot stops",
            EventKind::HotspotProblem => "A hotspot has a problem",
            EventKind::VpnDown => "The VPN goes down",
            EventKind::VpnUp => "The VPN comes back",
            EventKind::BlocklistFailed => "Updating block lists fails",
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            EventKind::NewDevice => "new-device",
            EventKind::DeviceConnected => "device-connected",
            EventKind::DeviceDisconnected => "device-disconnected",
            EventKind::DeviceBlocked => "device-blocked",
            EventKind::HotspotStarted => "hotspot-started",
            EventKind::HotspotStopped => "hotspot-stopped",
            EventKind::HotspotProblem => "hotspot-problem",
            EventKind::VpnDown => "vpn-down",
            EventKind::VpnUp => "vpn-up",
            EventKind::BlocklistFailed => "blocklist-failed",
        }
    }

    /// Off unless chosen: connects and disconnects can be frequent.
    pub fn default_on(&self) -> bool {
        !matches!(self, EventKind::DeviceConnected | EventKind::DeviceDisconnected | EventKind::HotspotStarted)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Event {
    pub kind: EventKind,
    pub profile: Option<String>,
    pub mac: Option<String>,
    pub title: String,
    pub body: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct DomainCheck {
    pub domain: String,
    pub blocked: bool,
    /// The blocked entry that matches (the domain itself or a parent).
    pub matched: Option<String>,
    pub allowed_by: Option<String>,
    /// Names of lists containing the match, or "custom".
    pub sources: Vec<String>,
}

impl Status {
    pub fn session(&self, profile: &str) -> Option<&SessionStatus> {
        self.sessions.iter().find(|s| s.profile == profile)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct WifiIface {
    pub name: String,
    pub phy: String,
    /// Radio advertises a managed + AP interface combination.
    pub concurrent_ap: bool,
    pub max_channels: Option<u32>,
    /// The driver supports AP mode at all (needed for a dedicated adapter).
    #[serde(default)]
    pub ap_supported: bool,
    /// Currently connected as a client.
    #[serde(default)]
    pub connected: bool,
    #[serde(default)]
    pub uplink_freq: Option<u32>,
    /// Frequencies the radio may start transmitting on (not disabled, no-IR or radar).
    #[serde(default)]
    pub ap_freqs: Vec<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sharing {
    /// Hosts an AP and keeps the Wi-Fi connection.
    Yes,
    /// Can share in general, but not on the channel the uplink uses right now.
    NotOnThisChannel,
    /// Has AP mode, but only instead of a client connection.
    ApOnly,
    NoAp,
}

impl WifiIface {
    /// Whether this radio can run a hotspot while staying connected, and why.
    pub fn sharing(&self) -> (Sharing, String) {
        let ch = |f: u32| freq_to_channel(f).map_or(format!("{f} MHz"), |c| format!("channel {c}"));
        if !self.ap_supported && !self.concurrent_ap {
            return (Sharing::NoAp, "driver has no access point mode".into());
        }
        if !self.concurrent_ap {
            return (
                Sharing::ApOnly,
                "can be an access point only instead of a Wi-Fi connection; use it as a dedicated adapter".into(),
            );
        }
        let same_channel = self.max_channels.is_none_or(|n| n <= 1);
        if !same_channel {
            let n = self.max_channels.unwrap_or(2);
            return (Sharing::Yes, format!("hotspot and Wi-Fi connection together, up to {n} channels"));
        }
        match self.uplink_freq {
            Some(f) if !self.ap_freqs.is_empty() && !self.ap_freqs.contains(&f) => (
                Sharing::NotOnThisChannel,
                format!(
                    "the uplink's {} does not allow starting an AP (radar/no-IR); \
                     needs the uplink on 2.4 GHz (on-conflict force-2g) or a dedicated adapter",
                    ch(f)
                ),
            ),
            Some(f) => (Sharing::Yes, format!("hotspot and Wi-Fi connection together, on the uplink's {}", ch(f))),
            None => (Sharing::Yes, "hotspot and Wi-Fi connection together, on the same channel".into()),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Interfaces {
    pub wifi: Vec<WifiIface>,
    pub vpn: Vec<String>,
    #[serde(default)]
    pub vpns: Vec<VpnIface>,
    /// Existing Linux bridges, for bridged hotspots.
    #[serde(default)]
    pub bridges: Vec<BridgeInfo>,
    /// Wired Ethernet interfaces, which a bridge can be built on.
    #[serde(default)]
    pub wired: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct VpnIface {
    pub name: String,
    pub provider: String,
    /// Connected and carrying traffic.
    pub up: bool,
    /// Carries all traffic, not only some networks (e.g. Tailscale with an exit node).
    pub full_tunnel: bool,
    pub networks: Vec<String>,
    pub note: Option<String>,
}

impl VpnIface {
    pub fn label(&self) -> String {
        format!("{} ({})", self.name, self.provider)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct BridgeInfo {
    pub name: String,
    pub ports: Vec<String>,
}

#[zbus::proxy(
    interface = "org.apctl.Daemon1",
    default_service = "org.apctl.Daemon",
    default_path = "/org/apctl/Daemon"
)]
pub trait Daemon {
    fn status(&self) -> zbus::Result<String>;
    fn start(&self, profile: &str) -> zbus::Result<()>;
    fn stop(&self, profile: &str) -> zbus::Result<()>;
    fn stop_all(&self) -> zbus::Result<()>;
    fn set_route(&self, profile: &str, mode: &str) -> zbus::Result<()>;
    fn set_host_internet(&self, enabled: bool) -> zbus::Result<()>;
    fn get_profile(&self, name: &str) -> zbus::Result<String>;
    fn save_profile(&self, profile_json: &str) -> zbus::Result<String>;
    fn delete_profile(&self, name: &str) -> zbus::Result<()>;
    fn interfaces(&self) -> zbus::Result<String>;
    fn set_profile_adblock(&self, name: &str, enabled: bool) -> zbus::Result<()>;
    fn get_adblock(&self) -> zbus::Result<String>;
    fn set_adblock_config(&self, config_json: &str) -> zbus::Result<()>;
    fn update_blocklists(&self) -> zbus::Result<()>;
    fn check_domain(&self, domain: &str) -> zbus::Result<String>;
    fn get_metrics(&self, range: &str) -> zbus::Result<String>;
    fn reset_metrics(&self) -> zbus::Result<()>;
    fn set_host_adblock(&self, enabled: bool) -> zbus::Result<()>;
    fn wps_push_button(&self, profile: &str) -> zbus::Result<()>;
    fn wps_pin(&self, profile: &str, pin: &str) -> zbus::Result<()>;
    fn wps_cancel(&self, profile: &str) -> zbus::Result<()>;
    /// `rule_json` is a [`DeviceRule`]; one with nothing set removes the device's rule.
    fn set_device(&self, profile: &str, rule_json: &str) -> zbus::Result<()>;
    /// `list` is "blocked", "allowed" or "none".
    fn set_mac_access(&self, profile: &str, mac: &str, list: &str) -> zbus::Result<()>;
    fn get_usage(&self, range: &str) -> zbus::Result<String>;
    fn reset_usage(&self) -> zbus::Result<()>;

    #[zbus(signal)]
    fn status_changed(&self) -> zbus::Result<()>;
    /// `event_json` is an [`Event`].
    #[zbus(signal)]
    fn hotspot_event(&self, event_json: &str) -> zbus::Result<()>;
}

pub fn parse<T: for<'de> Deserialize<'de>>(json: &str) -> Result<T, String> {
    serde_json::from_str(json)
        .map_err(|e| format!("unexpected reply from apctld ({e}); if you just upgraded, run: sudo systemctl restart apctld"))
}

/// Strips the D-Bus error name zbus puts in front of the daemon's message.
pub fn error_text(e: &zbus::Error) -> String {
    match e {
        zbus::Error::MethodError(name, Some(msg), _) => {
            if name.as_str() == "org.freedesktop.DBus.Error.ServiceUnknown" {
                "apctld is not running (systemctl start apctld)".into()
            } else {
                msg.clone()
            }
        }
        zbus::Error::FDO(e) => match e.as_ref() {
            zbus::fdo::Error::ServiceUnknown(_) => "apctld is not running (systemctl start apctld)".into(),
            zbus::fdo::Error::AccessDenied(m) | zbus::fdo::Error::Failed(m) | zbus::fdo::Error::InvalidArgs(m) => m.clone(),
            other => other.to_string(),
        },
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channels() {
        assert_eq!(freq_to_channel(2412), Some(1));
        assert_eq!(freq_to_channel(2484), Some(14));
        assert_eq!(freq_to_channel(5180), Some(36));
        assert_eq!(channel_to_freq(6, Band::Auto), Some(2437));
        assert_eq!(channel_to_freq(149, Band::G5), Some(5745));
        assert_eq!(channel_to_freq(36, Band::G2), None);
    }

    #[test]
    fn wifi_sharing() {
        let mut w = WifiIface {
            name: "wlan0".into(),
            phy: "phy0".into(),
            concurrent_ap: true,
            max_channels: Some(1),
            ap_supported: true,
            connected: true,
            uplink_freq: Some(2437),
            ap_freqs: vec![2412, 2437, 5180],
        };
        assert_eq!(w.sharing().0, Sharing::Yes);
        w.uplink_freq = Some(5500);
        assert_eq!(w.sharing().0, Sharing::NotOnThisChannel);
        assert!(w.sharing().1.contains("channel 100"));
        w.max_channels = Some(2);
        assert_eq!(w.sharing().0, Sharing::Yes);
        w.concurrent_ap = false;
        assert_eq!(w.sharing().0, Sharing::ApOnly);
        w.ap_supported = false;
        assert_eq!(w.sharing().0, Sharing::NoAp);
    }

    #[test]
    fn security_strength() {
        use SecurityStrength::*;
        let mut p = Profile::new("t", "x", "longenough123");
        assert_eq!(p.strength().0, Strong);
        p.passphrase = "short123".into();
        assert_eq!(p.strength().0, Weak);
        p.security = Security::Wpa3;
        assert_eq!(p.strength().0, Strong);
        p.security = Security::Legacy;
        p.passphrase = "longenough123".into();
        assert_eq!(p.strength().0, Weak);
        p.security = Security::Open;
        assert_eq!(p.strength().0, None);
        let mut s = Profile::new("t", "x", "short123").summary(false);
        assert_eq!(s.strength(), assess_security(Security::Wpa2, 0));
        s.strength = Option::None;
        assert_eq!(s.strength().0, Strong);
    }

    #[test]
    fn profile_roundtrip_and_validation() {
        let mut p = Profile::new("home", "My AP", "supersecret");
        p.address = Some("10.77.3.1/24".parse().unwrap());
        p.validate().unwrap();
        let j = serde_json::to_string(&p).unwrap();
        assert_eq!(serde_json::from_str::<Profile>(&j).unwrap(), p);
        p.passphrase = "short".into();
        assert!(p.validate().is_err());
        p.security = Security::Open;
        p.validate().unwrap();
        p.address = Some("10.77.3.0/24".parse().unwrap());
        assert!(p.validate().is_err());
    }

    #[test]
    fn reservations_validate() {
        let mut p = Profile::new("home", "AP", "password1");
        p.address = Some("10.77.0.1/24".parse().unwrap());
        p.reservations.push(Reservation { mac: "aa:bb:cc:dd:ee:01".into(), ip: "10.77.0.50".parse().unwrap(), hostname: Some("nas".into()) });
        p.dns_records.push(DnsRecord { name: "printer.office".into(), ip: "192.168.1.9".parse().unwrap() });
        p.validate().unwrap();
        let mut bad = p.clone();
        bad.reservations[0].ip = "10.77.1.5".parse().unwrap();
        assert!(bad.validate().is_err());
        let mut bad = p.clone();
        bad.reservations[0].mac = "AA:BB:CC:DD:EE:01".into();
        assert!(bad.validate().is_err());
        let mut bad = p.clone();
        bad.reservations[0].hostname = Some("my.nas".into());
        assert!(bad.validate().is_err());
        assert_eq!(normalize_mac("AA-BB-CC-DD-EE-0F").as_deref(), Some("aa:bb:cc:dd:ee:0f"));
        assert_eq!(normalize_mac("zz:bb:cc:dd:ee:0f"), None);
    }

    #[test]
    fn qr_payload() {
        let mut p = Profile::new("x", "Café;Net", "pa:ss\\w,\"d");
        assert_eq!(p.wifi_qr_payload(), "WIFI:T:WPA;S:Café\\;Net;P:pa\\:ss\\\\w\\,\\\"d;;");
        p.hidden = true;
        p.security = Security::Wpa3;
        assert!(p.wifi_qr_payload().starts_with("WIFI:T:SAE;") && p.wifi_qr_payload().ends_with("H:true;;"));
        p.security = Security::Open;
        assert_eq!(p.wifi_qr_payload(), "WIFI:T:nopass;S:Café\\;Net;H:true;;");
        p.wps = true;
        assert!(p.validate().is_err());
    }

    #[test]
    fn bundles() {
        let a = Profile::new("a", "A", "password1");
        let b = Profile::new("b", "B", "password2");
        let text = serde_json::to_string(&ProfileBundle::new(vec![a.clone(), b.clone()])).unwrap();
        assert_eq!(ProfileBundle::parse(&text).unwrap(), vec![a.clone(), b]);
        assert_eq!(ProfileBundle::parse(&serde_json::to_string(&a).unwrap()).unwrap(), vec![a.clone()]);
        assert_eq!(ProfileBundle::parse(&serde_json::to_string(&vec![a.clone()]).unwrap()).unwrap(), vec![a]);
        assert!(ProfileBundle::parse("[]").is_err());
        assert!(ProfileBundle::parse("{\"x\":1}").is_err());
    }

    #[test]
    fn adblock_defaults() {
        let c = AdblockConfig::default();
        c.validate().unwrap();
        assert!(c.lists.iter().any(|l| l.enabled && l.kind == ListKind::Allow));
        let mut old = AdblockConfig { lists: vec![c.lists[0].clone()], ..c.clone() };
        old.merge_catalog();
        assert_eq!(old.lists.len(), c.lists.len());
        assert!(!old.lists[1].enabled);
    }

    #[test]
    fn minimal_profile_defaults() {
        let p: Profile = serde_json::from_str(r#"{"name":"a","ssid":"b","passphrase":"12345678"}"#).unwrap();
        assert_eq!(p.route, RouteMode::Vpn);
        assert_eq!(p.iface, "wlan0");
        assert!(p.yield_to_uplink);
    }
}


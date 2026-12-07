use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use apctl_common::{
    channel_to_freq, freq_band, freq_to_channel, now_unix, Band, Client, ConflictPolicy, DeviceRule, Event, EventKind, Link,
    Profile, RouteMode, SessionState, SessionStatus, Sharing, Status,
};
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, watch};

use crate::adblock::Adblock;
use crate::host_dns::HostDns;
use crate::metrics::Metrics;
use crate::proc::QuerySink;
use crate::profiles::{allocate_address, overlaps, Store};
use crate::proc::{self, Managed};
use crate::usage::{local_midnight, Usage};
use crate::{conf, nft, sys, vpn};

pub const MAX_SLOTS: u8 = 64;
/// Below Tailscale's 5210-5270 and the rules other VPN clients add, so a hotspot's routing
/// decides even when this computer itself sends everything through a VPN.
const RULE_PRIO_BASE: u32 = 5100;
/// Rules for devices with their own route come before their hotspot's rule.
const DEVICE_PRIO_BASE: u32 = 5000;
/// Where earlier versions put them; cleaned up on start.
const LEGACY_PRIOS: [u32; 2] = [10000, 9000];
/// The main table without routes through VPNs, for "uplink, bypassing the VPN".
const UPLINK_TABLE: u32 = 6099;
const DEVICE_MARK_VPN: u32 = 0x4151_0000;
const DEVICE_MARK_MAIN: u32 = 0x4152_0000;
/// A device gone this long counts as disconnected; shorter gaps are reconnects.
const LEAVE_GRACE: Duration = Duration::from_secs(60);
const PROBLEM_REPEAT: Duration = Duration::from_secs(600);
const USAGE_SAVE: Duration = Duration::from_secs(300);
const TABLE_BASE: u32 = 6100;

pub fn is_our_table(t: &str) -> bool {
    t.parse::<u32>().is_ok_and(|t| t == UPLINK_TABLE || (TABLE_BASE..TABLE_BASE + MAX_SLOTS as u32).contains(&t))
}

/// What hotspot routing depends on outside the hotspot.
#[derive(Clone, Default)]
pub struct NetCtx {
    pub lan: Vec<(String, Ipv4Net)>,
    pub vpns: Vec<vpn::Tunnel>,
}
const YIELD_WINDOW: Duration = Duration::from_secs(20);
const FORCE_2G_WINDOW: Duration = Duration::from_secs(35);
const YIELD_RETRY: Duration = Duration::from_secs(120);
const MAX_IDLE_YIELDS: u32 = 3;
/// After resume, hotspots on the uplink's card wait this long for Wi-Fi to reconnect.
const RESUME_GRACE: Duration = Duration::from_secs(60);
/// How often a VPN-routed hotspot re-reads the VPN's DNS settings.
const VPN_DNS_CHECK: Duration = Duration::from_secs(15);
const BAD_FREQ_TTL: Duration = Duration::from_secs(600);
const ADBLOCK_CHECK: Duration = Duration::from_secs(1800);
const MARK_BASE: u32 = 0x4150_0000;
const DNS_CHECK: Duration = Duration::from_secs(30);
const DNS_PROBE_NAME: &str = "connectivitycheck.gstatic.com";
const MDNS_RETRY: Duration = Duration::from_secs(600);
const METRICS_SAVE: Duration = Duration::from_secs(300);

type NameCache = std::sync::Arc<std::sync::Mutex<HashMap<String, (Option<String>, Instant, bool)>>>;

pub struct Paths {
    pub config: PathBuf,
    pub profiles: PathBuf,
    pub run: PathBuf,
    pub state: PathBuf,
}

impl Paths {
    pub fn from_env() -> Self {
        let get = |k: &str, d: &str| PathBuf::from(std::env::var(k).unwrap_or_else(|_| d.into()));
        let config = get("APCTL_CONFIG_DIR", "/etc/apctl");
        Paths {
            profiles: std::env::var("APCTL_PROFILE_DIR").map(PathBuf::from).unwrap_or_else(|_| config.join("profiles")),
            config,
            run: get("APCTL_RUN_DIR", "/run/apctl"),
            state: get("APCTL_STATE_DIR", "/var/lib/apctl"),
        }
    }
    fn restore_file(&self) -> PathBuf {
        self.state.join("restore.json")
    }
    fn forward_file(&self) -> PathBuf {
        self.run.join("ip_forward.orig")
    }
}

/// Changes made outside our own objects that must be undone, persisted for crash recovery.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RestoreAction {
    NmBand { profile: String, uuid: String, band: String },
    NmConnect { profile: String, iface: String },
    /// A dedicated adapter goes back to being a normal NetworkManager-managed client.
    ReleaseAdapter { profile: String, iface: String },
}

impl RestoreAction {
    fn profile(&self) -> &str {
        match self {
            RestoreAction::NmBand { profile, .. }
            | RestoreAction::NmConnect { profile, .. }
            | RestoreAction::ReleaseAdapter { profile, .. } => profile,
        }
    }

    async fn run(&self) {
        match self {
            RestoreAction::NmBand { uuid, band, .. } => {
                log::info!("restoring band '{band}' on connection {uuid}");
                match sys::nm::set_band(uuid, band).await {
                    Ok(()) => sys::nm::reactivate(uuid),
                    Err(e) => log::warn!("{e:#}"),
                }
            }
            RestoreAction::NmConnect { iface, .. } => {
                log::info!("reconnecting {iface}");
                sys::nm::connect(iface);
            }
            RestoreAction::ReleaseAdapter { iface, .. } => {
                if !sys::iface_exists(iface) {
                    return;
                }
                log::info!("handing {iface} back to NetworkManager");
                let _ = sys::run("ip", &["addr", "flush", "dev", iface]).await;
                let _ = sys::run("ip", &["link", "set", iface, "down"]).await;
                let _ = sys::run("iw", &["dev", iface, "set", "type", "managed"]).await;
                if sys::nm::available().await {
                    let _ = sys::run("nmcli", &["device", "set", iface, "managed", "yes"]).await;
                }
            }
        }
    }
}

/// What a session remembers to notice changes: joins and leaves, state, VPN, counters.
#[derive(Default)]
struct Tracking {
    outbox: Vec<Event>,
    announced: bool,
    last_problem: Option<(String, Instant)>,
    vpn_up: Option<bool>,
    present: Vec<String>,
    leaving: HashMap<String, Instant>,
    /// Devices on their first connection to this hotspot.
    fresh: std::collections::HashSet<String>,
    /// MAC lists hostapd has now: (allowed, blocked).
    acl: Option<(Vec<String>, Vec<String>)>,
    blocked_seen: HashMap<String, Instant>,
    /// Device routing rules in place: (mark, table).
    dev_rules: Vec<(u32, String)>,
    table_used: bool,
}

pub struct Session {
    x: Tracking,
    pub profile: Profile,
    pub slot: u8,
    pub ap_iface: String,
    pub address: Ipv4Net,
    pub route: RouteMode,
    state: SessionState,
    message: Option<String>,
    hostapd: Option<(Managed, u32)>,
    hostapd_events: Option<mpsc::UnboundedReceiver<String>>,
    wps_state: Option<(String, Instant)>,
    dnsmasq: Option<Managed>,
    /// Rules at the hotspot priority as (selector, table); None forces a rewrite.
    rules: Option<Vec<(String, String)>>,
    uplink: Option<Link>,
    had_link: bool,
    ever_linked: bool,
    idle_yields: u32,
    last_yield: Option<Instant>,
    yield_until: Option<Instant>,
    retry_at: Option<Instant>,
    failures: u32,
    last_target: Option<u32>,
    bad_freqs: HashMap<u32, Instant>,
    radio_off: bool,
    route_gen: u32,
    idle_since: Option<Instant>,
    dns_problem: Option<String>,
    last_dns_check: Option<Instant>,
    dns_timeouts: u32,
    sink: QuerySink,
    /// When the hotspot domain was last checked in the host resolver.
    zone_check: Option<Instant>,
    vpn_dns: Option<sys::VpnDns>,
    vpn_dns_check: Option<Instant>,
    vpn_dns_route: Option<RouteMode>,
    mdns: NameCache,
    names_hosts: String,
    usable_freqs: Option<Vec<u32>>,
    forced_2g: bool,
    standalone: bool,
    /// ifindex of a dedicated adapter when it was prepared; replugging gives a new one.
    prepared: Option<u32>,
    clients: Vec<Client>,
    run_dir: PathBuf,
}

impl Session {
    fn prio(&self) -> u32 {
        RULE_PRIO_BASE + self.slot as u32
    }
    fn table(&self) -> u32 {
        TABLE_BASE + self.slot as u32
    }
    fn mark(&self) -> u32 {
        MARK_BASE | (self.slot as u32) << 8 | (self.route_gen & 0xff)
    }
    fn set(&mut self, state: SessionState, msg: Option<String>) {
        if self.state != state || self.message != msg {
            match &msg {
                Some(m) => log::info!("{}: {:?}: {m}", self.profile.name, state),
                None => log::info!("{}: {:?}", self.profile.name, state),
            }
        }
        if state == SessionState::Running && !self.x.announced {
            self.x.announced = true;
            let body = format!("\"{}\" is on", self.profile.ssid);
            self.event(EventKind::HotspotStarted, None, "Hotspot started", body);
        }
        if state == SessionState::Error {
            // Retry countdowns would make every message new; compare without them.
            let m = msg.clone().unwrap_or_default();
            let key = m.split("; retrying").next().unwrap_or_default().to_string();
            if self.x.last_problem.as_ref().is_none_or(|(k, t)| *k != key || t.elapsed() >= PROBLEM_REPEAT) {
                self.x.last_problem = Some((key, Instant::now()));
                self.event(EventKind::HotspotProblem, None, "Hotspot problem", m);
            }
        }
        self.state = state;
        self.message = msg;
    }

    fn event(&mut self, kind: EventKind, mac: Option<&str>, title: &str, body: String) {
        self.x.outbox.push(Event {
            kind,
            profile: Some(self.profile.name.clone()),
            mac: mac.map(String::from),
            title: format!("{} · {}", title, self.profile.name),
            body,
        });
    }

    fn device_mark(&self, route: RouteMode) -> Option<u32> {
        match route {
            RouteMode::Vpn => Some(DEVICE_MARK_VPN | self.slot as u32),
            RouteMode::Uplink => Some(DEVICE_MARK_MAIN | self.slot as u32),
            RouteMode::Local => None,
        }
    }

    fn device_prio(&self) -> u32 {
        DEVICE_PRIO_BASE + self.slot as u32
    }

    /// Devices sending through a route other than the hotspot's.
    fn routed_devices(&self) -> impl Iterator<Item = (&DeviceRule, RouteMode)> {
        let now = now_unix();
        self.profile
            .devices
            .iter()
            .filter(move |d| !d.paused(now))
            .filter_map(|d| d.route.filter(|r| *r != RouteMode::Local).map(|r| (d, r)))
    }

    /// The VPN table also serves devices that use the VPN on a hotspot routed otherwise.
    fn needs_vpn_table(&self) -> bool {
        self.route == RouteMode::Vpn || self.routed_devices().any(|(_, r)| r == RouteMode::Vpn)
    }

    fn tunnel<'a>(&self, vpns: &'a [vpn::Tunnel]) -> Option<&'a vpn::Tunnel> {
        vpn::find(vpns, &self.profile.vpn_iface)
    }

    /// Writes hostapd's MAC lists and, while it runs, pushes changes into it. Devices no
    /// longer allowed are disconnected.
    async fn apply_acl(&mut self) {
        let allowed = self.profile.allowed_macs.clone();
        let blocked = self.profile.blocked_macs.clone();
        let _ = write_private(&self.run_dir.join(conf::ACCEPT_FILE), &conf::mac_file(&allowed));
        let _ = write_private(&self.run_dir.join(conf::DENY_FILE), &conf::mac_file(&blocked));
        if self.hostapd.is_none() || self.x.acl.as_ref() == Some(&(allowed.clone(), blocked.clone())) {
            return;
        }
        let mut cmds = vec!["DENY_ACL CLEAR".to_string(), "ACCEPT_ACL CLEAR".to_string()];
        cmds.extend(blocked.iter().map(|m| format!("DENY_ACL ADD_MAC {m}")));
        cmds.extend(allowed.iter().map(|m| format!("ACCEPT_ACL ADD_MAC {m}")));
        for c in &cmds {
            if let Err(e) = self.hostapd_cmd(c).await {
                log::warn!("{}: {c}: {e:#}", self.profile.name);
            }
        }
        let kick: Vec<String> = self
            .clients
            .iter()
            .map(|c| c.mac.clone())
            .filter(|m| self.profile.is_blocked(m) || (self.profile.mac_allow_only && !self.profile.is_allowed(m)))
            .collect();
        for m in kick {
            log::info!("{}: disconnecting {m}, not allowed by the MAC filter", self.profile.name);
            let _ = self.hostapd_cmd(&format!("DEAUTHENTICATE {m}")).await;
        }
        self.x.acl = Some((allowed, blocked));
    }
    fn reset_attempts(&mut self) {
        self.failures = 0;
        self.retry_at = None;
        self.bad_freqs.clear();
    }

    fn ap_freq(&self) -> Option<u32> {
        self.hostapd.as_ref().map(|h| h.1)
    }

    async fn stop_ap(&mut self) {
        if let Some((h, _)) = self.hostapd.take() {
            h.stop().await;
        }
        self.clients.clear();
    }

    /// Follows the VPN's DNS while routing through it; a change rewrites dnsmasq's config.
    async fn refresh_vpn_dns(&mut self) {
        let route_changed = self.vpn_dns_route != Some(self.route);
        if !route_changed && self.vpn_dns_check.is_some_and(|t| t.elapsed() < VPN_DNS_CHECK) {
            return;
        }
        self.vpn_dns_check = Some(Instant::now());
        self.vpn_dns_route = Some(self.route);
        let wanted = self.route == RouteMode::Vpn && self.profile.vpn_dns && sys::iface_exists(&self.profile.vpn_iface);
        let found = if wanted { sys::vpn_dns(&self.profile.vpn_iface).await } else { None };
        if found == self.vpn_dns {
            return;
        }
        match &found {
            Some(v) => log::info!("{}: clients use the VPN's DNS: {}", self.profile.name, v.summary()),
            None => log::info!("{}: clients use the profile's DNS servers", self.profile.name),
        }
        self.vpn_dns = found;
        self.stop_dnsmasq().await;
    }

    async fn pause_for_sleep(&mut self) {
        self.stop_ap().await;
        self.stop_dnsmasq().await;
        self.prepared = None;
        if !self.profile.dedicated && sys::iface_exists(&self.ap_iface) {
            if let Err(e) = sys::run("iw", &["dev", &self.ap_iface, "del"]).await {
                log::warn!("{}: removing {} before sleep: {e:#}", self.profile.name, self.ap_iface);
            }
        }
        self.set(SessionState::Waiting, Some("paused while the computer sleeps".into()));
    }

    async fn stop_dnsmasq(&mut self) {
        if let Some(d) = self.dnsmasq.take() {
            d.stop().await;
        }
    }

    /// Takes over a dedicated adapter: away from NetworkManager, with the gateway address.
    async fn prepare_adapter(&mut self) -> Result<()> {
        let iface = self.ap_iface.clone();
        if sys::nm::available().await {
            sys::nm::set_unmanaged(&iface).await;
        }
        let _ = sys::run("ip", &["link", "set", &iface, "down"]).await;
        let _ = sys::run("iw", &["dev", &iface, "set", "type", "__ap"]).await;
        sys::run("ip", &["addr", "flush", "dev", &iface]).await?;
        if !self.profile.bridged {
            sys::run("ip", &["addr", "add", &self.address.to_string(), "dev", &iface]).await?;
        }
        self.prepared = sys::ifindex(&iface);
        self.rules = None;
        log::info!("{}: using {iface} as a dedicated access point", self.profile.name);
        Ok(())
    }

    async fn create_iface(&mut self) -> Result<()> {
        let mac = sys::mac_of(&self.profile.iface).map(|m| sys::derive_ap_mac(m, self.slot));
        let mut args = vec!["dev", &self.profile.iface, "interface", "add", &self.ap_iface, "type", "__ap"];
        if let Some(mac) = &mac {
            args.extend(["addr", mac.as_str()]);
        }
        sys::run("iw", &args).await.context("creating the virtual AP interface")?;
        if sys::nm::available().await {
            sys::nm::set_unmanaged(&self.ap_iface).await;
        }
        let addr = self.address.to_string();
        sys::run("ip", &["addr", "flush", "dev", &self.ap_iface]).await?;
        if !self.profile.bridged {
            sys::run("ip", &["addr", "add", &addr, "dev", &self.ap_iface]).await?;
        }
        self.rules = None;
        Ok(())
    }

    async fn restart_dnsmasq(&mut self, adblock: Option<&Path>) -> Result<()> {
        self.stop_dnsmasq().await;
        self.ensure_dnsmasq(adblock).await
    }

    /// Points the per-hotspot servers-file at the compiled blocklist, or empties it.
    fn sync_blocklist(&self, compiled: Option<&Path>) -> Result<()> {
        let path = self.run_dir.join("blocklist.conf");
        let _ = std::fs::remove_file(&path);
        match compiled.filter(|_| self.profile.adblock) {
            Some(c) => std::os::unix::fs::symlink(c, &path)?,
            None => std::fs::write(&path, "")?,
        }
        Ok(())
    }

    /// Applies blocklist changes without dropping DHCP or DNS.
    fn reload_blocklist(&mut self, compiled: Option<&Path>) {
        if let Err(e) = self.sync_blocklist(compiled) {
            log::warn!("{}: blocklist: {e:#}", self.profile.name);
        }
        if let Some(d) = &self.dnsmasq {
            d.signal(libc::SIGHUP);
        }
        self.last_dns_check = None;
    }

    async fn check_dns(&mut self, adblock: Option<&Path>) {
        self.last_dns_check = Some(Instant::now());
        let gw = self.address.addr();
        let local = format!("gateway.{}", self.profile.domain);
        let problem = if sys::dns_probe(gw, &local, Duration::from_secs(2)).await.is_err() {
            self.dns_timeouts += 1;
            if self.dns_timeouts >= 2 {
                log::warn!("{}: dnsmasq stopped answering, restarting it", self.profile.name);
                self.dns_timeouts = 0;
                if let Err(e) = self.restart_dnsmasq(adblock).await {
                    log::warn!("{}: dnsmasq: {e:#}", self.profile.name);
                }
                self.last_dns_check = None;
            }
            Some("the hotspot's DNS resolver is not answering".to_string())
        } else {
            self.dns_timeouts = 0;
            match sys::dns_probe(gw, DNS_PROBE_NAME, Duration::from_secs(4)).await {
                Ok((0, n)) if n > 0 => None,
                _ if self.route == RouteMode::Local => None,
                _ if self.route == RouteMode::Vpn && !sys::iface_exists(&self.profile.vpn_iface) => {
                    Some(format!("{} is down, so names cannot be resolved", self.profile.vpn_iface))
                }
                Ok((3, _)) | Ok((0, _)) => Some(format!("{DNS_PROBE_NAME} does not resolve; devices may report no internet")),
                _ if self.profile.dns.is_empty() => Some("no upstream DNS servers configured".into()),
                _ => {
                    let servers: Vec<String> = self.profile.dns.iter().map(|d| d.to_string()).collect();
                    let via = match self.route {
                        RouteMode::Vpn => format!("through {}", self.profile.vpn_iface),
                        _ => "through the uplink".into(),
                    };
                    Some(format!("DNS servers {} are unreachable {via}", servers.join(", ")))
                }
            }
        };
        if problem != self.dns_problem {
            match &problem {
                Some(p) => log::warn!("{}: DNS: {p}", self.profile.name),
                None => log::info!("{}: DNS working", self.profile.name),
            }
        }
        self.dns_problem = problem;
    }

    async fn ensure_dnsmasq(&mut self, adblock: Option<&Path>) -> Result<()> {
        if let Some(d) = self.dnsmasq.as_mut() {
            if d.alive() {
                return Ok(());
            }
            log::warn!("{}: dnsmasq exited: {}", self.profile.name, d.last_output());
            self.dnsmasq = None;
        }
        let run_dir = self.run_dir.to_string_lossy().into_owned();
        let path = self.run_dir.join("dnsmasq.conf");
        self.sync_blocklist(adblock)?;
        std::fs::write(&path, conf::dnsmasq(&self.profile, &self.ap_iface, &self.address, &run_dir, self.vpn_dns.as_ref()))?;
        self.last_dns_check = None;
        let hosts = self.run_dir.join("names.hosts");
        if !hosts.exists() {
            std::fs::write(&hosts, &self.names_hosts)?;
        }
        let tag = format!("{}/dnsmasq", self.profile.name);
        self.dnsmasq = Some(proc::dnsmasq(&path.to_string_lossy(), &tag, Some(self.sink.clone())).await?);
        Ok(())
    }

    async fn start_ap(&mut self, freq: u32) -> Result<()> {
        self.x.acl = None;
        self.apply_acl().await;
        self.x.acl = Some((self.profile.allowed_macs.clone(), self.profile.blocked_macs.clone()));
        let ctrl = self.run_dir.join("hostapd");
        let path = self.run_dir.join("hostapd.conf");
        let body = conf::hostapd(&self.profile, &self.ap_iface, freq, &ctrl.to_string_lossy());
        write_private(&path, &body)?;
        let tag = format!("{}/hostapd", self.profile.name);
        let (h, events) = proc::hostapd(&path.to_string_lossy(), &tag).await?;
        self.hostapd = Some((h, freq));
        self.hostapd_events = Some(events);
        Ok(())
    }

    /// Keeps the policy routing for the current mode in place. Routes bound to the AP or
    /// VPN interface vanish whenever it goes down, so this runs every tick.
    ///
    /// The hotspot's own table holds its subnet, home network routes and the VPN's routes in
    /// front of an unreachable default, so nothing leaks past a VPN that drops.
    async fn ensure_routes(&mut self, net: &NetCtx) -> Result<()> {
        let prio = self.prio().to_string();
        let table = self.table().to_string();
        let uplink = UPLINK_TABLE.to_string();
        let subnet = self.address.trunc().to_string();
        let prios = sys::rule_priorities().await;
        let bridged = self.profile.bridged;
        let lan: Vec<(String, Ipv4Net)> =
            if self.profile.home_network { net.lan.iter().map(|(i, n)| (i.clone(), n.trunc())).collect() } else { Vec::new() };
        let use_table = !bridged && (self.needs_vpn_table() || (self.route == RouteMode::Local && !lan.is_empty()));

        let mut want_rules: Vec<(String, String)> = Vec::new();
        if !bridged {
            // Replies to devices must not follow a VPN's catch-all rule (Tailscale exit nodes).
            want_rules.push((format!("to {subnet}"), "main".into()));
            match self.route {
                RouteMode::Vpn => want_rules.push((format!("from {subnet}"), table.clone())),
                RouteMode::Uplink => want_rules.push((format!("from {subnet}"), uplink.clone())),
                RouteMode::Local if use_table => want_rules.push((format!("from {subnet}"), table.clone())),
                RouteMode::Local => {}
            }
        }
        if self.rules.as_ref() != Some(&want_rules) || prios.contains(&self.prio()) == want_rules.is_empty() {
            del_rules(self.prio()).await;
            for (sel, lookup) in &want_rules {
                let mut args = vec!["rule", "add"];
                args.extend(sel.split_whitespace());
                args.extend(["lookup", lookup.as_str(), "priority", prio.as_str()]);
                sys::run("ip", &args).await?;
            }
            self.rules = Some(want_rules);
        }

        let mut want_dev: Vec<(u32, String)> = if bridged {
            Vec::new()
        } else {
            self.routed_devices()
                .filter_map(|(_, r)| Some((self.device_mark(r)?, if r == RouteMode::Vpn { table.clone() } else { uplink.clone() })))
                .collect()
        };
        want_dev.sort();
        want_dev.dedup();
        if want_dev != self.x.dev_rules || prios.contains(&self.device_prio()) == want_dev.is_empty() {
            del_rules(self.device_prio()).await;
            let dprio = self.device_prio().to_string();
            for (mark, lookup) in &want_dev {
                sys::run("ip", &["rule", "add", "fwmark", &format!("{mark:#x}"), "lookup", lookup, "priority", &dprio]).await?;
            }
            self.x.dev_rules = want_dev;
        }

        if !use_table {
            if self.x.table_used {
                let _ = sys::run("ip", &["route", "flush", "table", &table]).await;
                self.x.table_used = false;
            }
            return Ok(());
        }
        self.x.table_used = true;
        let mut want = vec![
            sys::RouteSpec { typ: Some("unreachable".into()), dev: None, metric: 4096, ..sys::RouteSpec::dev("default", "") },
            sys::RouteSpec::dev(subnet.clone(), self.ap_iface.clone()),
        ];
        for (dev, n) in &lan {
            want.push(sys::RouteSpec::dev(n.to_string(), dev.clone()));
        }
        if self.needs_vpn_table() {
            if let Some(t) = self.tunnel(&net.vpns).filter(|t| t.admin_up) {
                let via = |g: Option<std::net::Ipv4Addr>| g.map(|g| g.to_string());
                if t.full {
                    want.push(sys::RouteSpec { via: via(t.gateway), ..sys::RouteSpec::dev("default", t.name.clone()) });
                }
                for r in t.nets.iter().filter(|r| !lan.iter().any(|(_, n)| *n == r.dst)) {
                    want.push(sys::RouteSpec { via: via(r.gateway), ..sys::RouteSpec::dev(r.dst.to_string(), t.name.clone()) });
                }
            }
        }
        sys::sync_table(&table, &want).await;
        Ok(())
    }

    async fn hostapd_cmd(&self, cmd: &str) -> Result<String> {
        if self.hostapd.is_none() {
            bail!("the hotspot is not running");
        }
        proc::hostapd_ctrl(&self.run_dir.join("hostapd"), &self.ap_iface, cmd).await
    }

    pub async fn wps(&mut self, cmd: &str) -> Result<()> {
        if !self.profile.wps {
            bail!("WPS is off for this hotspot; enable it in the hotspot settings");
        }
        self.hostapd_cmd(cmd).await?;
        let state = if cmd == "WPS_CANCEL" { "cancelled" } else { "waiting" };
        self.wps_state = Some((state.into(), Instant::now()));
        log::info!("{}: WPS {}", self.profile.name, if state == "waiting" { "started" } else { state });
        Ok(())
    }

    /// Applies hostapd's WPS events; a push-button window lasts two minutes.
    fn drain_hostapd_events(&mut self) {
        let Some(rx) = self.hostapd_events.as_mut() else { return };
        let mut lines = Vec::new();
        while let Ok(line) = rx.try_recv() {
            lines.push(line);
        }
        for line in &lines {
            if let Some(mac) = denied_station(line) {
                if self.x.blocked_seen.get(&mac).is_none_or(|t| t.elapsed() >= PROBLEM_REPEAT) {
                    self.x.blocked_seen.insert(mac.clone(), Instant::now());
                    let why = if self.profile.is_blocked(&mac) { "is blocked" } else { "is not on the allowed list" };
                    self.event(EventKind::DeviceBlocked, Some(&mac), "Device turned away", format!("{mac} tried to join but {why}"));
                }
            }
        }
        for line in lines {
            let state = if line.contains("WPS-SUCCESS") || line.contains("WPS-REG-SUCCESS") {
                "connected"
            } else if line.contains("WPS-TIMEOUT") {
                "timed out"
            } else if line.contains("WPS-FAIL") || line.contains("WPS-OVERLAP-DETECTED") {
                "failed"
            } else if line.contains("WPS-CANCEL") {
                "cancelled"
            } else if line.contains("WPS-PBC-ACTIVE") {
                "waiting"
            } else {
                continue;
            };
            self.wps_state = Some((state.into(), Instant::now()));
        }
        if self.wps_state.as_ref().is_some_and(|(s, t)| {
            (s == "waiting" && t.elapsed() > Duration::from_secs(130)) || (s != "waiting" && t.elapsed() > Duration::from_secs(60))
        }) {
            self.wps_state = None;
        }
    }

    /// Makes a device rejoin so it picks up a changed reservation now, not at lease renewal.
    async fn reconnect_client(&self, mac: &str) {
        match self.hostapd_cmd(&format!("DEAUTHENTICATE {mac}")).await {
            Ok(_) => log::info!("{}: reconnecting {mac} to apply its reserved address", self.profile.name),
            Err(e) => log::warn!("{}: could not reconnect {mac} ({e:#}); it gets the new address at lease renewal", self.profile.name),
        }
    }

    async fn refresh_clients(&mut self, usage: &mut Usage) {
        if self.hostapd.is_none() {
            self.clients.clear();
            return;
        }
        let stations = sys::stations(&self.ap_iface).await;
        let now = now_unix();
        for st in &stations {
            usage.observe(&self.profile.name, &st.mac, st.tx_bytes, st.rx_bytes, now);
        }
        let present: Vec<String> = stations.iter().map(|st| st.mac.clone()).collect();
        usage.forget_absent(&self.profile.name, &present);
        let leases = std::fs::read_to_string(self.run_dir.join("leases")).unwrap_or_default();
        self.clients = sys::clients(stations, &leases);
        if self.profile.bridged {
            let neigh = sys::neighbors(&self.profile.bridge).await;
            for c in &mut self.clients {
                c.ip = neigh.iter().find(|(m, _)| *m == c.mac).map(|(_, ip)| *ip);
            }
        }
        let mut extra_names = String::new();
        let mut cache = self.mdns.lock().expect("mdns cache");
        let mut live: Vec<(String, std::net::Ipv4Addr)> = Vec::new();
        for c in &mut self.clients {
            let dhcp = c.hostname.take().and_then(|h| crate::mdns::sanitize(&h));
            let reserved = self.profile.reservation_for(&c.mac, dhcp.as_deref()).cloned();
            if let Some(r) = &reserved {
                c.reserved = true;
                c.ip = c.ip.or(Some(r.ip));
            }
            let (name, source) = if let Some(h) = reserved.as_ref().and_then(|r| r.hostname.clone()) {
                (Some(h), "reserved")
            } else if let Some(h) = dhcp {
                (Some(h), "dhcp")
            } else {
                let entry = cache.get(&c.mac).cloned();
                if let (Some(ip), false) = (c.ip, entry.as_ref().is_some_and(|e| e.2 || e.1.elapsed() < MDNS_RETRY)) {
                    cache.insert(c.mac.clone(), (entry.as_ref().and_then(|e| e.0.clone()), Instant::now(), true));
                    let (cache2, mac) = (self.mdns.clone(), c.mac.clone());
                    tokio::spawn(async move {
                        let name = crate::mdns::reverse_lookup(ip).await;
                        if let Some(n) = &name {
                            log::info!("mDNS: {mac} ({ip}) is {n}");
                        }
                        cache2.lock().expect("mdns cache").insert(mac, (name, Instant::now(), false));
                    });
                }
                (entry.and_then(|e| e.0), "mdns")
            };
            if let (Some(n), Some(ip)) = (&name, c.ip) {
                if !live.iter().any(|(x, _)| x == n) {
                    live.push((n.clone(), ip));
                }
            }
            c.name_source = name.as_ref().map(|_| source.to_string());
            c.hostname = name;
            c.rule = self.profile.device(&c.mac).cloned();
        }
        drop(cache);
        self.track_presence(usage);
        // Connected devices resolve to their current address; reserved names of absent
        // devices fall back to the reserved address.
        for r in &self.profile.reservations {
            if let Some(h) = &r.hostname {
                if !live.iter().any(|(x, _)| x == h) {
                    live.push((h.clone(), r.ip));
                }
            }
        }
        for (n, ip) in &live {
            extra_names.push_str(&format!("{ip} {n}.{} {n}\n", self.profile.domain));
        }
        if extra_names != self.names_hosts {
            self.names_hosts = extra_names;
            if std::fs::write(self.run_dir.join("names.hosts"), &self.names_hosts).is_ok() {
                if let Some(d) = &self.dnsmasq {
                    d.signal(libc::SIGHUP);
                }
            }
        }
    }

    /// Turns changes in the client list into join, new-device and leave events.
    fn track_presence(&mut self, usage: &mut Usage) {
        let now = Instant::now();
        let current: Vec<String> = self.clients.iter().map(|c| c.mac.clone()).collect();
        let joined: Vec<usize> = (0..self.clients.len()).filter(|i| !self.x.present.contains(&self.clients[*i].mac)).collect();
        for i in joined {
            let mac = self.clients[i].mac.clone();
            let back = self.x.leaving.remove(&mac).is_some();
            let fresh = usage.first_join(&self.profile.name, &mac);
            if fresh {
                self.x.fresh.insert(mac.clone());
            }
            if back {
                continue;
            }
            let who = describe(&self.clients[i]);
            if fresh {
                self.event(EventKind::NewDevice, Some(&mac), "New device", format!("{who} joined for the first time"));
            } else {
                self.event(EventKind::DeviceConnected, Some(&mac), "Device connected", who);
            }
        }
        for c in &mut self.clients {
            if let Some(n) = &c.hostname {
                usage.set_name(&self.profile.name, &c.mac, n);
            }
            c.new_device = self.x.fresh.contains(&c.mac);
        }
        for gone in self.x.present.iter().filter(|m| !current.contains(m)) {
            self.x.leaving.entry(gone.clone()).or_insert(now);
        }
        let left: Vec<String> = self.x.leaving.iter().filter(|(_, t)| t.elapsed() >= LEAVE_GRACE).map(|(m, _)| m.clone()).collect();
        for mac in left {
            self.x.leaving.remove(&mac);
            self.x.fresh.remove(&mac);
            let name = usage.name(&self.profile.name, &mac);
            let who = name.map_or(mac.clone(), |n| format!("{n} ({mac})"));
            self.event(EventKind::DeviceDisconnected, Some(&mac), "Device disconnected", who);
        }
        self.x.present = current;
    }

    async fn default_freq(&mut self) -> u32 {
        let p = &self.profile;
        if let Some(f) = p.channel.and_then(|c| channel_to_freq(c, p.band)) {
            return f;
        }
        let candidates: &[u32] = match p.band {
            Band::G5 => &[5180, 5200, 5220, 5240, 5745, 5765, 5785, 5805],
            _ => &[2437, 2412, 2462],
        };
        if self.usable_freqs.is_none() {
            let phy = sys::phy_of(&p.iface).unwrap_or_default();
            self.usable_freqs = Some(sys::usable_freqs(&phy).await);
        }
        let usable = self.usable_freqs.as_deref().unwrap_or(&[]);
        candidates
            .iter()
            .copied()
            .find(|f| usable.contains(f) && !self.bad_freqs.contains_key(f))
            .or_else(|| candidates.iter().copied().find(|f| !self.bad_freqs.contains_key(f)))
            .unwrap_or(candidates[0])
    }

    fn conflict(&self, link: &Link) -> Option<String> {
        let ch = freq_to_channel(link.freq).unwrap_or(0);
        match freq_band(link.freq) {
            None => Some(format!("Wi-Fi uplink is on {} MHz (6 GHz), where this radio cannot host an AP", link.freq)),
            Some(b) if self.profile.band != Band::Auto && b != self.profile.band => Some(format!(
                "Wi-Fi uplink is on {} GHz channel {ch}, but the profile requires {} GHz",
                b, self.profile.band
            )),
            Some(_) if self.bad_freqs.contains_key(&link.freq) => Some(format!(
                "the radio refused to host an AP on the uplink's channel {ch} (usually a no-IR regulatory restriction)"
            )),
            Some(_) => None,
        }
    }
}

fn describe(c: &Client) -> String {
    let name = c.hostname.clone().unwrap_or_else(|| "A device".into());
    match c.ip {
        Some(ip) => format!("{name} ({}, {ip})", c.mac),
        None => format!("{name} ({})", c.mac),
    }
}

/// hostapd reports MAC-filter refusals as "... STA <mac> ... not allowed ..." or
/// "Station <mac> not allowed to authenticate", depending on the version.
fn denied_station(line: &str) -> Option<String> {
    let l = line.to_ascii_lowercase();
    if !(l.contains("not allowed") || l.contains("denied") || l.contains("rejected by acl")) {
        return None;
    }
    l.split(|c: char| c.is_whitespace() || c == ',' || c == '=')
        .find_map(|w| apctl_common::normalize_mac(w).filter(|m| m.len() == 17 && w.len() == 17))
}

fn write_private(path: &std::path::Path, body: &str) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?;
    f.write_all(body.as_bytes())?;
    Ok(())
}

async fn uplink_routes(vpns: &[vpn::Tunnel]) -> Vec<sys::RouteSpec> {
    let names: Vec<&str> = vpns.iter().map(|t| t.name.as_str()).collect();
    let mut want: Vec<sys::RouteSpec> =
        sys::table_routes("main").await.into_iter().filter(|r| r.dev.as_deref().is_none_or(|d| !names.contains(&d))).collect();
    want.sort();
    want
}

async fn del_rules(prio: u32) {
    let p = prio.to_string();
    for _ in 0..8 {
        if !sys::run_logged("ip", &["rule", "del", "priority", &p]).await {
            break;
        }
    }
}

pub struct Daemon {
    pub paths: Paths,
    store: Store,
    pub profiles: BTreeMap<String, Profile>,
    pub sessions: BTreeMap<String, Session>,
    pub host_internet: bool,
    forward_owned: bool,
    last_ruleset: Option<String>,
    restore: Vec<RestoreAction>,
    warnings: Vec<String>,
    foreign_drop: Vec<String>,
    fw_patches: Vec<String>,
    fw_zone_wanted: Vec<String>,
    fw_zone_added: Vec<String>,
    fw_zone_check: Option<Instant>,
    fw_zone_errors: Vec<String>,
    input_patches: Vec<String>,
    input_check: Option<Instant>,
    last_fw_check: Option<Instant>,
    nft_error: Option<String>,
    default_iface: Option<String>,
    has_nm: bool,
    sleeping: bool,
    resume_hold_until: Option<Instant>,
    relay: crate::bcast_relay::Relay,
    reflector: crate::reflect::Reflector,
    status_tx: watch::Sender<Status>,
    pub adblock: Adblock,
    notes: HashMap<String, String>,
    update_tx: mpsc::UnboundedSender<bool>,
    pub metrics: std::sync::Arc<std::sync::Mutex<Metrics>>,
    query_tx: mpsc::UnboundedSender<(String, String)>,
    pub host: HostDns,
    last_metrics_save: Instant,
    last_adblock_check: Option<Instant>,
    pub usage: Usage,
    last_usage_save: Instant,
    event_tx: mpsc::UnboundedSender<Event>,
    /// Home network and VPNs, refreshed every tick.
    net: NetCtx,
    vpn_scan: vpn::Scanner,
    /// Routes copied into UPLINK_TABLE, while any hotspot routes.
    uplink_routes: Option<Vec<sys::RouteSpec>>,
}

impl Daemon {
    pub async fn new(
        paths: Paths,
        status_tx: watch::Sender<Status>,
        update_tx: mpsc::UnboundedSender<bool>,
        query_tx: mpsc::UnboundedSender<(String, String)>,
        event_tx: mpsc::UnboundedSender<Event>,
    ) -> Self {
        let store = Store::new(paths.profiles.clone());
        let profiles = store.load_all();
        log::info!("loaded {} profile(s) from {}", profiles.len(), paths.profiles.display());
        let has_nm = sys::nm::available().await;
        if !has_nm {
            log::warn!("NetworkManager not detected: uplink band switching is unavailable");
        }
        let adblock = Adblock::load(paths.config.join("adblock.toml"), paths.state.join("adblock"));
        let metrics = Metrics::load(&paths.state.join("metrics.json"), crate::adblock::now());
        let usage = Usage::load(&paths.state.join("usage.json"));
        Daemon {
            usage,
            last_usage_save: Instant::now(),
            event_tx,
            net: NetCtx::default(),
            vpn_scan: vpn::Scanner::default(),
            uplink_routes: None,
            adblock,
            notes: HashMap::new(),
            update_tx,
            metrics: std::sync::Arc::new(std::sync::Mutex::new(metrics)),
            query_tx,
            host: HostDns::new(paths.run.join("host"), &paths.state),
            last_metrics_save: Instant::now(),
            last_adblock_check: None,
            paths,
            store,
            profiles,
            sessions: BTreeMap::new(),
            host_internet: true,
            forward_owned: false,
            last_ruleset: None,
            restore: Vec::new(),
            warnings: Vec::new(),
            foreign_drop: Vec::new(),
            fw_patches: Vec::new(),
            fw_zone_wanted: Vec::new(),
            fw_zone_added: Vec::new(),
            fw_zone_check: None,
            fw_zone_errors: Vec::new(),
            input_patches: Vec::new(),
            input_check: None,
            last_fw_check: None,
            nft_error: None,
            default_iface: None,
            has_nm,
            sleeping: false,
            resume_hold_until: None,
            relay: Default::default(),
            reflector: Default::default(),
            status_tx,
        }
    }

    /// Removes anything a previous run may have left behind.
    pub async fn cleanup_stale(&mut self) {
        let _ = std::fs::create_dir_all(&self.paths.run);
        let _ = sys::run("nft", &["delete", "table", "inet", nft::TABLE]).await;
        sys::ipt::remove().await;
        sys::ipt::remove_input().await;
        sys::nft_patch::remove(sys::nft_patch::Hook::Input).await;
        sys::nft_patch::remove(sys::nft_patch::Hook::Forward).await;
        sys::firewalld::remove_stale().await;
        let ranges: Vec<std::ops::Range<u32>> = [RULE_PRIO_BASE, DEVICE_PRIO_BASE]
            .into_iter()
            .chain(LEGACY_PRIOS)
            .map(|b| b..b + MAX_SLOTS as u32)
            .collect();
        for p in sys::rule_priorities().await.into_iter().filter(|p| ranges.iter().any(|r| r.contains(p))) {
            del_rules(p).await;
        }
        let _ = sys::run("ip", &["route", "flush", "table", &UPLINK_TABLE.to_string()]).await;
        for t in TABLE_BASE..TABLE_BASE + MAX_SLOTS as u32 {
            let _ = sys::run("ip", &["route", "flush", "table", &t.to_string()]).await;
        }
        HostDns::cleanup_stale(&self.paths.state).await;
        for i in sys::list_ifaces().into_iter().filter(|i| i.starts_with("apctl")) {
            log::info!("removing stale interface {i}");
            if sys::run("iw", &["dev", &i, "del"]).await.is_err() {
                let _ = sys::run("ip", &["link", "del", &i]).await;
            }
        }
        if let Ok(s) = std::fs::read_to_string(self.paths.restore_file()) {
            let actions: Vec<RestoreAction> = serde_json::from_str(&s).unwrap_or_default();
            for a in &actions {
                a.run().await;
            }
            let _ = std::fs::remove_file(self.paths.restore_file());
        }
        if let Ok(v) = std::fs::read_to_string(self.paths.forward_file()) {
            let _ = sys::write_ip_forward(v.trim());
            let _ = std::fs::remove_file(self.paths.forward_file());
        }
    }

    fn save_restore(&self) {
        let _ = std::fs::create_dir_all(&self.paths.state);
        let path = self.paths.restore_file();
        if self.restore.is_empty() {
            let _ = std::fs::remove_file(path);
        } else if let Err(e) = std::fs::write(&path, serde_json::to_string_pretty(&self.restore).unwrap_or_default()) {
            log::warn!("writing {}: {e}", path.display());
        }
    }

    fn push_restore(&mut self, a: RestoreAction) {
        self.restore.push(a);
        self.save_restore();
    }

    async fn run_restore(&mut self, profile: &str) {
        let (mine, rest): (Vec<_>, Vec<_>) = self.restore.drain(..).partition(|a| a.profile() == profile);
        self.restore = rest;
        for a in mine.iter().rev() {
            a.run().await;
        }
        self.save_restore();
    }

    fn taken_addresses(&self, except: &str) -> Vec<Ipv4Net> {
        self.profiles.values().filter(|p| p.name != except).filter_map(|p| p.address).collect()
    }

    async fn assign_address(&self, p: &mut Profile) -> Result<()> {
        if p.address.is_none() {
            let mut taken = self.taken_addresses(&p.name);
            taken.extend(sys::main_routes().await.into_iter().filter(|r| !r.addr().is_loopback()));
            p.address = Some(allocate_address(&taken).ok_or_else(|| anyhow!("no free 10.77.x.0/24 subnet; set an address"))?);
        }
        Ok(())
    }

    pub async fn save_profile(&mut self, mut p: Profile) -> Result<Profile> {
        self.assign_address(&mut p).await?;
        p.validate().map_err(|e| anyhow!(e))?;
        let addr = p.address.expect("assigned above");
        if let Some(other) = self.profiles.values().find(|o| o.name != p.name && o.address.is_some_and(|a| overlaps(&a, &addr))) {
            bail!("subnet {} overlaps profile '{}'", addr.trunc(), other.name);
        }
        if let Some(r) = p.reservations.iter().find(|r| !addr.contains(&r.ip)) {
            bail!("reserved address {} is outside {}", r.ip, addr.trunc());
        }
        self.store.save(&p)?;
        self.profiles.insert(p.name.clone(), p.clone());
        let adblock_conf = self.adblock.compiled_if_present();
        if p.adblock {
            self.request_adblock_update(false);
        }
        if let Some(s) = self.sessions.get_mut(&p.name) {
            if only_service_changes(&s.profile, &p) {
                let run_dir = s.run_dir.to_string_lossy().into_owned();
                let vpn = s.vpn_dns.as_ref();
                let conf_changed = conf::dnsmasq(&s.profile, &s.ap_iface, &s.address, &run_dir, vpn)
                    != conf::dnsmasq(&p, &s.ap_iface, &s.address, &run_dir, vpn);
                s.vpn_dns_check = None;
                if s.route != p.route {
                    let old = s.mark();
                    s.route = p.route;
                    s.route_gen = s.route_gen.wrapping_add(1);
                    flush_flows(old).await;
                }
                let touched: Vec<std::net::Ipv4Addr> = s
                    .clients
                    .iter()
                    .filter(|c| s.profile.device(&c.mac) != p.device(&c.mac))
                    .filter_map(|c| c.ip)
                    .collect();
                let moved: Vec<String> = s
                    .clients
                    .iter()
                    .filter_map(|c| {
                        let r = p.reservation_for(&c.mac, c.hostname.as_deref())?;
                        (c.ip != Some(r.ip)).then(|| c.mac.clone())
                    })
                    .collect();
                s.profile = p.clone();
                s.zone_check = None;
                s.apply_acl().await;
                let net = self.net.clone();
                s.ensure_routes(&net).await?;
                for ip in touched {
                    flush_device(ip).await;
                }
                if conf_changed {
                    log::info!("{}: DNS/DHCP settings changed, restarting dnsmasq", p.name);
                    s.restart_dnsmasq(adblock_conf.as_deref()).await?;
                    for mac in moved {
                        s.reconnect_client(&mac).await;
                    }
                } else {
                    s.reload_blocklist(adblock_conf.as_deref());
                }
                self.apply_network().await;
            } else {
                log::info!("{}: profile changed, restarting", p.name);
                self.stop(&p.name).await;
                self.start(&p.name).await?;
            }
        }
        self.publish();
        Ok(p)
    }

    pub async fn delete_profile(&mut self, name: &str) -> Result<()> {
        if !self.profiles.contains_key(name) {
            bail!("no profile named '{name}'");
        }
        self.stop(name).await;
        self.store.delete(name)?;
        self.profiles.remove(name);
        Ok(())
    }

    pub async fn start(&mut self, name: &str) -> Result<()> {
        let mut p = self.profiles.get(name).cloned().ok_or_else(|| anyhow!("no profile named '{name}'"))?;
        if self.sessions.contains_key(name) {
            return Ok(());
        }
        if let Some(other) = self.sessions.values().find(|s| s.profile.iface == p.iface) {
            bail!("hotspot '{}' is already using {}; one AP per radio", other.profile.name, p.iface);
        }
        if p.bridged && !sys::is_bridge(&p.bridge) {
            bail!("bridge '{}' does not exist; create it first (see the hotspot settings for how)", p.bridge);
        }
        let mut missing = Vec::new();
        for prog in ["iw", "ip", "nft", "hostapd", "dnsmasq"].into_iter().filter(|x| !(p.bridged && *x == "dnsmasq")) {
            if !sys::has_program(prog).await {
                missing.push(prog);
            }
        }
        if !missing.is_empty() {
            bail!("missing required programs: {}", missing.join(", "));
        }
        if p.dedicated && p.iface == "auto" {
            p.iface = self.pick_spare_adapter().await?;
            log::info!("{name}: picked spare adapter {}", p.iface);
        }
        if !sys::iface_exists(&p.iface) {
            bail!("interface {} does not exist{}", p.iface, if p.dedicated { " (is the adapter plugged in?)" } else { "" });
        }
        let info = sys::wifi_info(&p.iface).await;
        if info.phy.is_empty() {
            bail!("{} is not a wireless interface", p.iface);
        }
        if p.dedicated {
            if !info.ap_supported {
                bail!("the driver of {} ({}) does not support access point mode", p.iface, info.phy);
            }
            if info.connected || sys::default_iface().await.as_deref() == Some(p.iface.as_str()) {
                bail!("{} is your current connection; a dedicated hotspot needs a separate adapter", p.iface);
            }
        } else if let (Sharing::ApOnly | Sharing::NoAp, why) = info.sharing() {
            bail!("{} ({}) cannot share its Wi-Fi connection: {why}", p.iface, info.phy);
        }
        if p.address.is_none() {
            self.assign_address(&mut p).await?;
            self.store.save(&p)?;
            self.profiles.insert(p.name.clone(), p.clone());
        }
        let address = p.address.expect("assigned above");
        let ours: Vec<Ipv4Net> = self.sessions.values().map(|s| s.address.trunc()).collect();
        if let Some(r) = sys::main_routes()
            .await
            .into_iter()
            .find(|r| overlaps(r, &address) && !ours.contains(&r.trunc()) && !r.addr().is_loopback())
        {
            bail!("subnet {} overlaps the existing route {r}; choose another address", address.trunc());
        }
        let slot = (0..MAX_SLOTS)
            .find(|n| !self.sessions.values().any(|s| s.slot == *n))
            .ok_or_else(|| anyhow!("too many active hotspots"))?;
        let run_dir = self.paths.run.join(name);
        std::fs::create_dir_all(&run_dir).with_context(|| format!("creating {}", run_dir.display()))?;
        let _ = std::fs::remove_file(run_dir.join("leases"));
        log::info!("{name}: starting on {} (slot {slot}, {address}, route {})", p.iface, p.route);
        self.notes.remove(name);
        if p.dedicated {
            self.push_restore(RestoreAction::ReleaseAdapter { profile: name.into(), iface: p.iface.clone() });
        }
        {
            let mut m = self.metrics.lock().expect("metrics");
            m.set_domain(name, &p.domain);
            m.ignore.insert(address.addr().to_string());
        }
        if p.adblock {
            self.request_adblock_update(false);
        }
        let ap_iface = if p.dedicated { p.iface.clone() } else { format!("apctl{slot}") };
        let s = Session {
            x: Tracking::default(),
            route: p.route,
            profile: p,
            slot,
            ap_iface,
            address,
            state: SessionState::Starting,
            message: None,
            hostapd: None,
            hostapd_events: None,
            wps_state: None,
            dnsmasq: None,
            rules: None,
            uplink: None,
            had_link: false,
            ever_linked: false,
            idle_yields: 0,
            last_yield: None,
            yield_until: None,
            retry_at: None,
            failures: 0,
            last_target: None,
            bad_freqs: HashMap::new(),
            radio_off: false,
            route_gen: 0,
            idle_since: None,
            dns_problem: None,
            last_dns_check: None,
            dns_timeouts: 0,
            sink: QuerySink { source: name.to_string(), tx: self.query_tx.clone() },
            zone_check: None,
            vpn_dns: None,
            vpn_dns_check: None,
            vpn_dns_route: None,
            mdns: NameCache::default(),
            names_hosts: String::new(),
            usable_freqs: None,
            forced_2g: false,
            standalone: false,
            prepared: None,
            clients: Vec::new(),
            run_dir,
        };
        self.sessions.insert(name.to_string(), s);
        self.publish();
        Ok(())
    }

    /// A Wi-Fi adapter that supports AP mode and is neither the uplink nor in use.
    async fn pick_spare_adapter(&self) -> Result<String> {
        let default = sys::default_iface().await;
        for i in sys::wifi_ifaces() {
            if self.sessions.values().any(|s| s.profile.iface == i) || default.as_deref() == Some(i.as_str()) {
                continue;
            }
            let info = sys::wifi_info(&i).await;
            if info.ap_supported && !info.connected {
                return Ok(i);
            }
        }
        bail!("no spare Wi-Fi adapter with access point support found; plug in the USB adapter")
    }

    pub async fn stop(&mut self, name: &str) {
        let Some(mut s) = self.sessions.remove(name) else { return };
        log::info!("{name}: stopping");
        s.stop_ap().await;
        s.stop_dnsmasq().await;
        del_rules(s.prio()).await;
        del_rules(s.device_prio()).await;
        let _ = sys::run("ip", &["route", "flush", "table", &s.table().to_string()]).await;
        if !s.profile.dedicated && sys::iface_exists(&s.ap_iface) {
            if let Err(e) = sys::run("iw", &["dev", &s.ap_iface, "del"]).await {
                log::warn!("{e:#}");
            }
        }
        let _ = std::fs::remove_dir_all(&s.run_dir);
        self.run_restore(name).await;
        self.apply_network().await;
        self.publish();
    }

    pub async fn stop_all(&mut self) {
        let names: Vec<String> = self.sessions.keys().cloned().collect();
        for n in names {
            self.stop(&n).await;
        }
    }

    pub async fn set_route(&mut self, name: &str, mode: RouteMode) -> Result<()> {
        let mut p = self.profiles.get(name).cloned().ok_or_else(|| anyhow!("no profile named '{name}'"))?;
        p.route = mode;
        self.store.save(&p)?;
        self.profiles.insert(name.into(), p);
        if let Some(s) = self.sessions.get_mut(name) {
            log::info!("{name}: route -> {mode}");
            if s.route != mode {
                let old = s.mark();
                s.route_gen = s.route_gen.wrapping_add(1);
                flush_flows(old).await;
                s.last_dns_check = None;
            }
            s.route = mode;
            s.profile.route = mode;
            let net = self.net.clone();
            s.ensure_routes(&net).await?;
        }
        self.apply_network().await;
        self.publish();
        Ok(())
    }

    pub async fn set_host_internet(&mut self, enabled: bool) {
        log::info!("host internet -> {}", if enabled { "on" } else { "off" });
        self.host_internet = enabled;
        self.apply_network().await;
        self.publish();
    }

    pub async fn shutdown(&mut self) {
        self.stop_all().await;
        self.host.disable().await;
        self.metrics.lock().expect("metrics").save(&self.paths.state.join("metrics.json"));
        self.usage.save(&self.paths.state.join("usage.json"));
        self.host_internet = true;
        self.apply_network().await;
    }

    /// Before sleep: stop every AP and remove the virtual AP interfaces, so the card resumes
    /// with only its client connection and can scan and reconnect on any channel.
    pub async fn suspend(&mut self) {
        self.sleeping = true;
        for s in self.sessions.values_mut() {
            s.pause_for_sleep().await;
        }
        self.publish();
    }

    /// After resume: hotspots sharing the uplink's card stay off until Wi-Fi reconnects
    /// or [`RESUME_GRACE`] passes. Repeats the teardown in case suspend was too quick for it.
    pub async fn resume(&mut self) {
        self.suspend().await;
        self.sleeping = false;
        self.resume_hold_until = Some(Instant::now() + RESUME_GRACE);
        for s in self.sessions.values_mut() {
            s.reset_attempts();
            s.yield_until = None;
            s.last_yield = None;
            s.idle_yields = 0;
        }
    }

    pub async fn reconcile_all(&mut self) {
        if self.sleeping {
            return;
        }
        let names: Vec<String> = self.sessions.keys().cloned().collect();
        let mut idle_stop = Vec::new();
        self.net.lan = self.lan_networks().await;
        self.net.vpns = self.vpn_scan.scan(&is_our_table).await;
        self.sync_uplink_table().await;
        for n in names {
            let Some(mut s) = self.sessions.remove(&n) else { continue };
            s.refresh_vpn_dns().await;
            self.reconcile(&mut s).await;
            if let Err(e) = s.ensure_routes(&self.net).await {
                log::warn!("{n}: routing: {e:#}");
            }
            s.refresh_clients(&mut self.usage).await;
            s.drain_hostapd_events();
            if s.route == RouteMode::Vpn && !s.profile.bridged && s.state == SessionState::Running {
                let t = s.tunnel(&self.net.vpns);
                let up = t.is_some_and(vpn::Tunnel::connected);
                if s.x.vpn_up.is_some_and(|was| was != up) {
                    let vpn = t.map_or(s.profile.vpn_iface.clone(), |t| format!("{} ({})", t.name, t.provider));
                    if up {
                        s.event(EventKind::VpnUp, None, "VPN is back", format!("{vpn} is up; devices are online again"));
                    } else {
                        s.event(EventKind::VpnDown, None, "VPN is down", format!("{vpn} is not connected; devices are offline until it returns"));
                    }
                }
                s.x.vpn_up = Some(up);
            }
            for e in s.x.outbox.drain(..) {
                let _ = self.event_tx.send(e);
            }
            if s.state == SessionState::Running && s.dnsmasq.is_some() && s.zone_check.is_none_or(|t| t.elapsed() >= Duration::from_secs(10)) {
                s.zone_check = Some(Instant::now());
                if crate::host_dns::resolved_active().await {
                    match crate::host_dns::register_zone(&s.ap_iface, &s.profile.domain, &s.address).await {
                        Ok(true) => log::info!("{n}: names under .{} now resolve on this computer too", s.profile.domain),
                        Ok(false) => {}
                        Err(e) => log::warn!("{n}: registering .{} with systemd-resolved: {e:#}", s.profile.domain),
                    }
                }
            }
            if s.state == SessionState::Running && s.dnsmasq.is_some() && s.last_dns_check.is_none_or(|t| t.elapsed() >= DNS_CHECK) {
                let conf = self.adblock.compiled_if_present();
                s.check_dns(conf.as_deref()).await;
            }
            match s.profile.auto_off_minutes {
                Some(m) if s.clients.is_empty() => {
                    let since = *s.idle_since.get_or_insert_with(Instant::now);
                    if since.elapsed() >= Duration::from_secs(m as u64 * 60) {
                        idle_stop.push((n.clone(), m));
                    }
                }
                _ => s.idle_since = None,
            }
            self.sessions.insert(n, s);
        }
        for (n, m) in idle_stop {
            log::info!("{n}: no clients for {m} min, turning off");
            self.stop(&n).await;
            let note = format!("turned off after {m} min without clients");
            self.emit(EventKind::HotspotStopped, &n, "Hotspot turned off", note.clone());
            self.notes.insert(n, note);
        }
        let now = now_unix();
        if self.last_usage_save.elapsed() >= USAGE_SAVE {
            self.last_usage_save = Instant::now();
            self.usage.prune(now);
            self.usage.save(&self.paths.state.join("usage.json"));
        }
        let running = |s: &&Session| !s.profile.bridged && s.state == SessionState::Running;
        let relay_targets = self
            .sessions
            .values()
            .filter(running)
            .filter(|s| (s.profile.host_broadcasts && s.profile.host_access) || s.profile.home_network)
            .filter_map(|s| {
                Some(crate::bcast_relay::Target {
                    ifindex: sys::ifindex(&s.ap_iface)?,
                    gateway: s.address.addr(),
                    broadcast: s.address.broadcast(),
                    own: s.profile.host_broadcasts && s.profile.host_access,
                    lan: s.profile.home_network,
                })
            })
            .collect();
        let lan_side = self.net.lan.first().and_then(|(dev, net)| Some(crate::reflect::Side { ifindex: sys::ifindex(dev)?, addr: net.addr() }));
        self.relay.set_targets(relay_targets, lan_side.map(|l| l.ifindex));
        self.reflector.set(crate::reflect::Config {
            lan: lan_side,
            aps: self
                .sessions
                .values()
                .filter(running)
                .filter(|s| s.profile.home_network)
                .filter_map(|s| Some(crate::reflect::Side { ifindex: sys::ifindex(&s.ap_iface)?, addr: s.address.addr() }))
                .collect(),
        });
        let host_sink = QuerySink { source: "host".into(), tx: self.query_tx.clone() };
        let compiled = self.adblock.compiled_if_present();
        let host_enabled = self.adblock.config.host;
        let host_before = self.host.status();
        let zones = self.host_zones();
        self.host.exclude = self.sessions.values().map(|s| s.ap_iface.clone()).collect();
        self.host.reconcile(host_enabled, compiled.as_deref(), &host_sink, zones).await;
        if host_enabled && compiled.is_none() {
            self.request_adblock_update(false);
        }
        if self.host.status() != host_before {
            self.last_ruleset = None;
        }
        if self.last_metrics_save.elapsed() >= METRICS_SAVE {
            self.last_metrics_save = Instant::now();
            self.metrics.lock().expect("metrics").save(&self.paths.state.join("metrics.json"));
        }
        if (host_enabled || self.sessions.values().any(|s| s.profile.adblock))
            && self.last_adblock_check.is_none_or(|t| t.elapsed() >= ADBLOCK_CHECK)
        {
            self.last_adblock_check = Some(Instant::now());
            if self.adblock.due() {
                self.request_adblock_update(false);
            }
        }
        self.default_iface = sys::default_iface().await;
        self.apply_network().await;
        self.publish();
    }

    async fn reconcile(&mut self, s: &mut Session) {
        let now = Instant::now();
        let iface = s.profile.iface.clone();

        if !sys::iface_exists(&iface) {
            s.stop_ap().await;
            s.prepared = None;
            let what = if s.profile.dedicated { format!("adapter {iface} not found (unplugged?)") } else { format!("Wi-Fi interface {iface} not found") };
            s.set(SessionState::Waiting, Some(what));
            return;
        }
        if sys::phy_of(&iface).is_some_and(|phy| sys::rfkill_blocked(&phy)) {
            if !s.radio_off {
                log::info!("{}: Wi-Fi radio is off", s.profile.name);
            }
            s.stop_ap().await;
            s.radio_off = true;
            s.reset_attempts();
            s.yield_until = None;
            s.had_link = false;
            s.set(SessionState::Waiting, Some("Wi-Fi is turned off".into()));
            return;
        }
        if s.radio_off {
            log::info!("{}: Wi-Fi radio is back on", s.profile.name);
            s.radio_off = false;
            s.reset_attempts();
        }
        s.bad_freqs.retain(|_, t| t.elapsed() < BAD_FREQ_TTL);
        let shares_uplink = !s.profile.dedicated && !s.standalone;
        if shares_uplink && self.resume_hold_until.is_some_and(|t| now < t) && sys::link(&iface).await.is_none() {
            s.stop_ap().await;
            s.set(SessionState::Waiting, Some("waiting for Wi-Fi to reconnect after sleep".into()));
            return;
        }
        if s.profile.dedicated {
            if s.prepared != sys::ifindex(&s.ap_iface) {
                s.stop_ap().await;
                s.stop_dnsmasq().await;
                if let Err(e) = s.prepare_adapter().await {
                    s.set(SessionState::Error, Some(format!("{e:#}")));
                    return;
                }
            }
        } else if !sys::iface_exists(&s.ap_iface) {
            s.stop_ap().await;
            s.stop_dnsmasq().await;
            if let Err(e) = s.create_iface().await {
                s.set(SessionState::Error, Some(format!("{e:#}")));
                return;
            }
        }
        if s.profile.bridged {
            if !sys::is_bridge(&s.profile.bridge) {
                s.stop_ap().await;
                s.set(SessionState::Waiting, Some(format!("bridge {} not found", s.profile.bridge)));
                return;
            }
        } else if let Err(e) = s.ensure_dnsmasq(self.adblock.compiled_if_present().as_deref()).await {
            s.stop_ap().await;
            s.set(SessionState::Error, Some(format!("DHCP server: {e:#}")));
            return;
        }

        let link = if s.standalone || s.profile.dedicated { None } else { sys::link(&iface).await };
        s.uplink = link.clone();
        if link.is_some() {
            s.ever_linked = true;
            s.idle_yields = 0;
        }

        // Never hold the shared channel while NetworkManager is joining a network: with one
        // channel per card, the AP would keep the connection from completing.
        if link.is_none() && shares_uplink && self.has_nm && sys::nm::activating(&iface).await {
            if s.hostapd.is_some() {
                log::info!("{}: Wi-Fi is connecting, pausing the hotspot", s.profile.name);
            }
            s.stop_ap().await;
            s.set(SessionState::Yielding, Some("paused while Wi-Fi connects".into()));
            return;
        }

        if let Some(until) = s.yield_until {
            if link.is_none() && now < until {
                return;
            }
            s.yield_until = None;
        }

        // With one shared channel, an AP blocks the client from joining a network on
        // another channel. Step aside briefly so NetworkManager can reconnect.
        if link.is_none() && s.ever_linked && s.profile.yield_to_uplink && !s.standalone && s.hostapd.is_some() {
            let since = s.last_yield.map(|t| now.duration_since(t));
            let due = if s.had_link {
                since.is_none_or(|d| d > Duration::from_secs(30))
            } else {
                s.idle_yields < MAX_IDLE_YIELDS && since.is_none_or(|d| d > YIELD_RETRY)
            };
            if due {
                if !s.had_link {
                    s.idle_yields += 1;
                }
                s.had_link = false;
                s.last_yield = Some(now);
                s.yield_until = Some(now + YIELD_WINDOW);
                s.stop_ap().await;
                s.set(SessionState::Yielding, Some("paused so Wi-Fi can reconnect".into()));
                return;
            }
        }
        s.had_link = link.is_some();

        let target = match link.as_ref().and_then(|l| s.conflict(l)) {
            None => match &link {
                Some(l) => l.freq,
                None => s.default_freq().await,
            },
            Some(msg) => {
                let l = link.as_ref().expect("conflict implies link");
                let on_2g = freq_band(l.freq) == Some(Band::G2);
                let policy = match s.profile.on_conflict {
                    ConflictPolicy::Force2g if on_2g || s.profile.band == Band::G5 => ConflictPolicy::Fail,
                    p => p,
                };
                match policy {
                    ConflictPolicy::Fail => {
                        s.stop_ap().await;
                        s.set(SessionState::Error, Some(msg));
                        return;
                    }
                    ConflictPolicy::Force2g => {
                        s.stop_ap().await;
                        if s.forced_2g {
                            s.set(SessionState::Error, Some(format!("{msg}; the uplink did not move to 2.4 GHz")));
                            return;
                        }
                        match self.force_2g(&s.profile.name, &iface).await {
                            Ok(()) => {
                                s.forced_2g = true;
                                s.yield_until = Some(now + FORCE_2G_WINDOW);
                                s.set(SessionState::Yielding, Some(format!("{msg}; moving Wi-Fi uplink to 2.4 GHz")));
                            }
                            Err(e) => s.set(SessionState::Error, Some(format!("{msg}; cannot move uplink to 2.4 GHz: {e:#}"))),
                        }
                        return;
                    }
                    ConflictPolicy::Standalone => {
                        s.stop_ap().await;
                        if let Err(e) = self.go_standalone(&s.profile.name, &iface).await {
                            s.set(SessionState::Error, Some(format!("{msg}; cannot drop the uplink: {e:#}")));
                            return;
                        }
                        s.standalone = true;
                        s.uplink = None;
                        s.default_freq().await
                    }
                }
            }
        };

        if let Some((h, freq)) = s.hostapd.as_mut() {
            if h.alive() && *freq == target {
                s.failures = 0;
                s.set(SessionState::Running, None);
                return;
            }
            if !h.alive() {
                log::warn!("{}: hostapd exited: {}", s.profile.name, h.last_output());
            } else {
                log::info!(
                    "{}: uplink moved to channel {}, following",
                    s.profile.name,
                    freq_to_channel(target).unwrap_or(0)
                );
            }
        }
        s.stop_ap().await;
        if s.last_target != Some(target) {
            s.failures = 0;
            s.retry_at = None;
            s.last_target = Some(target);
        }
        if s.retry_at.is_some_and(|t| now < t) {
            return;
        }
        let ch = freq_to_channel(target).unwrap_or(0);
        s.set(SessionState::Starting, Some(format!("starting on channel {ch}")));
        self.publish_with(s);
        match s.start_ap(target).await {
            Ok(()) => {
                s.failures = 0;
                s.retry_at = None;
                s.set(SessionState::Running, None);
            }
            Err(e) => {
                s.failures += 1;
                if s.failures >= 2 {
                    s.bad_freqs.insert(target, Instant::now());
                }
                let delay = (5u64 << (s.failures - 1).min(4)).min(60);
                s.retry_at = Some(now + Duration::from_secs(delay));
                s.set(SessionState::Error, Some(format!("channel {ch}: {e:#}; retrying in {delay}s")));
            }
        }
    }

    async fn force_2g(&mut self, profile: &str, iface: &str) -> Result<()> {
        if !self.has_nm {
            bail!("NetworkManager is not running");
        }
        let uuid = sys::nm::active_connection(iface).await.ok_or_else(|| anyhow!("no active connection on {iface}"))?;
        let band = sys::nm::band(&uuid).await?;
        sys::nm::set_band(&uuid, "bg").await?;
        self.push_restore(RestoreAction::NmBand { profile: profile.into(), uuid: uuid.clone(), band });
        sys::nm::reactivate(&uuid);
        Ok(())
    }

    async fn go_standalone(&mut self, profile: &str, iface: &str) -> Result<()> {
        if !self.has_nm {
            bail!("NetworkManager is not running");
        }
        sys::nm::disconnect(iface).await?;
        self.push_restore(RestoreAction::NmConnect { profile: profile.into(), iface: iface.into() });
        tokio::time::sleep(Duration::from_millis(500)).await;
        Ok(())
    }

    pub async fn apply_network(&mut self) {
        let need_forward = self.sessions.values().any(|s| {
            !s.profile.bridged && (s.route != RouteMode::Local || s.profile.home_network || s.routed_devices().next().is_some())
        });
        if need_forward && !self.forward_owned && sys::read_ip_forward() == "0" {
            match sys::write_ip_forward("1") {
                Ok(()) => {
                    self.forward_owned = true;
                    let _ = std::fs::write(self.paths.forward_file(), "0");
                }
                Err(e) => log::error!("{e:#}"),
            }
        } else if !need_forward && self.forward_owned {
            let _ = sys::write_ip_forward("0");
            self.forward_owned = false;
            let _ = std::fs::remove_file(self.paths.forward_file());
        }

        let mut warnings = Vec::new();
        let mut bypass = if self.host_internet { vpn::Bypass::default() } else { vpn::bypass(&self.net.vpns).await };
        warnings.extend(bypass.warnings.iter().map(|w| format!("host internet is blocked: {w}")));
        let rs = nft::Ruleset {
            aps: self
                .sessions
                .values()
                .filter(|s| !s.profile.bridged)
                .map(|s| {
                    let now = now_unix();
                    let ip_of = |mac: &str| {
                        s.clients
                            .iter()
                            .find(|c| c.mac == mac)
                            .and_then(|c| c.ip)
                            .or_else(|| s.profile.reservation(mac).map(|r| r.ip))
                    };
                    nft::ApRules {
                        iface: s.ap_iface.clone(),
                        subnet: s.address,
                        route: s.route,
                        vpn_iface: s.profile.vpn_iface.clone(),
                        force_dns: s.profile.force_dns,
                        mark: s.mark(),
                        host_access: s.profile.host_access,
                        devices: s
                            .profile
                            .devices
                            .iter()
                            .map(|d| nft::DeviceRules {
                                mac: d.mac.clone(),
                                ip: ip_of(&d.mac),
                                paused: d.paused(now),
                                route: d.route,
                                limit: d.limit,
                                mark: d.route.filter(|_| !d.paused(now)).and_then(|r| s.device_mark(r)),
                            })
                            .collect(),
                        limit: s.profile.limit,
                        lan: if s.profile.home_network { self.net.lan.clone() } else { Vec::new() },
                    }
                })
                .collect(),
            bridges: {
                let mut b: Vec<String> = self.sessions.values().filter(|s| s.profile.bridged).map(|s| s.profile.bridge.clone()).collect();
                b.sort();
                b.dedup();
                b
            },
            host_internet: self.host_internet,
            forward_owned: self.forward_owned,
            vpn: bypass.clone(),
            host_redirect: self.host.redirect_rule(),
        };
        let mut text = nft::render(&rs);
        let mut changed = false;
        if self.last_ruleset.as_deref() != Some(&text) {
            let mut res = sys::run_input("nft", &["-f", "-"], Some(&text)).await;
            // A VPN service that just stopped takes its cgroup with it, failing the whole load.
            if res.is_err() && !bypass.cgroups.is_empty() {
                bypass.cgroups.clear();
                text = nft::render(&nft::Ruleset { vpn: bypass, ..rs });
                res = sys::run_input("nft", &["-f", "-"], Some(&text)).await;
            }
            match res {
                Ok(_) => {
                    self.last_ruleset = Some(text);
                    self.nft_error = None;
                    changed = true;
                }
                Err(e) => {
                    log::error!("applying nftables rules: {e:#}");
                    self.nft_error = Some(format!("firewall rules failed to apply: {e:#}"));
                }
            }
        }
        let mut ap_ifaces: Vec<String> = self.sessions.values().map(|s| s.ap_iface.clone()).collect();
        ap_ifaces.sort();
        let recheck = !ap_ifaces.is_empty() && self.fw_zone_check.is_none_or(|t| t.elapsed() >= Duration::from_secs(60));
        let ifaces_changed = ap_ifaces != self.fw_zone_wanted;
        if ifaces_changed || recheck {
            (self.fw_zone_added, self.fw_zone_errors) = sys::firewalld::sync(&self.fw_zone_added, &ap_ifaces).await;
            self.fw_zone_wanted = ap_ifaces.clone();
            self.fw_zone_check = Some(Instant::now());
        }
        // Devices must reach this computer for DHCP, DNS and anything they talk to directly.
        if !ap_ifaces.is_empty() {
            if ifaces_changed || changed || self.input_check.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
                self.input_check = Some(Instant::now());
                let mut patched = sys::ipt::ensure_input(&ap_ifaces).await;
                patched.extend(sys::nft_patch::ensure(sys::nft_patch::Hook::Input, &ap_ifaces).await);
                self.input_patches = patched;
            }
        } else if self.input_check.take().is_some() {
            sys::ipt::remove_input().await;
            sys::nft_patch::remove(sys::nft_patch::Hook::Input).await;
            self.input_patches.clear();
        }
        if need_forward {
            if changed || self.last_fw_check.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
                self.last_fw_check = Some(Instant::now());
                let ifaces: Vec<String> = self.sessions.values().map(|s| s.ap_iface.clone()).collect();
                self.fw_patches = sys::ipt::ensure(&ifaces).await;
                let nft_patched = sys::nft_patch::ensure(sys::nft_patch::Hook::Forward, &ifaces).await;
                let patched = !self.fw_patches.is_empty();
                self.foreign_drop = sys::foreign_forward_drop()
                    .await
                    .into_iter()
                    .filter(|c| !c.starts_with("ip6 ") && !(patched && c == "ip filter/FORWARD") && !nft_patched.contains(c))
                    .collect();
                self.fw_patches.extend(nft_patched);
            }
        } else if !self.fw_patches.is_empty() || self.last_fw_check.is_some() {
            sys::ipt::remove().await;
            sys::nft_patch::remove(sys::nft_patch::Hook::Forward).await;
            self.fw_patches.clear();
            self.foreign_drop.clear();
            self.last_fw_check = None;
        }
        if let Some(e) = &self.nft_error {
            warnings.push(e.clone());
        }
        warnings.extend(self.fw_zone_errors.iter().cloned());
        if !self.foreign_drop.is_empty() {
            warnings.push(format!(
                "another firewall drops forwarded traffic ({}); allow the hotspot interfaces there or AP clients get no internet",
                self.foreign_drop.join(", ")
            ));
        }
        self.warnings = warnings;
    }

    pub async fn set_profile_adblock(&mut self, name: &str, enabled: bool) -> Result<()> {
        let mut p = self.profiles.get(name).cloned().ok_or_else(|| anyhow!("no profile named '{name}'"))?;
        p.adblock = enabled;
        self.save_profile(p).await.map(|_| ())
    }

    pub async fn set_host_adblock(&mut self, enabled: bool) -> Result<()> {
        self.adblock.config.host = enabled;
        self.adblock.save_config()?;
        if enabled {
            self.request_adblock_update(false);
        }
        let sink = QuerySink { source: "host".into(), tx: self.query_tx.clone() };
        let compiled = self.adblock.compiled_if_present();
        let zones = self.host_zones();
        self.host.reconcile(enabled, compiled.as_deref(), &sink, zones).await;
        self.last_ruleset = None;
        self.apply_network().await;
        self.publish();
        Ok(())
    }

    /// Hotspot domains and reverse zones the host blocker forwards to each hotspot resolver.
    fn host_zones(&self) -> Vec<(String, String)> {
        let mut z = Vec::new();
        for s in self.sessions.values() {
            let gw = s.address.addr().to_string();
            z.push((s.profile.domain.clone(), gw.clone()));
            if let Some(r) = crate::host_dns::reverse_zone(&s.address) {
                z.push((r, gw));
            }
        }
        z.sort();
        z
    }

    pub fn metrics_report(&self, range: &str) -> apctl_common::MetricsReport {
        let mut names: HashMap<String, String> = HashMap::new();
        for s in self.sessions.values() {
            for c in &s.clients {
                if let (Some(ip), Some(h)) = (c.ip, &c.hostname) {
                    names.insert(ip.to_string(), h.clone());
                }
            }
        }
        self.metrics.lock().expect("metrics").report(range, crate::adblock::now(), &names, self.adblock.domains)
    }

    pub fn reset_metrics(&mut self) {
        let mut m = self.metrics.lock().expect("metrics");
        m.reset(crate::adblock::now());
        m.save(&self.paths.state.join("metrics.json"));
    }

    pub async fn wps(&mut self, name: &str, cmd: &str) -> Result<()> {
        let s = self.sessions.get_mut(name).ok_or_else(|| anyhow!("'{name}' is not running"))?;
        s.wps(cmd).await?;
        self.publish();
        Ok(())
    }

    pub fn request_adblock_update(&self, force: bool) {
        let _ = self.update_tx.send(force);
    }

    pub fn set_adblock_config(&mut self, mut cfg: apctl_common::AdblockConfig) -> Result<()> {
        cfg.validate().map_err(|e| anyhow!(e))?;
        cfg.allow = dedup_lower(cfg.allow);
        cfg.block = dedup_lower(cfg.block);
        self.adblock.config = cfg;
        self.adblock.save_config()?;
        self.request_adblock_update(false);
        self.publish();
        Ok(())
    }

    /// Restarts dnsmasq of hotspots with ad blocking after the compiled list changed.
    pub async fn adblock_compiled(&mut self, changed: bool) {
        if changed {
            let conf = self.adblock.compiled_if_present();
            for s in self.sessions.values_mut().filter(|s| s.profile.adblock) {
                log::info!("{}: reloading blocklist", s.profile.name);
                s.reload_blocklist(conf.as_deref());
            }
            self.host.reload_blocklist(conf.as_deref());
        }
        self.publish();
    }

    fn session_status(s: &Session, usage: &Usage, vpns: &[vpn::Tunnel]) -> SessionStatus {
        let (down_today, up_today) = usage.total_since(&s.profile.name, local_midnight(now_unix()));
        let tunnel = s.tunnel(vpns);
        SessionStatus {
            bridged: s.profile.bridged,
            home_network: s.profile.home_network,
            limit: s.profile.limit,
            mac_allow_only: s.profile.mac_allow_only,
            blocked_macs: s.profile.blocked_macs.clone(),
            down_today,
            up_today,
            profile: s.profile.name.clone(),
            ssid: s.profile.ssid.clone(),
            ap_iface: s.ap_iface.clone(),
            state: s.state,
            message: s.message.clone(),
            freq: s.ap_freq(),
            route: s.route,
            vpn_iface: s.profile.vpn_iface.clone(),
            vpn_up: tunnel.is_some_and(vpn::Tunnel::connected),
            vpn_provider: tunnel.map(|t| t.provider.to_string()),
            vpn_note: tunnel.and_then(vpn::Tunnel::note).filter(|_| s.route == RouteMode::Vpn),
            address: s.address,
            uplink: s.uplink.clone(),
            clients: s.clients.clone(),
            domain: s.profile.domain.clone(),
            adblock: s.profile.adblock,
            dns_problem: s.dns_problem.clone().filter(|_| s.state == SessionState::Running),
            vpn_dns: s.vpn_dns.as_ref().map(sys::VpnDns::summary),
            wps_enabled: s.profile.wps,
            wps_state: s.wps_state.as_ref().map(|(st, _)| st.clone()),
            auto_off_in: s.profile.auto_off_minutes.and_then(|m| {
                s.idle_since.map(|t| (m as u64 * 60).saturating_sub(t.elapsed().as_secs()))
            }),
        }
    }

    fn build_status(&self, extra: Option<&Session>) -> Status {
        let mut sessions: Vec<SessionStatus> = self.sessions.values().chain(extra).map(|s| Self::session_status(s, &self.usage, &self.net.vpns)).collect();
        sessions.sort_by(|a, b| a.profile.cmp(&b.profile));
        let active = |n: &str| self.sessions.contains_key(n) || extra.is_some_and(|s| s.profile.name == n);
        Status {
            host_internet: self.host_internet,
            default_iface: self.default_iface.clone(),
            sessions,
            profiles: self
                .profiles
                .values()
                .map(|p| {
                    let mut sum = p.summary(active(&p.name));
                    sum.note = self.notes.get(&p.name).cloned();
                    sum
                })
                .collect(),
            warnings: self.warnings.clone(),
            adblock: self.adblock.summary(),
            host_dns: self.host.status(),
        }
    }

    pub fn emit(&self, kind: EventKind, profile: &str, title: &str, body: String) {
        let _ = self.event_tx.send(Event { kind, profile: Some(profile.into()), mac: None, title: format!("{title} · {profile}"), body });
    }

    pub fn emit_global(&self, kind: EventKind, title: &str, body: String) {
        let _ = self.event_tx.send(Event { kind, profile: None, mac: None, title: title.into(), body });
    }

    /// The network this computer is on: subnets of the default-route interface, or of the
    /// Wi-Fi uplink when the default route is a tunnel.
    /// Keeps UPLINK_TABLE equal to the main table minus routes through VPNs, so "uplink"
    /// bypasses VPNs that put their routes in main (OpenVPN, OpenConnect, PPP).
    async fn sync_uplink_table(&mut self) {
        let wanted = self.sessions.values().any(|s| !s.profile.bridged);
        let table = UPLINK_TABLE.to_string();
        if !wanted {
            if self.uplink_routes.take().is_some() {
                let _ = sys::run("ip", &["route", "flush", "table", &table]).await;
            }
            return;
        }
        let want = uplink_routes(&self.net.vpns).await;
        sys::sync_table(&table, &want).await;
        self.uplink_routes = Some(want);
    }

    async fn lan_networks(&self) -> Vec<(String, Ipv4Net)> {
        if !self.sessions.values().any(|s| s.profile.home_network && !s.profile.bridged) {
            return Vec::new();
        }
        let ours: Vec<&str> = self.sessions.values().map(|s| s.ap_iface.as_str()).collect();
        let mut candidates: Vec<String> = sys::default_iface().await.into_iter().collect();
        candidates.extend(self.sessions.values().filter_map(|s| s.uplink.as_ref().map(|l| l.iface.clone())));
        for dev in candidates {
            if sys::is_tunnel(&dev) || vpn::is_vpn_iface(&dev) || ours.contains(&dev.as_str()) {
                continue;
            }
            let nets = sys::iface_subnets(&dev).await;
            if !nets.is_empty() {
                return nets.into_iter().map(|n| (dev.clone(), n)).collect();
            }
        }
        Vec::new()
    }

    async fn edit_profile(&mut self, name: &str, f: impl FnOnce(&mut Profile)) -> Result<()> {
        let mut p = self.profiles.get(name).cloned().ok_or_else(|| anyhow!("no profile named '{name}'"))?;
        f(&mut p);
        self.save_profile(p).await.map(|_| ())
    }

    /// Sets or clears a device's pause, route and speed limit.
    pub async fn set_device(&mut self, name: &str, mut rule: DeviceRule) -> Result<()> {
        rule.mac = apctl_common::normalize_mac(&rule.mac).ok_or_else(|| anyhow!("invalid MAC address '{}'", rule.mac))?;
        if self.profiles.get(name).is_some_and(|p| p.bridged) && !rule.is_empty(now_unix()) {
            bail!("pausing, routing and limiting single devices is not available in bridged mode; use your router's settings");
        }
        self.edit_profile(name, |p| p.set_device(rule)).await
    }

    /// Puts a MAC on the blocked or allowed list, or takes it off both.
    pub async fn set_mac_access(&mut self, name: &str, mac: &str, list: &str) -> Result<()> {
        let mac = apctl_common::normalize_mac(mac).ok_or_else(|| anyhow!("invalid MAC address '{mac}'"))?;
        if !matches!(list, "blocked" | "allowed" | "none") {
            bail!("list must be blocked, allowed or none");
        }
        self.edit_profile(name, |p| {
            p.blocked_macs.retain(|m| *m != mac);
            p.allowed_macs.retain(|m| *m != mac);
            match list {
                "blocked" => p.blocked_macs.push(mac),
                "allowed" => p.allowed_macs.push(mac),
                _ => {}
            }
        })
        .await
    }

    pub fn usage_report(&self, range: &str) -> apctl_common::UsageReport {
        let names: Vec<String> = self.profiles.keys().cloned().collect();
        self.usage.report(range, now_unix(), &names)
    }

    pub fn reset_usage(&mut self) {
        self.usage.reset();
        self.usage.save(&self.paths.state.join("usage.json"));
        self.publish();
    }

    pub fn publish(&self) {
        let st = self.build_status(None);
        self.status_tx.send_if_modified(|cur| {
            if *cur == st {
                false
            } else {
                *cur = st;
                true
            }
        });
    }

    /// Publishes while `s` is temporarily out of the session map.
    fn publish_with(&self, s: &Session) {
        let st = self.build_status(Some(s));
        self.status_tx.send_replace(st);
    }
}

/// Drops conntrack entries of flows created under a previous route so they reconnect
/// with fresh NAT. Without conntrack-tools, the firewall resets old TCP flows instead.
/// Drops a device's tracked flows so a changed pause or route applies to them at once.
async fn flush_device(ip: std::net::Ipv4Addr) {
    if sys::has_program("conntrack").await {
        let _ = sys::run("conntrack", &["-D", "-s", &ip.to_string()]).await;
        let _ = sys::run("conntrack", &["-D", "-d", &ip.to_string()]).await;
    }
}

async fn flush_flows(mark: u32) {
    if sys::has_program("conntrack").await {
        let _ = sys::run("conntrack", &["-D", "-m", &format!("{mark:#x}")]).await;
    }
}

fn dedup_lower(v: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for d in v {
        let d = d.trim().trim_end_matches('.').to_ascii_lowercase();
        if !d.is_empty() && !out.contains(&d) {
            out.push(d);
        }
    }
    out
}

/// True when only settings handled by dnsmasq, routing and the firewall differ,
/// so the radio side can keep running.
fn only_service_changes(old: &Profile, new: &Profile) -> bool {
    let strip = |p: &Profile| {
        let mut p = p.clone();
        p.domain.clear();
        p.force_dns = false;
        p.vpn_dns = false;
        p.host_broadcasts = false;
        p.host_access = true;
        p.adblock = false;
        p.auto_off_minutes = None;
        p.reservations.clear();
        p.dns_records.clear();
        p.dns.clear();
        p.route = RouteMode::Local;
        p.vpn_iface.clear();
        p.allowed_macs.clear();
        p.blocked_macs.clear();
        p.devices.clear();
        p.limit = Default::default();
        p.home_network = false;
        p
    };
    strip(old) == strip(new)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_only_diff() {
        let a = Profile::new("x", "AP", "password1");
        let mut b = a.clone();
        b.adblock = true;
        b.route = RouteMode::Uplink;
        b.reservations.push(apctl_common::Reservation { mac: "aa:bb:cc:dd:ee:ff".into(), ip: "10.77.0.9".parse().unwrap(), hostname: None });
        assert!(only_service_changes(&a, &b));
        b.ssid = "Other".into();
        assert!(!only_service_changes(&a, &b));
    }
}


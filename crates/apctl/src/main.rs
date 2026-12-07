use std::io::{IsTerminal, Read};
use std::net::Ipv4Addr;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use apctl_common::{
    error_text, freq_band, freq_to_channel, normalize_mac, now_unix, parse, AdblockConfig, AdblockStatus, Band, ConflictPolicy,
    DaemonProxyBlocking, DeviceRule, DnsRecord, DomainCheck, Event, FilterList, Interfaces, ListKind, MetricsReport, Profile,
    QueryStatus, Reservation, RouteMode, Security, SecurityStrength, SessionState, SessionStatus, Sharing, Status,
    UsageReport,
};
use clap::{Args, Parser, Subcommand};
use ipnet::Ipv4Net;

#[derive(Parser)]
#[command(name = "apctl", version, about = "Manage Wi-Fi hotspots that share your uplink or VPN")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

// Parsed once at startup; boxing the large profile options would only add noise.
#[allow(clippy::large_enum_variant)]
#[derive(Subcommand)]
enum Cmd {
    /// Show hotspots, clients and routing state
    Status {
        #[arg(long)]
        json: bool,
    },
    /// List profiles
    List,
    /// Start a hotspot
    Up {
        profile: String,
        /// Return immediately instead of waiting for the AP to come up
        #[arg(long)]
        no_wait: bool,
    },
    /// Stop a hotspot (or all of them)
    Down {
        #[arg(required_unless_present = "all")]
        profile: Option<String>,
        #[arg(long, conflicts_with = "profile")]
        all: bool,
    },
    /// Choose where a hotspot's clients are routed: local, uplink or vpn
    Route { profile: String, mode: RouteMode },
    /// Allow or block internet access for this machine itself
    HostInternet { state: OnOff },
    /// List connected clients of a hotspot
    Clients { profile: String },
    /// List Wi-Fi radios and VPN interfaces
    Ifaces,
    /// Print status whenever it changes
    Watch,
    /// Create, edit and remove profiles
    #[command(subcommand)]
    Profile(ProfileCmd),
    /// Fixed IP addresses (and names) for client devices
    #[command(subcommand)]
    Lease(LeaseCmd),
    /// Extra DNS names served to clients
    #[command(subcommand)]
    Dns(DnsCmd),
    /// Ad and tracker blocking
    #[command(subcommand)]
    Adblock(AdblockCmd),
    /// Print a QR code that phones can scan to join a hotspot
    Qr { profile: String },
    /// Let a device join with WPS: push-button by default, or the PIN it shows
    Wps {
        profile: String,
        #[arg(long, conflicts_with = "cancel")]
        pin: Option<String>,
        #[arg(long)]
        cancel: bool,
    },
    /// Pause, route, limit, block or allow a single device (by MAC address)
    Device {
        profile: String,
        mac: String,
        #[command(subcommand)]
        action: DeviceCmd,
    },
    /// Data used per hotspot and device
    Usage {
        /// Only this hotspot
        profile: Option<String>,
        /// 24h, 7d or 30d
        #[arg(long, default_value = "24h")]
        range: String,
        /// Forget all recorded usage
        #[arg(long)]
        reset: bool,
    },
    /// Print hotspot events (devices joining and leaving, status changes) as they happen
    Events,
}

#[derive(Subcommand)]
enum DeviceCmd {
    /// Cut its internet: for a while (--for 30m, 2h), until a time (--until 22:00) or until resumed
    Pause {
        #[arg(long = "for", conflicts_with = "until")]
        duration: Option<String>,
        #[arg(long)]
        until: Option<String>,
    },
    Resume,
    /// Route this device differently from the hotspot: local, uplink, vpn or default
    Route { mode: String },
    /// Cap its speed, e.g. --down 5M --up 1M (k, M or plain kbit/s; 0 removes a cap)
    Limit {
        #[arg(long)]
        down: Option<String>,
        #[arg(long)]
        up: Option<String>,
    },
    /// Keep it off the hotspot (disconnects it now)
    Block,
    /// Put it on the allowed list (used with --allow-only)
    Allow,
    /// Take it off the blocked and allowed lists
    Forget,
}

#[derive(Subcommand)]
enum LeaseCmd {
    List { profile: String },
    /// Reserve an address for a MAC; the optional name resolves as <name>.<domain>
    Add {
        profile: String,
        mac: String,
        ip: Ipv4Addr,
        #[arg(long)]
        name: Option<String>,
    },
    /// Reserve the address a connected client currently has
    Pin {
        profile: String,
        mac: String,
        #[arg(long)]
        name: Option<String>,
    },
    Rm { profile: String, mac: String },
}

#[derive(Subcommand)]
enum DnsCmd {
    List { profile: String },
    /// Names without a dot also resolve under the hotspot domain
    Add { profile: String, name: String, ip: Ipv4Addr },
    Rm { profile: String, name: String },
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum AddRm {
    Add,
    Rm,
}

#[derive(Subcommand)]
enum AdblockCmd {
    /// Show lists, sizes and last update
    Status,
    /// Download all enabled lists now
    Update,
    /// Enable ad blocking on a hotspot profile
    On { profile: String },
    /// Disable ad blocking on a hotspot profile
    Off { profile: String },
    /// Enable a list by id
    Enable { id: String },
    /// Disable a list by id
    Disable { id: String },
    /// Add a list by URL (hosts, plain domains or ||domain^ format)
    AddList {
        url: String,
        #[arg(long)]
        name: Option<String>,
        /// Treat the list as an allowlist
        #[arg(long)]
        allow: bool,
    },
    /// Remove a custom list
    RmList { id: String },
    /// Never block a domain (and its subdomains)
    Allow { action: AddRm, domain: String },
    /// Always block a domain (and its subdomains)
    Block { action: AddRm, domain: String },
    /// Show whether a domain is blocked and by which list
    Check { domain: String },
    /// Hours between automatic list updates (0 = off)
    Interval { hours: u32 },
    /// Block ads for this computer's own lookups too
    Host { state: OnOff },
    /// Query statistics: totals, chart, top domains and clients
    Stats {
        /// 1h, 24h, 7d or 30d
        #[arg(long, default_value = "24h")]
        range: String,
        /// Show the last N queries
        #[arg(long, default_value_t = 0)]
        recent: usize,
        /// With --recent, only blocked queries
        #[arg(long)]
        blocked: bool,
    },
    /// Clear all query statistics
    ResetStats,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum OnOff {
    On,
    Off,
}

#[derive(Subcommand)]
enum ProfileCmd {
    /// Show a profile (includes the password)
    Show {
        name: String,
        #[arg(long)]
        json: bool,
    },
    /// Create a profile
    Add {
        name: String,
        #[command(flatten)]
        opts: ProfileOpts,
    },
    /// Change settings of a profile (restarts it if active)
    Set {
        name: String,
        #[command(flatten)]
        opts: ProfileOpts,
    },
    /// Delete a profile
    Rm { name: String },
    /// Write profiles (including passwords) to a JSON file
    Export {
        /// Profiles to export (default: all)
        names: Vec<String>,
        /// Output file (default: standard output)
        #[arg(short, long)]
        output: Option<std::path::PathBuf>,
    },
    /// Create profiles from a JSON file written by export
    Import {
        file: std::path::PathBuf,
        /// Overwrite profiles that already exist (default: skip them)
        #[arg(long)]
        replace: bool,
    },
}

#[derive(Args, Default)]
struct ProfileOpts {
    #[arg(long)]
    ssid: Option<String>,
    /// Password (prefer --password-stdin or the interactive prompt)
    #[arg(long, conflicts_with = "password_stdin")]
    password: Option<String>,
    #[arg(long)]
    password_stdin: bool,
    #[arg(long)]
    security: Option<Security>,
    /// Wi-Fi interface whose radio hosts the AP
    #[arg(long)]
    iface: Option<String>,
    #[arg(long)]
    band: Option<Band>,
    /// Channel to use when there is no Wi-Fi uplink to follow (0 = automatic)
    #[arg(long)]
    channel: Option<u32>,
    /// What to do when the uplink's channel cannot host the AP
    #[arg(long)]
    on_conflict: Option<ConflictPolicy>,
    #[arg(long)]
    route: Option<RouteMode>,
    /// VPN interface used by --route vpn: WireGuard, OpenVPN (tun0), Tailscale (tailscale0), ... (see apctl ifaces)
    #[arg(long)]
    vpn: Option<String>,
    /// Gateway address and prefix, e.g. 10.77.0.1/24 ("auto" to reassign)
    #[arg(long)]
    address: Option<String>,
    /// Comma-separated DNS servers handed to clients ("none" for none)
    #[arg(long)]
    dns: Option<String>,
    #[arg(long)]
    isolate: Option<bool>,
    #[arg(long)]
    hidden: Option<bool>,
    /// Two-letter regulatory country code ("none" to unset)
    #[arg(long)]
    country: Option<String>,
    /// 0 = unlimited
    #[arg(long)]
    max_clients: Option<u32>,
    /// Pause the AP when the uplink drops so it can rejoin on another channel
    #[arg(long = "yield")]
    yield_to_uplink: Option<bool>,
    /// Local DNS domain for client names (default "lan")
    #[arg(long)]
    domain: Option<String>,
    /// Redirect clients' DNS to the hotspot resolver and block DNS-over-TLS
    #[arg(long)]
    force_dns: Option<bool>,
    /// While routing via the VPN, use the VPN's DNS servers and domains like this computer does
    #[arg(long)]
    vpn_dns: Option<bool>,
    /// Repeat this computer's UDP broadcasts on the hotspot for LAN discovery in apps and games
    #[arg(long)]
    host_discovery: Option<bool>,
    /// Let devices reach services on this computer; false leaves only DHCP, DNS and ping
    #[arg(long)]
    host_access: Option<bool>,
    #[arg(long)]
    adblock: Option<bool>,
    /// Turn off after this many minutes without clients (0 = never)
    #[arg(long)]
    auto_off: Option<u32>,
    /// Allow WPS push-button and client-PIN joins
    #[arg(long)]
    wps: Option<bool>,
    /// Use a whole separate adapter as the AP (with --iface auto to pick one)
    #[arg(long)]
    dedicated: Option<bool>,
    /// Only devices on the allowed list may join (see apctl device ... allow)
    #[arg(long)]
    allow_only: Option<bool>,
    /// Speed cap for the whole hotspot, e.g. 20M (0 = none)
    #[arg(long)]
    limit_down: Option<String>,
    #[arg(long)]
    limit_up: Option<String>,
    /// Devices can find and use printers, TVs and other devices on this computer's network
    #[arg(long)]
    home_network: Option<bool>,
    /// Join the hotspot to an existing bridge (use with --bridge)
    #[arg(long)]
    bridged: Option<bool>,
    /// Bridge for --bridged, e.g. br0
    #[arg(long)]
    bridge: Option<String>,
}

/// "5M", "500k", "800" (kbit/s); 0 or "none" removes the cap.
fn parse_rate(s: &str) -> Res<Option<u32>> {
    let t = s.trim().to_ascii_lowercase();
    if t == "0" || t == "none" || t == "off" {
        return Ok(None);
    }
    let (num, mult) = match t.strip_suffix(['m', 'M']).or_else(|| t.strip_suffix("mbit")) {
        Some(n) => (n, 1000.0),
        None => (t.strip_suffix('k').or_else(|| t.strip_suffix("kbit")).unwrap_or(&t), 1.0),
    };
    let v: f64 = num.trim().parse().map_err(|_| format!("invalid speed '{s}' (examples: 5M, 500k)"))?;
    Ok(Some((v * mult).round() as u32))
}

fn fmt_rate(kbit: u32) -> String {
    if kbit >= 1000 && kbit.is_multiple_of(100) {
        format!("{} Mbit/s", kbit as f64 / 1000.0)
    } else {
        format!("{kbit} kbit/s")
    }
}

fn fmt_bytes(b: u64) -> String {
    const UNITS: [&str; 5] = ["B", "kB", "MB", "GB", "TB"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1000.0 && i < UNITS.len() - 1 {
        v /= 1000.0;
        i += 1;
    }
    if i == 0 {
        format!("{b} B")
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

/// "30m", "2h", "1h30m" or "45" (minutes).
fn parse_duration(s: &str) -> Res<u64> {
    let mut total = 0u64;
    let mut num = String::new();
    for c in s.trim().chars() {
        if c.is_ascii_digit() {
            num.push(c);
            continue;
        }
        let n: u64 = num.parse().map_err(|_| format!("invalid duration '{s}' (examples: 30m, 2h)"))?;
        total += n * match c {
            'h' => 3600,
            'm' => 60,
            's' => 1,
            'd' => 86400,
            _ => return Err(format!("invalid duration '{s}' (examples: 30m, 2h)")),
        };
        num.clear();
    }
    if !num.is_empty() {
        total += num.parse::<u64>().map_err(|_| format!("invalid duration '{s}'"))? * 60;
    }
    if total == 0 {
        return Err(format!("invalid duration '{s}'"));
    }
    Ok(total)
}

/// Next occurrence of a local wall-clock time "HH:MM".
fn parse_until(s: &str) -> Res<u64> {
    let (h, m) = s.split_once(':').ok_or_else(|| format!("invalid time '{s}' (use HH:MM)"))?;
    let (h, m): (u64, u64) = (h.parse().map_err(|_| "invalid hour")?, m.parse().map_err(|_| "invalid minute")?);
    if h > 23 || m > 59 {
        return Err(format!("invalid time '{s}'"));
    }
    Ok(apctl_common::next_local_time(now_unix(), h, m))
}

fn fmt_rule(r: &DeviceRule) -> Vec<String> {
    let mut v = Vec::new();
    let now = now_unix();
    if r.paused(now) {
        v.push(match r.paused_until {
            Some(0) | None => "PAUSED".to_string(),
            Some(t) => format!("PAUSED for {}", fmt_duration(t - now)),
        });
    }
    if let Some(route) = r.route {
        v.push(format!("route {route}"));
    }
    if let Some(k) = r.limit.down_kbit {
        v.push(format!("down ≤ {}", fmt_rate(k)));
    }
    if let Some(k) = r.limit.up_kbit {
        v.push(format!("up ≤ {}", fmt_rate(k)));
    }
    v
}

type Res<T> = Result<T, String>;

fn proxy() -> Res<DaemonProxyBlocking<'static>> {
    let conn = zbus::blocking::Connection::system().map_err(|e| format!("cannot reach the system bus: {e}"))?;
    DaemonProxyBlocking::new(&conn).map_err(|e| error_text(&e))
}

fn call<T>(r: zbus::Result<T>) -> Res<T> {
    r.map_err(|e| error_text(&e))
}

fn status(p: &DaemonProxyBlocking) -> Res<Status> {
    parse(&call(p.status())?)
}

fn read_password(prompt: &str) -> Res<String> {
    if std::io::stdin().is_terminal() {
        let a = rpassword::prompt_password(prompt).map_err(|e| e.to_string())?;
        let b = rpassword::prompt_password("Repeat: ").map_err(|e| e.to_string())?;
        if a != b {
            return Err("passwords do not match".into());
        }
        Ok(a)
    } else {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s).map_err(|e| e.to_string())?;
        Ok(s.trim_end_matches(['\r', '\n']).to_string())
    }
}

impl ProfileOpts {
    fn apply(self, p: &mut Profile) -> Res<()> {
        if let Some(v) = self.ssid {
            p.ssid = v;
        }
        if let Some(v) = self.security {
            p.security = v;
        }
        if let Some(v) = self.password {
            p.passphrase = v;
        } else if self.password_stdin {
            let mut s = String::new();
            std::io::stdin().read_to_string(&mut s).map_err(|e| e.to_string())?;
            p.passphrase = s.trim_end_matches(['\r', '\n']).to_string();
        }
        if let Some(v) = self.iface {
            p.iface = v;
        }
        if let Some(v) = self.band {
            p.band = v;
        }
        if let Some(v) = self.channel {
            p.channel = (v != 0).then_some(v);
        }
        if let Some(v) = self.on_conflict {
            p.on_conflict = v;
        }
        if let Some(v) = self.route {
            p.route = v;
        }
        if let Some(v) = self.vpn {
            p.vpn_iface = v;
        }
        if let Some(v) = self.address {
            p.address = if v == "auto" { None } else { Some(v.parse::<Ipv4Net>().map_err(|e| format!("--address: {e}"))?) };
        }
        if let Some(v) = self.dns {
            p.dns = if v == "none" || v.is_empty() {
                Vec::new()
            } else {
                v.split(',').map(|s| s.trim().parse::<Ipv4Addr>().map_err(|e| format!("--dns '{s}': {e}"))).collect::<Res<_>>()?
            };
        }
        if let Some(v) = self.isolate {
            p.isolate_clients = v;
        }
        if let Some(v) = self.hidden {
            p.hidden = v;
        }
        if let Some(v) = self.country {
            p.country = (v != "none").then(|| v.to_ascii_uppercase());
        }
        if let Some(v) = self.max_clients {
            p.max_clients = (v != 0).then_some(v);
        }
        if let Some(v) = self.yield_to_uplink {
            p.yield_to_uplink = v;
        }
        if let Some(v) = self.domain {
            p.domain = v.to_ascii_lowercase();
        }
        if let Some(v) = self.force_dns {
            p.force_dns = v;
        }
        if let Some(v) = self.vpn_dns {
            p.vpn_dns = v;
        }
        if let Some(v) = self.host_discovery {
            p.host_broadcasts = v;
        }
        if let Some(v) = self.host_access {
            p.host_access = v;
        }
        if let Some(v) = self.adblock {
            p.adblock = v;
        }
        if let Some(v) = self.auto_off {
            p.auto_off_minutes = (v != 0).then_some(v);
        }
        if let Some(v) = self.wps {
            p.wps = v;
        }
        if let Some(v) = self.dedicated {
            p.dedicated = v;
        }
        if let Some(v) = self.allow_only {
            p.mac_allow_only = v;
        }
        if let Some(v) = &self.limit_down {
            p.limit.down_kbit = parse_rate(v)?;
        }
        if let Some(v) = &self.limit_up {
            p.limit.up_kbit = parse_rate(v)?;
        }
        if let Some(v) = self.home_network {
            p.home_network = v;
        }
        if let Some(v) = self.bridge {
            p.bridge = v;
        }
        if let Some(v) = self.bridged {
            p.bridged = v;
        }
        Ok(())
    }
}

fn fmt_duration(secs: u64) -> String {
    match secs {
        s if s < 60 => format!("{s}s"),
        s if s < 3600 => format!("{}m", s / 60),
        s => format!("{}h{:02}m", s / 3600, (s % 3600) / 60),
    }
}

fn fmt_freq(freq: u32) -> String {
    let band = match freq_band(freq) {
        Some(Band::G5) => "5 GHz",
        Some(_) => "2.4 GHz",
        None => "6 GHz",
    };
    format!("ch {} ({band})", freq_to_channel(freq).unwrap_or(0))
}

fn state_str(s: SessionState) -> &'static str {
    match s {
        SessionState::Starting => "starting",
        SessionState::Running => "running",
        SessionState::Yielding => "paused",
        SessionState::Waiting => "waiting",
        SessionState::Error => "error",
    }
}

fn route_str(s: &SessionStatus) -> String {
    match s.route {
        RouteMode::Vpn => format!(
            "vpn via {}{} ({})",
            s.vpn_iface,
            s.vpn_provider.as_ref().map(|p| format!(" {p}")).unwrap_or_default(),
            if s.vpn_up { "up" } else { "DOWN, clients offline" }
        ),
        RouteMode::Uplink => "uplink (bypasses VPN)".into(),
        RouteMode::Local => "local only (no internet)".into(),
    }
}

fn print_clients(s: &SessionStatus) {
    for c in &s.clients {
        let name = c.hostname.as_ref().map(|h| format!("{h}.{}", s.domain));
        let mut notes = Vec::new();
        if c.reserved {
            notes.push("reserved".to_string());
        }
        if let Some(src) = c.name_source.as_deref().filter(|s| *s != "reserved") {
            notes.push(format!("name via {src}"));
        }
        if c.new_device {
            notes.push("new".into());
        }
        notes.extend(c.rule.as_ref().map(fmt_rule).unwrap_or_default());
        println!(
            "      {}  {:<15}  {:<28}  {:<6} ↓{} ↑{}  {}",
            c.mac,
            c.ip.map(|i| i.to_string()).unwrap_or_else(|| "-".into()),
            name.as_deref().unwrap_or("-"),
            c.connected_secs.map(fmt_duration).unwrap_or_default(),
            fmt_bytes(c.down_bytes),
            fmt_bytes(c.up_bytes),
            notes.join(", ")
        );
    }
}

fn ago(ts: u64) -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    format!("{} ago", fmt_duration(now.saturating_sub(ts)))
}

fn print_status(st: &Status) {
    println!(
        "Host internet: {}    Default route: {}",
        if st.host_internet { "on" } else { "BLOCKED" },
        st.default_iface.as_deref().unwrap_or("none")
    );
    for w in &st.warnings {
        println!("warning: {w}");
    }
    if st.host_dns.enabled {
        match (&st.host_dns.problem, st.host_dns.active) {
            (Some(p), _) => println!("Ad blocking for this computer: NOT ACTIVE ({p})"),
            (None, true) => println!("Ad blocking for this computer: on (via {})", st.host_dns.method.as_deref().unwrap_or("?")),
            (None, false) => println!("Ad blocking for this computer: starting"),
        }
    }
    if st.adblock.domains > 0 || st.adblock.updating {
        println!(
            "Ad blocking: {} domains{}{}",
            st.adblock.domains,
            st.adblock.last_update.map(|t| format!(", updated {}", ago(t))).unwrap_or_default(),
            if st.adblock.updating { ", updating now" } else { "" }
        );
    }
    if st.profiles.is_empty() {
        println!("\nNo profiles. Create one with: apctl profile add <name> --ssid <ssid>");
        return;
    }
    println!();
    for p in &st.profiles {
        let Some(s) = st.session(&p.name) else {
            println!("o {}  \"{}\"  off  (route: {}, iface: {})", p.name, p.ssid, p.route, p.iface);
            if let Some(n) = &p.note {
                println!("    {n}");
            }
            continue;
        };
        print!("* {}  \"{}\"  {}", p.name, s.ssid, state_str(s.state));
        if let Some(f) = s.freq {
            print!("  {}", fmt_freq(f));
        }
        println!("  {}  {}", s.ap_iface, s.address);
        if let Some(m) = &s.message {
            println!("    {m}");
        }
        if s.bridged {
            println!("    bridged: devices are on the bridged network; routing, DNS and ad blocking are its router's job");
        } else {
            println!("    route: {}{}", route_str(s), if s.home_network { ", home network shared" } else { "" });
        }
        if !s.limit.is_none() {
            let d = s.limit.down_kbit.map(fmt_rate).unwrap_or_else(|| "unlimited".into());
            let u = s.limit.up_kbit.map(fmt_rate).unwrap_or_else(|| "unlimited".into());
            println!("    speed cap: down {d}, up {u}");
        }
        if s.mac_allow_only || !s.blocked_macs.is_empty() {
            println!(
                "    MAC filter: {}{}",
                if s.mac_allow_only { "allowed devices only" } else { "open" },
                if s.blocked_macs.is_empty() { String::new() } else { format!(", {} blocked", s.blocked_macs.len()) }
            );
        }
        println!("    data today: ↓{} ↑{}", fmt_bytes(s.down_today), fmt_bytes(s.up_today));
        if let Some(n) = &s.vpn_note {
            println!("    VPN: {n}");
        }
        if let Some(d) = &s.vpn_dns {
            println!("    DNS via VPN: {d}");
        }
        if let Some(d) = &s.dns_problem {
            println!("    DNS PROBLEM: {d}");
        }
        if let Some(w) = &s.wps_state {
            println!("    WPS: {w}");
        }
        println!(
            "    dns: *.{}{}{}",
            s.domain,
            if s.adblock { ", ad blocking on" } else { "" },
            s.auto_off_in.map(|x| format!(", turns off in {} without clients", fmt_duration(x))).unwrap_or_default()
        );
        match &s.uplink {
            Some(u) => println!("    uplink: {} -> \"{}\" {}", u.iface, u.ssid.as_deref().unwrap_or("?"), fmt_freq(u.freq)),
            None => println!("    uplink: Wi-Fi not connected"),
        }
        println!("    clients: {}", s.clients.len());
        print_clients(s);
    }
}

fn wait_up(p: &DaemonProxyBlocking, name: &str) -> Res<()> {
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut last: Option<(SessionState, Option<String>)> = None;
    loop {
        let st = status(p)?;
        let s = st.session(name).ok_or("hotspot stopped")?;
        let cur = (s.state, s.message.clone());
        if last.as_ref() != Some(&cur) {
            match &s.message {
                Some(m) => eprintln!("{}: {m}", state_str(s.state)),
                None => eprintln!("{}", state_str(s.state)),
            }
            last = Some(cur);
        }
        match s.state {
            SessionState::Running => {
                println!("\"{}\" is up on {}, route: {}", s.ssid, s.freq.map(fmt_freq).unwrap_or_default(), route_str(s));
                return Ok(());
            }
            SessionState::Error if s.message.as_deref().is_some_and(|m| !m.contains("retrying")) => {
                return Err("the hotspot could not start (it stays enabled; fix the cause or run apctl down)".into());
            }
            _ => {}
        }
        if Instant::now() > deadline {
            return Err("timed out waiting for the AP; check apctl status or journalctl -u apctld".into());
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn run(cli: Cli) -> Res<()> {
    let p = proxy()?;
    match cli.cmd {
        Cmd::Status { json } => {
            if json {
                println!("{}", call(p.status())?);
            } else {
                print_status(&status(&p)?);
            }
        }
        Cmd::List => {
            let color = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
            for pr in status(&p)?.profiles {
                let (strength, _) = pr.strength();
                let (word, code) = match strength {
                    SecurityStrength::Strong => ("strong", "32"),
                    SecurityStrength::Weak => ("weak", "33"),
                    SecurityStrength::None => ("none", "31"),
                };
                let rating = format!("{:<6}", word);
                let rating = if color { format!("\x1b[1;{code}m{rating}\x1b[0m") } else { rating };
                println!(
                    "{:<16} {:<24} {:<8} {:<10} {} {:<7} {}",
                    pr.name,
                    format!("\"{}\"", pr.ssid),
                    pr.iface,
                    pr.security,
                    rating,
                    pr.route,
                    if pr.active { "active" } else { "" }
                );
            }
        }
        Cmd::Up { profile, no_wait } => {
            call(p.start(&profile))?;
            if !no_wait {
                wait_up(&p, &profile)?;
            }
        }
        Cmd::Down { profile, all } => {
            if all {
                call(p.stop_all())?;
            } else {
                call(p.stop(&profile.expect("required by clap")))?;
            }
        }
        Cmd::Route { profile, mode } => {
            call(p.set_route(&profile, mode.as_str()))?;
            println!("{profile}: {}", mode.label());
        }
        Cmd::HostInternet { state } => {
            call(p.set_host_internet(matches!(state, OnOff::On)))?;
        }
        Cmd::Clients { profile } => {
            let st = status(&p)?;
            let s = st.session(&profile).ok_or_else(|| format!("'{profile}' is not running"))?;
            if s.clients.is_empty() {
                println!("no clients");
            }
            print_clients(s);
        }
        Cmd::Ifaces => {
            let ifs: Interfaces = parse(&call(p.interfaces())?)?;
            let color = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
            println!("Wi-Fi:");
            for w in &ifs.wifi {
                let (sharing, why) = w.sharing();
                let (word, code) = match sharing {
                    Sharing::Yes => ("shares", "32"),
                    Sharing::NotOnThisChannel => ("not now", "33"),
                    Sharing::ApOnly => ("AP only", "33"),
                    Sharing::NoAp => ("no AP", "31"),
                };
                let word = format!("{word:<8}");
                let word = if color { format!("\x1b[1;{code}m{word}\x1b[0m") } else { word };
                let link = match w.uplink_freq {
                    Some(f) => format!("connected, ch {}", freq_to_channel(f).unwrap_or(0)),
                    None => "not connected".into(),
                };
                println!("  {:<10} {:<6} {:<17} {word} {why}", w.name, w.phy, link);
            }
            println!("VPN / tunnel:");
            if ifs.vpns.is_empty() {
                for v in &ifs.vpn {
                    println!("  {v}");
                }
            }
            for v in &ifs.vpns {
                let carries = if !v.up {
                    "not connected".to_string()
                } else if v.full_tunnel {
                    "all traffic".to_string()
                } else {
                    format!("only {}", v.networks.join(", "))
                };
                println!("  {:<14} {:<24} {carries}", v.name, v.provider);
                if let Some(n) = v.note.as_ref().filter(|_| v.up) {
                    println!("  {:<14} {n}", "");
                }
            }
            println!("Wired:");
            for w in &ifs.wired {
                println!("  {w}");
            }
            println!("Bridges (for bridged hotspots):");
            if ifs.bridges.is_empty() {
                println!("  none");
            }
            for b in &ifs.bridges {
                println!("  {:<10} ports: {}", b.name, if b.ports.is_empty() { "none".into() } else { b.ports.join(", ") });
            }
        }
        Cmd::Watch => {
            print_status(&status(&p)?);
            let signals = call(p.receive_status_changed())?;
            for _ in signals {
                println!("\n----");
                print_status(&status(&p)?);
            }
        }
        Cmd::Events => {
            let signals = call(p.receive_hotspot_event())?;
            for sig in signals {
                let Ok(args) = sig.args() else { continue };
                let Ok(e) = parse::<Event>(args.event_json()) else { continue };
                let t = std::process::Command::new("date").arg("+%H:%M:%S").output().ok().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
                println!("{} [{}] {}: {}", t.unwrap_or_default(), e.kind.as_str(), e.title, e.body);
            }
        }
        Cmd::Device { profile, mac, action } => {
            let mac = normalize_mac(&mac).ok_or_else(|| format!("invalid MAC address '{mac}'"))?;
            let pr: Profile = parse(&call(p.get_profile(&profile))?)?;
            let mut rule = pr.device(&mac).cloned().unwrap_or(DeviceRule { mac: mac.clone(), ..Default::default() });
            let list = |l: &str| -> Res<()> { call(p.set_mac_access(&profile, &mac, l)) };
            match action {
                DeviceCmd::Block => {
                    list("blocked")?;
                    println!("{mac} is blocked from '{profile}'");
                    return Ok(());
                }
                DeviceCmd::Allow => {
                    list("allowed")?;
                    println!("{mac} is on the allowed list of '{profile}'{}", if pr.mac_allow_only { "" } else { " (takes effect with --allow-only true)" });
                    return Ok(());
                }
                DeviceCmd::Forget => {
                    list("none")?;
                    println!("{mac} is on neither list of '{profile}'");
                    return Ok(());
                }
                DeviceCmd::Pause { duration, until } => {
                    rule.paused_until = Some(match (duration, until) {
                        (Some(d), _) => now_unix() + parse_duration(&d)?,
                        (_, Some(u)) => parse_until(&u)?,
                        _ => 0,
                    });
                }
                DeviceCmd::Resume => rule.paused_until = None,
                DeviceCmd::Route { mode } => {
                    rule.route = match mode.as_str() {
                        "default" | "hotspot" => None,
                        m => Some(m.parse().map_err(|_| format!("route must be local, uplink, vpn or default, not '{m}'"))?),
                    };
                }
                DeviceCmd::Limit { down, up } => {
                    if down.is_none() && up.is_none() {
                        return Err("give --down and/or --up, e.g. --down 5M".into());
                    }
                    if let Some(d) = down {
                        rule.limit.down_kbit = parse_rate(&d)?;
                    }
                    if let Some(u) = up {
                        rule.limit.up_kbit = parse_rate(&u)?;
                    }
                }
            }
            call(p.set_device(&profile, &serde_json::to_string(&rule).map_err(|e| e.to_string())?))?;
            let desc = fmt_rule(&rule);
            println!("{mac} on '{profile}': {}", if desc.is_empty() { "no special settings".into() } else { desc.join(", ") });
        }
        Cmd::Usage { profile, range, reset } => {
            if reset {
                call(p.reset_usage())?;
                println!("usage data cleared");
                return Ok(());
            }
            if !matches!(range.as_str(), "24h" | "7d" | "30d") {
                return Err("range must be 24h, 7d or 30d".into());
            }
            let r: UsageReport = parse(&call(p.get_usage(&range))?)?;
            let mut any = false;
            for h in r.hotspots.iter().filter(|h| profile.as_ref().is_none_or(|n| *n == h.profile)) {
                any = true;
                println!("{}  ↓{} ↑{}  (last {range})", h.profile, fmt_bytes(h.down), fmt_bytes(h.up));
                for d in &h.devices {
                    println!("    {}  {:<24}  ↓{:<9} ↑{}", d.mac, d.name.as_deref().unwrap_or("-"), fmt_bytes(d.down), fmt_bytes(d.up));
                }
            }
            if !any {
                println!("no data yet");
            }
        }
        Cmd::Profile(cmd) => match cmd {
            ProfileCmd::Show { name, json } => {
                let raw = call(p.get_profile(&name))?;
                if json {
                    println!("{raw}");
                } else {
                    let pr: Profile = parse(&raw)?;
                    print!("{}", toml::to_string_pretty(&pr).map_err(|e| e.to_string())?);
                }
            }
            ProfileCmd::Add { name, opts } => {
                let exists = status(&p)?.profiles.iter().any(|x| x.name == name);
                if exists {
                    return Err(format!("profile '{name}' exists; use apctl profile set"));
                }
                let mut pr = Profile::new(&name, &name, "");
                let need_prompt = opts.password.is_none() && !opts.password_stdin;
                opts.apply(&mut pr)?;
                if need_prompt && pr.security != Security::Open {
                    pr.passphrase = read_password("Password (8-63 characters): ")?;
                }
                let saved: Profile = parse(&call(p.save_profile(&serde_json::to_string(&pr).map_err(|e| e.to_string())?))?)?;
                println!(
                    "created '{}' (\"{}\", {} on {}, route {}). Start it with: apctl up {}",
                    saved.name,
                    saved.ssid,
                    saved.address.map(|a| a.to_string()).unwrap_or_default(),
                    saved.iface,
                    saved.route,
                    saved.name
                );
            }
            ProfileCmd::Set { name, opts } => {
                let mut pr: Profile = parse(&call(p.get_profile(&name))?)?;
                opts.apply(&mut pr)?;
                call(p.save_profile(&serde_json::to_string(&pr).map_err(|e| e.to_string())?))?;
                println!("updated '{name}'");
            }
            ProfileCmd::Rm { name } => call(p.delete_profile(&name))?,
            ProfileCmd::Export { names, output } => {
                let names = if names.is_empty() { status(&p)?.profiles.into_iter().map(|x| x.name).collect() } else { names };
                let profiles = names.iter().map(|n| load(&p, n)).collect::<Res<Vec<_>>>()?;
                let text = serde_json::to_string_pretty(&apctl_common::ProfileBundle::new(profiles)).map_err(|e| e.to_string())?;
                match output {
                    Some(path) => {
                        use std::io::Write;
                        use std::os::unix::fs::OpenOptionsExt;
                        let mut f = std::fs::OpenOptions::new()
                            .write(true)
                            .create(true)
                            .truncate(true)
                            .mode(0o600)
                            .open(&path)
                            .map_err(|e| format!("{}: {e}", path.display()))?;
                        f.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
                        eprintln!("exported {} profile(s) to {} (contains passwords)", names.len(), path.display());
                    }
                    None => println!("{text}"),
                }
            }
            ProfileCmd::Import { file, replace } => {
                let text = std::fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
                let existing: Vec<String> = status(&p)?.profiles.into_iter().map(|x| x.name).collect();
                for pr in apctl_common::ProfileBundle::parse(&text)? {
                    if existing.contains(&pr.name) && !replace {
                        println!("skipped '{}': already exists (use --replace)", pr.name);
                        continue;
                    }
                    let saved = import_one(&p, pr.clone())?;
                    println!("imported '{}' (\"{}\", {})", saved.name, saved.ssid, saved.address.map(|a| a.to_string()).unwrap_or_default());
                }
            }
        },
        Cmd::Lease(cmd) => lease_cmd(&p, cmd)?,
        Cmd::Dns(cmd) => dns_cmd(&p, cmd)?,
        Cmd::Adblock(cmd) => adblock_cmd(&p, cmd)?,
        Cmd::Qr { profile } => {
            let pr = load(&p, &profile)?;
            let code = qrcode::QrCode::new(pr.wifi_qr_payload()).map_err(|e| e.to_string())?;
            let art = code
                .render::<qrcode::render::unicode::Dense1x2>()
                .dark_color(qrcode::render::unicode::Dense1x2::Light)
                .light_color(qrcode::render::unicode::Dense1x2::Dark)
                .quiet_zone(true)
                .build();
            println!("{art}");
            println!("Network:  {}", pr.ssid);
            if pr.security != Security::Open {
                println!("Password: {}", pr.passphrase);
            }
        }
        Cmd::Wps { profile, pin, cancel } => {
            if cancel {
                call(p.wps_cancel(&profile))?;
                println!("WPS cancelled");
            } else if let Some(pin) = pin {
                call(p.wps_pin(&profile, &pin))?;
                println!("WPS PIN accepted for 2 minutes; start WPS PIN on the device now");
            } else {
                call(p.wps_push_button(&profile))?;
                println!("WPS is open for 2 minutes: press the WPS button on the device");
                let deadline = Instant::now() + Duration::from_secs(125);
                while Instant::now() < deadline {
                    std::thread::sleep(Duration::from_secs(2));
                    let state = status(&p)?.session(&profile).and_then(|s| s.wps_state.clone());
                    match state.as_deref() {
                        Some("waiting") => {}
                        Some(st) => {
                            println!("WPS {st}");
                            break;
                        }
                        None => break,
                    }
                }
            }
        }
    }
    Ok(())
}

fn load(p: &DaemonProxyBlocking, name: &str) -> Res<Profile> {
    parse(&call(p.get_profile(name))?)
}

fn save(p: &DaemonProxyBlocking, pr: &Profile) -> Res<()> {
    call(p.save_profile(&serde_json::to_string(pr).map_err(|e| e.to_string())?)).map(|_| ())
}

/// Saves an imported profile; if its subnet clashes on this machine, a free one is assigned.
fn import_one(p: &DaemonProxyBlocking, pr: Profile) -> Res<Profile> {
    let json = |pr: &Profile| serde_json::to_string(pr).map_err(|e| e.to_string());
    match call(p.save_profile(&json(&pr)?)) {
        Ok(s) => parse(&s),
        Err(e) if e.contains("overlaps") && pr.address.is_some() => {
            let mut pr = pr;
            pr.address = None;
            pr.reservations.clear();
            eprintln!("'{}': its subnet is taken here, assigning a new one (reservations dropped)", pr.name);
            parse(&call(p.save_profile(&json(&pr)?))?)
        }
        Err(e) => Err(format!("'{}': {e}", pr.name)),
    }
}

fn mac_arg(mac: &str) -> Res<String> {
    normalize_mac(mac).ok_or_else(|| format!("invalid MAC address '{mac}'"))
}

fn lease_cmd(p: &DaemonProxyBlocking, cmd: LeaseCmd) -> Res<()> {
    match cmd {
        LeaseCmd::List { profile } => {
            let pr = load(p, &profile)?;
            for r in &pr.reservations {
                let name = r.hostname.as_ref().map(|h| format!("{h}.{}", pr.domain)).unwrap_or_default();
                println!("{}  {:<15}  {name}", r.mac, r.ip);
            }
        }
        LeaseCmd::Add { profile, mac, ip, name } => {
            let mut pr = load(p, &profile)?;
            let mac = mac_arg(&mac)?;
            pr.reservations.retain(|r| r.mac != mac);
            pr.reservations.push(Reservation { mac, ip, hostname: name });
            save(p, &pr)?;
        }
        LeaseCmd::Pin { profile, mac, name } => {
            let mac = mac_arg(&mac)?;
            let st = status(p)?;
            let s = st.session(&profile).ok_or_else(|| format!("'{profile}' is not running"))?;
            let c = s.clients.iter().find(|c| c.mac == mac).ok_or_else(|| format!("{mac} is not connected"))?;
            let ip = c.ip.ok_or("that client has no DHCP lease yet")?;
            let hostname = name.or_else(|| c.hostname.clone()).filter(|h| apctl_common::valid_label(h));
            let mut pr = load(p, &profile)?;
            pr.reservations.retain(|r| r.mac != mac);
            pr.reservations.push(Reservation { mac: mac.clone(), ip, hostname });
            save(p, &pr)?;
            println!("{mac} now always gets {ip}");
        }
        LeaseCmd::Rm { profile, mac } => {
            let mut pr = load(p, &profile)?;
            let mac = mac_arg(&mac)?;
            let n = pr.reservations.len();
            pr.reservations.retain(|r| r.mac != mac);
            if n == pr.reservations.len() {
                return Err(format!("no reservation for {mac}"));
            }
            save(p, &pr)?;
        }
    }
    Ok(())
}

fn dns_cmd(p: &DaemonProxyBlocking, cmd: DnsCmd) -> Res<()> {
    match cmd {
        DnsCmd::List { profile } => {
            let pr = load(p, &profile)?;
            println!("gateway.{:<30} {}", pr.domain, pr.address.map(|a| a.addr().to_string()).unwrap_or_default());
            for r in &pr.reservations {
                if let Some(h) = &r.hostname {
                    println!("{:<38} {}  (lease)", format!("{h}.{}", pr.domain), r.ip);
                }
            }
            for d in &pr.dns_records {
                let full = if d.name.contains('.') { d.name.clone() } else { format!("{}.{}", d.name, pr.domain) };
                println!("{full:<38} {}", d.ip);
            }
        }
        DnsCmd::Add { profile, name, ip } => {
            let mut pr = load(p, &profile)?;
            let name = name.to_ascii_lowercase();
            pr.dns_records.retain(|d| d.name != name);
            pr.dns_records.push(DnsRecord { name, ip });
            save(p, &pr)?;
        }
        DnsCmd::Rm { profile, name } => {
            let mut pr = load(p, &profile)?;
            let n = pr.dns_records.len();
            pr.dns_records.retain(|d| !d.name.eq_ignore_ascii_case(&name));
            if n == pr.dns_records.len() {
                return Err(format!("no record named '{name}'"));
            }
            save(p, &pr)?;
        }
    }
    Ok(())
}

fn adblock_status(p: &DaemonProxyBlocking) -> Res<AdblockStatus> {
    parse(&call(p.get_adblock())?)
}

fn save_adblock(p: &DaemonProxyBlocking, cfg: &AdblockConfig) -> Res<()> {
    call(p.set_adblock_config(&serde_json::to_string(cfg).map_err(|e| e.to_string())?))
}

fn edit_domains(list: &mut Vec<String>, action: AddRm, domain: &str) -> Res<()> {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    match action {
        AddRm::Add if !list.contains(&d) => list.push(d),
        AddRm::Add => {}
        AddRm::Rm => {
            let n = list.len();
            list.retain(|x| *x != d);
            if n == list.len() {
                return Err(format!("{d} is not in the list"));
            }
        }
    }
    Ok(())
}

fn adblock_cmd(p: &DaemonProxyBlocking, cmd: AdblockCmd) -> Res<()> {
    match cmd {
        AdblockCmd::Status => {
            let st = adblock_status(p)?;
            println!(
                "{} domains blocked{}; automatic update {}",
                st.summary.domains,
                if st.summary.updating { " (updating now)" } else { "" },
                match st.config.update_hours {
                    0 => "off".to_string(),
                    h => format!("every {h}h"),
                }
            );
            for (l, s) in st.config.lists.iter().zip(&st.lists) {
                let state = match (&s.error, s.updated) {
                    (Some(e), _) => format!("error: {e}"),
                    (None, Some(t)) => format!("{} domains, {}", s.domains, ago(t)),
                    (None, None) if l.enabled => "not downloaded yet".into(),
                    _ => String::new(),
                };
                println!(
                    "  [{}] {:<18} {:<5} {:<30} {state}",
                    if l.enabled { "x" } else { " " },
                    l.id,
                    if l.kind == ListKind::Allow { "allow" } else { "block" },
                    l.name
                );
            }
            if !st.config.allow.is_empty() {
                println!("allowed: {}", st.config.allow.join(", "));
            }
            if !st.config.block.is_empty() {
                println!("blocked: {}", st.config.block.join(", "));
            }
        }
        AdblockCmd::Update => {
            call(p.update_blocklists())?;
            println!("updating in the background; check with: apctl adblock status");
        }
        AdblockCmd::On { profile } => call(p.set_profile_adblock(&profile, true))?,
        AdblockCmd::Off { profile } => call(p.set_profile_adblock(&profile, false))?,
        AdblockCmd::Enable { id } => toggle_list(p, &id, true)?,
        AdblockCmd::Disable { id } => toggle_list(p, &id, false)?,
        AdblockCmd::AddList { url, name, allow } => {
            let mut cfg = adblock_status(p)?.config;
            if cfg.lists.iter().any(|l| l.url == url) {
                return Err("that list is already configured".into());
            }
            let base: String = url
                .trim_end_matches('/')
                .rsplit('/')
                .next()
                .unwrap_or("list")
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' })
                .collect();
            let mut id = format!("custom-{}", base.trim_matches('-'));
            let mut n = 2;
            while cfg.lists.iter().any(|l| l.id == id) {
                id = format!("custom-{}-{n}", base.trim_matches('-'));
                n += 1;
            }
            cfg.lists.push(FilterList {
                id: id.clone(),
                name: name.unwrap_or_else(|| url.clone()),
                url,
                kind: if allow { ListKind::Allow } else { ListKind::Block },
                enabled: true,
                builtin: false,
                description: String::new(),
            });
            save_adblock(p, &cfg)?;
            println!("added '{id}'; downloading in the background");
        }
        AdblockCmd::RmList { id } => {
            let mut cfg = adblock_status(p)?.config;
            match cfg.lists.iter().position(|l| l.id == id) {
                Some(i) if cfg.lists[i].builtin => return Err("built-in lists can only be disabled".into()),
                Some(i) => {
                    cfg.lists.remove(i);
                }
                None => return Err(format!("no list with id '{id}'")),
            }
            save_adblock(p, &cfg)?;
        }
        AdblockCmd::Allow { action, domain } => {
            let mut cfg = adblock_status(p)?.config;
            edit_domains(&mut cfg.allow, action, &domain)?;
            save_adblock(p, &cfg)?;
        }
        AdblockCmd::Block { action, domain } => {
            let mut cfg = adblock_status(p)?.config;
            edit_domains(&mut cfg.block, action, &domain)?;
            save_adblock(p, &cfg)?;
        }
        AdblockCmd::Check { domain } => {
            let r: DomainCheck = parse(&call(p.check_domain(&domain))?)?;
            if r.blocked {
                println!(
                    "{} is BLOCKED via {} ({})",
                    r.domain,
                    r.matched.unwrap_or_default(),
                    if r.sources.is_empty() { "unknown list".into() } else { r.sources.join(", ") }
                );
            } else if let Some(a) = r.allowed_by {
                println!("{} is allowed (allowlist entry {a})", r.domain);
            } else {
                println!("{} is not blocked", r.domain);
            }
        }
        AdblockCmd::Host { state } => call(p.set_host_adblock(matches!(state, OnOff::On)))?,
        AdblockCmd::ResetStats => call(p.reset_metrics())?,
        AdblockCmd::Stats { range, recent, blocked } => {
            if !apctl_common::METRIC_RANGES.contains(&range.as_str()) {
                return Err(format!("range must be one of {}", apctl_common::METRIC_RANGES.join(", ")));
            }
            let r: MetricsReport = parse(&call(p.get_metrics(&range))?)?;
            print_stats(&r, recent, blocked);
        }
        AdblockCmd::Interval { hours } => {
            let mut cfg = adblock_status(p)?.config;
            cfg.update_hours = hours;
            save_adblock(p, &cfg)?;
        }
    }
    Ok(())
}

fn sparkline(values: &[u64]) -> String {
    const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let max = values.iter().copied().max().unwrap_or(0).max(1);
    values.iter().map(|v| if *v == 0 { ' ' } else { BARS[((*v * 7) / max) as usize] }).collect()
}

fn print_stats(r: &MetricsReport, recent: usize, only_blocked: bool) {
    let pct = if r.total > 0 { r.blocked as f64 * 100.0 / r.total as f64 } else { 0.0 };
    println!(
        "Last {}: {} queries, {} blocked ({pct:.1}%), {} domains on the blocklist",
        r.range, r.total, r.blocked, r.blocklist_domains
    );
    let totals: Vec<u64> = r.series.iter().map(|p| p.total).collect();
    let blocked: Vec<u64> = r.series.iter().map(|p| p.blocked).collect();
    println!("  queries |{}|", sparkline(&totals));
    println!("  blocked |{}|", sparkline(&blocked));
    let since = ago(r.since);
    let section = |title: &str, items: Vec<(String, String)>| {
        if items.is_empty() {
            return;
        }
        println!("\n{title} (since {since}):");
        for (a, b) in items {
            println!("  {b:>8}  {a}");
        }
    };
    section("Top blocked", r.top_blocked.iter().take(10).map(|d| (d.domain.clone(), d.count.to_string())).collect());
    section("Top allowed", r.top_allowed.iter().take(10).map(|d| (d.domain.clone(), d.count.to_string())).collect());
    section(
        "Clients",
        r.clients
            .iter()
            .map(|c| {
                let label = match &c.name {
                    Some(n) => format!("{n} ({})", c.client),
                    None => c.client.clone(),
                };
                (label, format!("{}/{}", c.blocked, c.total))
            })
            .collect(),
    );
    if recent > 0 {
        println!("\nRecent queries:");
        for q in r.recent.iter().filter(|q| !only_blocked || q.status == QueryStatus::Blocked).take(recent) {
            let status = match q.status {
                QueryStatus::Blocked => "BLOCKED",
                QueryStatus::Forwarded => "ok",
                QueryStatus::Cached => "cached",
                QueryStatus::Local => "local",
            };
            println!("  {:>8}  {status:<7}  {:<6} {:<40}  {}", ago(q.t), q.qtype, q.domain, q.client);
        }
    }
}

fn toggle_list(p: &DaemonProxyBlocking, id: &str, enabled: bool) -> Res<()> {
    let mut cfg = adblock_status(p)?.config;
    let l = cfg.lists.iter_mut().find(|l| l.id == id).ok_or_else(|| format!("no list with id '{id}' (see apctl adblock status)"))?;
    l.enabled = enabled;
    save_adblock(p, &cfg)
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("apctl: {e}");
            ExitCode::FAILURE
        }
    }
}

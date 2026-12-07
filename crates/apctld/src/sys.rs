use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use apctl_common::{valid_ifname, Client, Link, WifiIface};
use ipnet::Ipv4Net;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

const CMD_TIMEOUT: Duration = Duration::from_secs(30);

pub fn command(prog: &str) -> Command {
    let mut cmd = Command::new(prog);
    cmd.env("LC_ALL", "C").stdin(Stdio::null()).kill_on_drop(true);
    cmd
}

pub async fn run(prog: &str, args: &[&str]) -> Result<String> {
    run_input(prog, args, None).await
}

pub async fn run_input(prog: &str, args: &[&str], input: Option<&str>) -> Result<String> {
    let mut cmd = command(prog);
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if input.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd.spawn().with_context(|| format!("cannot run {prog} (is it installed?)"))?;
    if let Some(input) = input {
        let mut stdin = child.stdin.take().expect("piped stdin");
        stdin.write_all(input.as_bytes()).await?;
        drop(stdin);
    }
    let out = tokio::time::timeout(CMD_TIMEOUT, child.wait_with_output())
        .await
        .map_err(|_| anyhow!("{prog} {} timed out", args.join(" ")))??;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let err = err.trim();
        bail!("{prog} {}: {}", args.join(" "), if err.is_empty() { "failed" } else { err });
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

pub async fn run_logged(prog: &str, args: &[&str]) -> bool {
    match run(prog, args).await {
        Ok(_) => true,
        Err(e) => {
            log::debug!("{e:#}");
            false
        }
    }
}

pub async fn has_program(prog: &str) -> bool {
    std::env::var_os("PATH")
        .map(|paths| std::env::split_paths(&paths).any(|p| p.join(prog).is_file()))
        .unwrap_or(false)
}

pub fn iface_exists(name: &str) -> bool {
    Path::new("/sys/class/net").join(name).exists()
}

pub(crate) fn read_sys(path: &str) -> Option<String> {
    std::fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

pub fn list_ifaces() -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir("/sys/class/net")
        .map(|rd| rd.filter_map(|e| e.ok()?.file_name().into_string().ok()).collect())
        .unwrap_or_default();
    v.sort();
    v
}

pub fn ifindex(name: &str) -> Option<u32> {
    read_sys(&format!("/sys/class/net/{name}/ifindex"))?.parse().ok()
}

pub fn phy_of(iface: &str) -> Option<String> {
    read_sys(&format!("/sys/class/net/{iface}/phy80211/name"))
}

pub fn mac_of(iface: &str) -> Option<[u8; 6]> {
    let s = read_sys(&format!("/sys/class/net/{iface}/address"))?;
    let mut mac = [0u8; 6];
    let parts: Vec<_> = s.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    for (i, p) in parts.iter().enumerate() {
        mac[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(mac)
}

/// Some drivers refuse a second interface with the parent's MAC, so derive a
/// locally administered one that is unique per slot.
pub fn derive_ap_mac(parent: [u8; 6], slot: u8) -> String {
    let mut mac = parent;
    mac[0] = (mac[0] | 0x02) & 0xfe;
    if mac == parent {
        mac[0] ^= 0x04;
    }
    mac[5] = mac[5].wrapping_add(slot);
    mac.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

pub fn wifi_ifaces() -> Vec<String> {
    list_ifaces()
        .into_iter()
        .filter(|i| !i.starts_with("apctl") && Path::new(&format!("/sys/class/net/{i}/phy80211")).exists())
        .collect()
}

pub async fn link(iface: &str) -> Option<Link> {
    let out = run("iw", &["dev", iface, "link"]).await.ok()?;
    parse_link(iface, &out)
}

pub fn parse_link(iface: &str, out: &str) -> Option<Link> {
    if !out.starts_with("Connected to") {
        return None;
    }
    let mut ssid = None;
    let mut freq = None;
    for line in out.lines().map(str::trim) {
        if let Some(v) = line.strip_prefix("SSID: ") {
            ssid = Some(v.to_string());
        } else if let Some(v) = line.strip_prefix("freq: ") {
            freq = v.split_whitespace().next().and_then(|f| f.parse::<f64>().ok()).map(|f| f as u32);
        }
    }
    Some(Link { iface: iface.into(), ssid, freq: freq? })
}

pub async fn wifi_info(iface: &str) -> WifiIface {
    let phy = phy_of(iface).unwrap_or_default();
    let info = if phy.is_empty() { String::new() } else { run("iw", &["phy", &phy, "info"]).await.unwrap_or_default() };
    let (concurrent_ap, max_channels) = parse_combinations(&info);
    let uplink_freq = link(iface).await.map(|l| l.freq);
    let ap_freqs = if phy.is_empty() { Vec::new() } else { usable_freqs(&phy).await };
    WifiIface {
        name: iface.into(),
        phy,
        concurrent_ap,
        max_channels,
        ap_supported: parse_ap_supported(&info),
        connected: uplink_freq.is_some(),
        uplink_freq,
        ap_freqs,
    }
}

/// "Supported interface modes:" lists "* AP" when the driver can be an access point.
pub fn parse_ap_supported(info: &str) -> bool {
    let mut in_modes = false;
    for line in info.lines() {
        let t = line.trim();
        if t.starts_with("Supported interface modes:") {
            in_modes = true;
        } else if in_modes {
            match t.strip_prefix("* ") {
                Some(m) if m.trim() == "AP" => return true,
                Some(_) => {}
                None => in_modes = false,
            }
        }
    }
    false
}

/// Returns whether any interface combination allows managed + AP together, and
/// the highest `#channels` among such combinations.
pub fn parse_combinations(info: &str) -> (bool, Option<u32>) {
    let mut combos: Vec<String> = Vec::new();
    let mut in_section = false;
    for line in info.lines() {
        let t = line.trim();
        if t.starts_with("valid interface combinations:") {
            in_section = true;
            continue;
        }
        if !in_section {
            continue;
        }
        if let Some(rest) = t.strip_prefix("* ") {
            combos.push(rest.to_string());
        } else if !t.is_empty() && (t.starts_with("#{") || t.starts_with("total") || t.contains("#channels")) {
            if let Some(last) = combos.last_mut() {
                last.push(' ');
                last.push_str(t);
            }
        } else {
            in_section = false;
        }
    }
    let mut ok = false;
    let mut max_ch = None;
    for c in combos.iter().filter(|c| combo_allows_managed_and_ap(c)) {
        ok = true;
        if let Some(ch) = c.split("#channels <=").nth(1).and_then(leading_num) {
            max_ch = Some(max_ch.map_or(ch, |m: u32| m.max(ch)));
        }
    }
    (ok, max_ch)
}

fn leading_num(s: &str) -> Option<u32> {
    let s = s.trim_start();
    let end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    s[..end].parse().ok()
}

/// A combination such as `#{ managed } <= 1, #{ AP } <= 1, total <= 2` allows a client and
/// an AP at the same time. Both types in one group need that group's limit to be at least 2,
/// and `#{ managed, AP } <= 1` or `total <= 1` only means one or the other.
fn combo_allows_managed_and_ap(c: &str) -> bool {
    let groups: Vec<(Vec<&str>, u32)> = c
        .split("#{")
        .skip(1)
        .filter_map(|g| {
            let (types, rest) = g.split_once('}')?;
            let max = rest.trim_start().strip_prefix("<=").and_then(leading_num)?;
            Some((types.split(',').map(str::trim).collect(), max))
        })
        .collect();
    let total = c.split("total <=").nth(1).and_then(leading_num).unwrap_or(u32::MAX);
    if total < 2 {
        return false;
    }
    let with = |t: &'static str| groups.iter().enumerate().filter(move |(_, (ty, max))| *max >= 1 && ty.contains(&t));
    with("managed").any(|(i, (_, max))| with("AP").any(|(j, _)| i != j || *max >= 2))
}

/// Frequencies the radio may initiate radiation on (not disabled and not no-IR).
pub async fn usable_freqs(phy: &str) -> Vec<u32> {
    let out = match run("iw", &["phy", phy, "channels"]).await {
        Ok(o) => o,
        Err(_) => run("iw", &["phy", phy, "info"]).await.unwrap_or_default(),
    };
    parse_usable_freqs(&out)
}

pub fn parse_usable_freqs(out: &str) -> Vec<u32> {
    let mut res = Vec::new();
    let mut cur: Option<(u32, bool)> = None;
    let flush = |cur: &mut Option<(u32, bool)>, res: &mut Vec<u32>| {
        if let Some((f, ok)) = cur.take() {
            if ok {
                res.push(f);
            }
        }
    };
    for line in out.lines() {
        let t = line.trim();
        let lower = t.to_ascii_lowercase();
        if let Some(rest) = t.strip_prefix("* ") {
            if let Some(mhz) = rest.split(" MHz").next().and_then(|f| f.trim().parse::<f64>().ok()) {
                if rest.contains("MHz") {
                    flush(&mut cur, &mut res);
                    let bad = lower.contains("disabled") || lower.contains("no ir") || lower.contains("passive scan");
                    cur = Some((mhz as u32, !bad));
                    continue;
                }
            }
            flush(&mut cur, &mut res);
        } else if let Some((_, ok)) = cur.as_mut() {
            if lower == "no ir" || lower.contains("disabled") || lower == "passive scanning" {
                *ok = false;
            } else if t.ends_with(':') && !t.starts_with("Channel widths") {
                flush(&mut cur, &mut res);
            }
        }
    }
    flush(&mut cur, &mut res);
    res.sort_unstable();
    res.dedup();
    res
}

/// A station on our AP; byte counts are from the AP's side, so `rx` is the device's upload.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Station {
    pub mac: String,
    pub connected_secs: Option<u64>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

pub async fn stations(ap: &str) -> Vec<Station> {
    let out = run("iw", &["dev", ap, "station", "dump"]).await.unwrap_or_default();
    parse_station_dump(&out)
}

pub fn parse_station_dump(out: &str) -> Vec<Station> {
    let mut v: Vec<Station> = Vec::new();
    let num = |rest: &str| rest.split_whitespace().next().and_then(|s| s.parse().ok());
    for line in out.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("Station ") {
            if let Some(mac) = rest.split_whitespace().next() {
                v.push(Station { mac: mac.to_ascii_lowercase(), ..Default::default() });
            }
            continue;
        }
        let Some(last) = v.last_mut() else { continue };
        if let Some(rest) = t.strip_prefix("connected time:") {
            last.connected_secs = num(rest);
        } else if let Some(rest) = t.strip_prefix("rx bytes:") {
            last.rx_bytes = num(rest).unwrap_or(0);
        } else if let Some(rest) = t.strip_prefix("tx bytes:") {
            last.tx_bytes = num(rest).unwrap_or(0);
        }
    }
    v
}

/// Bridges with their member ports.
pub fn bridges() -> Vec<apctl_common::BridgeInfo> {
    list_ifaces()
        .into_iter()
        .filter(|i| std::path::Path::new(&format!("/sys/class/net/{i}/bridge")).exists())
        .map(|name| {
            let mut ports: Vec<String> = std::fs::read_dir(format!("/sys/class/net/{name}/brif"))
                .map(|rd| rd.filter_map(|e| e.ok()?.file_name().into_string().ok()).collect())
                .unwrap_or_default();
            ports.sort();
            apctl_common::BridgeInfo { name, ports }
        })
        .collect()
}

pub fn is_bridge(name: &str) -> bool {
    valid_ifname(name) && std::path::Path::new(&format!("/sys/class/net/{name}/bridge")).exists()
}

/// Physical Ethernet adapters: link type 1, backed by a device, not wireless.
pub fn wired_ifaces() -> Vec<String> {
    list_ifaces()
        .into_iter()
        .filter(|i| {
            let base = format!("/sys/class/net/{i}");
            read_sys(&format!("{base}/type")).as_deref() == Some("1")
                && std::path::Path::new(&format!("{base}/device")).exists()
                && !std::path::Path::new(&format!("{base}/wireless")).exists()
                && !std::path::Path::new(&format!("{base}/phy80211")).exists()
        })
        .collect()
}

/// IPv4 neighbours on an interface as (MAC, address); a bridged hotspot's devices get their
/// addresses from the network's router, so this is where they show up.
pub async fn neighbors(dev: &str) -> Vec<(String, Ipv4Addr)> {
    let out = run("ip", &["-j", "-4", "neigh", "show", "dev", dev]).await.unwrap_or_default();
    let v: serde_json::Value = serde_json::from_str(&out).unwrap_or_default();
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|n| {
            let mac = n.get("lladdr")?.as_str()?.to_ascii_lowercase();
            let ip = n.get("dst")?.as_str()?.parse().ok()?;
            Some((mac, ip))
        })
        .collect()
}

/// IPv4 subnets configured on an interface, with the interface's own address.
pub async fn iface_subnets(dev: &str) -> Vec<Ipv4Net> {
    let out = run("ip", &["-j", "-4", "addr", "show", "dev", dev]).await.unwrap_or_default();
    let v: serde_json::Value = serde_json::from_str(&out).unwrap_or_default();
    v.as_array()
        .into_iter()
        .flatten()
        .flat_map(|i| i.get("addr_info").and_then(|a| a.as_array()).cloned().unwrap_or_default())
        .filter_map(|a| {
            let ip: Ipv4Addr = a.get("local")?.as_str()?.parse().ok()?;
            let len = a.get("prefixlen")?.as_u64()? as u8;
            Ipv4Net::new(ip, len).ok().filter(|n| n.prefix_len() < 32 && a.get("scope").and_then(|s| s.as_str()) == Some("global"))
        })
        .collect()
}

pub fn is_tunnel(iface: &str) -> bool {
    read_sys(&format!("/sys/class/net/{iface}/type")).as_deref() == Some("65534")
}

pub fn clients(stations: Vec<Station>, leases: &str) -> Vec<Client> {
    let leases: Vec<(String, Ipv4Addr, Option<String>)> = leases
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 4 {
                return None;
            }
            let host = (f[3] != "*").then(|| f[3].to_string());
            Some((f[1].to_ascii_lowercase(), f[2].parse().ok()?, host))
        })
        .collect();
    stations
        .into_iter()
        .map(|st| {
            let lease = leases.iter().find(|l| l.0 == st.mac);
            Client {
                ip: lease.map(|l| l.1),
                hostname: lease.and_then(|l| l.2.clone()),
                mac: st.mac,
                connected_secs: st.connected_secs,
                reserved: false,
                name_source: None,
                new_device: false,
                down_bytes: st.tx_bytes,
                up_bytes: st.rx_bytes,
                rule: None,
            }
        })
        .collect()
}

pub async fn default_iface() -> Option<String> {
    let out = run("ip", &["-j", "route", "show", "default"]).await.ok()?;
    let v: serde_json::Value = serde_json::from_str(&out).ok()?;
    v.as_array()?.iter().find_map(|r| r.get("dev")?.as_str().map(String::from))
}

/// IPv4 prefixes currently routed in the main table (to detect subnet clashes).
pub async fn main_routes() -> Vec<Ipv4Net> {
    let out = run("ip", &["-j", "-4", "route", "show", "table", "main"]).await.unwrap_or_default();
    let v: serde_json::Value = serde_json::from_str(&out).unwrap_or_default();
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|r| {
                    let dst = r.get("dst")?.as_str()?;
                    if dst == "default" {
                        return None;
                    }
                    if dst.contains('/') { dst.parse().ok() } else { format!("{dst}/32").parse().ok() }
                })
                .collect()
        })
        .unwrap_or_default()
}

/// A route as `ip -j route` lists it, reduced to what identifies it in a table.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RouteSpec {
    /// "unreachable", "blackhole", ...; None for ordinary routes.
    pub typ: Option<String>,
    pub dst: String,
    pub via: Option<String>,
    pub dev: Option<String>,
    pub metric: u64,
    pub src: Option<String>,
    pub onlink: bool,
}

impl RouteSpec {
    pub fn dev(dst: impl Into<String>, dev: impl Into<String>) -> Self {
        RouteSpec { typ: None, dst: dst.into(), via: None, dev: Some(dev.into()), metric: 0, src: None, onlink: false }
    }

    pub fn from_json(r: &serde_json::Value) -> Option<Self> {
        let s = |k: &str| r.get(k).and_then(|v| v.as_str()).map(String::from);
        Some(RouteSpec {
            typ: s("type").filter(|t| t != "unicast"),
            dst: s("dst")?,
            via: s("gateway"),
            dev: s("dev"),
            metric: r.get("metric").and_then(|m| m.as_u64()).unwrap_or(0),
            src: s("prefsrc"),
            onlink: r.get("flags").and_then(|f| f.as_array()).is_some_and(|f| f.iter().any(|x| x == "onlink")),
        })
    }

    /// Identity in a table, ignoring details the kernel may fill in or drop.
    fn key(&self) -> (Option<&str>, &str, Option<&str>, Option<&str>, u64) {
        (self.typ.as_deref(), &self.dst, self.via.as_deref(), self.dev.as_deref(), self.metric)
    }

    pub fn args(&self, verb: &str, table: &str) -> Vec<String> {
        let mut a: Vec<String> = vec!["route".into(), verb.into()];
        if let Some(t) = &self.typ {
            a.push(t.clone());
        }
        a.push(self.dst.clone());
        if let Some(v) = &self.via {
            a.extend(["via".into(), v.clone()]);
        }
        if let Some(d) = &self.dev {
            a.extend(["dev".into(), d.clone()]);
        }
        if self.metric != 0 {
            a.extend(["metric".into(), self.metric.to_string()]);
        }
        if verb != "del" {
            if let Some(src) = &self.src {
                a.extend(["src".into(), src.clone()]);
            }
            if self.onlink {
                a.push("onlink".into());
            }
        }
        a.extend(["table".into(), table.into()]);
        a
    }
}

pub async fn table_routes(table: &str) -> Vec<RouteSpec> {
    let out = run("ip", &["-j", "-4", "route", "show", "table", table]).await.unwrap_or_default();
    let v: serde_json::Value = serde_json::from_str(&out).unwrap_or_default();
    v.as_array().into_iter().flatten().filter_map(RouteSpec::from_json).collect()
}

/// Makes a routing table hold exactly `want`; routes whose device is gone are skipped and
/// come back on a later call. Routes without a gateway go first so gateways resolve.
pub async fn sync_table(table: &str, want: &[RouteSpec]) {
    let have = table_routes(table).await;
    for r in &have {
        if !want.iter().any(|w| w.key() == r.key()) {
            let args = r.args("del", table);
            let _ = run("ip", &args.iter().map(String::as_str).collect::<Vec<_>>()).await;
        }
    }
    let mut add: Vec<&RouteSpec> = want
        .iter()
        .filter(|w| !have.iter().any(|r| r.key() == w.key()) && w.dev.as_deref().is_none_or(iface_exists))
        .collect();
    add.sort_by_key(|r| r.via.is_some());
    for r in add {
        let args = r.args("replace", table);
        if let Err(e) = run("ip", &args.iter().map(String::as_str).collect::<Vec<_>>()).await {
            log::debug!("{e:#}");
        }
    }
}

pub async fn rule_priorities() -> Vec<u32> {
    let out = run("ip", &["-j", "-4", "rule", "show"]).await.unwrap_or_default();
    let v: serde_json::Value = serde_json::from_str(&out).unwrap_or_default();
    v.as_array()
        .map(|a| a.iter().filter_map(|r| r.get("priority")?.as_u64().map(|p| p as u32)).collect())
        .unwrap_or_default()
}

/// Soft (e.g. NetworkManager "Wi-Fi off") or hard rfkill block on the radio.
pub fn rfkill_blocked(phy: &str) -> bool {
    let dir = format!("/sys/class/ieee80211/{phy}");
    let Ok(rd) = std::fs::read_dir(&dir) else { return false };
    rd.flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("rfkill"))
        .any(|e| ["soft", "hard"].iter().any(|f| read_sys(&format!("{}/{f}", e.path().display())).as_deref() == Some("1")))
}

/// Sends one A query and returns (rcode, answer count).
pub async fn dns_probe(server: std::net::Ipv4Addr, name: &str, wait: Duration) -> Result<(u8, u16)> {
    let sock = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;
    let id = (std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(7) & 0xffff) as u16;
    let mut q = Vec::with_capacity(64);
    q.extend(id.to_be_bytes());
    q.extend([0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        q.push(label.len() as u8);
        q.extend(label.as_bytes());
    }
    q.extend([0, 0, 1, 0, 1]);
    sock.send_to(&q, (server, 53)).await?;
    let mut buf = [0u8; 1500];
    tokio::time::timeout(wait, async {
        loop {
            let (n, _) = sock.recv_from(&mut buf).await?;
            if n >= 12 && buf[..2] == id.to_be_bytes() {
                return Ok((buf[3] & 0x0f, u16::from_be_bytes([buf[6], buf[7]])));
            }
        }
    })
    .await
    .map_err(|_| anyhow!("no answer from {server}"))?
}

pub fn read_ip_forward() -> String {
    read_sys("/proc/sys/net/ipv4/ip_forward").unwrap_or_else(|| "0".into())
}

pub fn write_ip_forward(v: &str) -> Result<()> {
    std::fs::write("/proc/sys/net/ipv4/ip_forward", v).context("writing net.ipv4.ip_forward")
}

#[derive(Default, Debug, Clone, PartialEq)]
pub struct WgInfo {
    pub endpoints: Vec<SocketAddr>,
    pub fwmarks: Vec<u32>,
}

pub async fn wireguard_info() -> Option<WgInfo> {
    let eps = run("wg", &["show", "all", "endpoints"]).await.ok()?;
    let marks = run("wg", &["show", "all", "fwmark"]).await.unwrap_or_default();
    Some(parse_wg(&eps, &marks))
}

pub fn parse_wg(endpoints: &str, fwmarks: &str) -> WgInfo {
    let mut info = WgInfo::default();
    for line in endpoints.lines() {
        if let Some(ep) = line.split('\t').nth(2) {
            if let Ok(sa) = ep.trim().parse::<SocketAddr>() {
                if !info.endpoints.contains(&sa) {
                    info.endpoints.push(sa);
                }
            }
        }
    }
    for line in fwmarks.lines() {
        if let Some(m) = line.split('\t').nth(1) {
            let m = m.trim();
            let parsed = m.strip_prefix("0x").map_or_else(|| m.parse().ok(), |h| u32::from_str_radix(h, 16).ok());
            if let Some(m) = parsed.filter(|m| *m != 0) {
                if !info.fwmarks.contains(&m) {
                    info.fwmarks.push(m);
                }
            }
        }
    }
    info
}

/// Base chains of other tables that drop forwarded traffic by default.
pub async fn foreign_forward_drop() -> Vec<String> {
    let out = match run("nft", &["-j", "list", "chains"]).await {
        Ok(o) => o,
        Err(_) => return Vec::new(),
    };
    let v: serde_json::Value = serde_json::from_str(&out).unwrap_or_default();
    let mut res = Vec::new();
    if let Some(items) = v.get("nftables").and_then(|n| n.as_array()) {
        for it in items {
            let Some(c) = it.get("chain") else { continue };
            let s = |k: &str| c.get(k).and_then(|x| x.as_str()).unwrap_or("");
            if s("hook") == "forward" && s("policy") == "drop" && s("table") != "apctl" {
                res.push(format!("{} {}/{}", s("family"), s("table"), s("name")));
            }
        }
    }
    res
}

/// Fedora's firewalld rejects DHCP/DNS from unknown interfaces and their forwarded traffic,
/// and a reject in its table cannot be overridden from ours. Hotspot interfaces go into the
/// "trusted" zone at runtime only, so a firewalld reload or reboot never leaves them there.
pub mod firewalld {
    use super::*;

    const ZONE: &str = "trusted";

    async fn cmd(args: &[&str]) -> Result<String> {
        run("firewall-cmd", args).await
    }

    async fn running() -> bool {
        has_program("firewall-cmd").await && cmd(&["--state"]).await.is_ok()
    }

    /// Moves `wanted` into the trusted zone and takes `added` interfaces that are no longer
    /// wanted out of it. Returns what is in the zone now on our behalf.
    pub async fn sync(added: &[String], wanted: &[String]) -> (Vec<String>, Vec<String>) {
        if !running().await {
            return (Vec::new(), Vec::new());
        }
        let mut errors = Vec::new();
        for i in added.iter().filter(|i| !wanted.contains(i)) {
            let _ = cmd(&["--zone", ZONE, "--remove-interface", i]).await;
        }
        let mut now = Vec::new();
        for i in wanted {
            let zone = cmd(&["--get-zone-of-interface", i]).await.unwrap_or_default();
            if zone.trim() == ZONE {
                now.push(i.clone());
                continue;
            }
            match cmd(&["--zone", ZONE, "--change-interface", i]).await {
                Ok(_) => now.push(i.clone()),
                Err(e) => {
                    log::warn!("firewalld: adding {i} to zone {ZONE}: {e:#}");
                    errors.push(format!(
                        "firewalld would not put {i} in the {ZONE} zone ({e}); devices may reach this computer only for DHCP and DNS"
                    ));
                }
            }
        }
        (now, errors)
    }

    pub async fn remove_stale() {
        if !running().await {
            return;
        }
        let list = cmd(&["--zone", ZONE, "--list-interfaces"]).await.unwrap_or_default();
        for i in list.split_whitespace().filter(|i| i.starts_with("apctl")) {
            let _ = cmd(&["--zone", ZONE, "--remove-interface", i]).await;
        }
    }
}

/// Opens forwarding for apctl interfaces in iptables-managed firewalls (Docker, ufw) whose
/// FORWARD policy is DROP. A drop in another table cannot be overridden from our own
/// nftables table; apctl's rules run first, so route and kill-switch policy still apply.
pub mod ipt {
    use super::*;

    const TOOLS: [&str; 2] = ["iptables", "iptables-legacy"];

    fn rules(iface: &str) -> [Vec<String>; 2] {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        [
            s(&["-i", iface, "-m", "comment", "--comment", "apctl", "-j", "ACCEPT"]),
            s(&["-o", iface, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-m", "comment", "--comment", "apctl", "-j", "ACCEPT"]),
        ]
    }

    async fn run_s(tool: &str, args: Vec<String>) -> Result<String> {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        run(tool, &refs).await
    }

    /// Docker's DOCKER-USER chain is the supported hook; otherwise FORWARD if its policy drops.
    async fn target(tool: &str) -> Option<&'static str> {
        if run(tool, &["-w", "-n", "-L", "DOCKER-USER"]).await.is_ok() {
            return Some("DOCKER-USER");
        }
        let rules = run(tool, &["-w", "-S", "FORWARD"]).await.ok()?;
        (rules.lines().next() == Some("-P FORWARD DROP")).then_some("FORWARD")
    }

    /// Querying iptables-legacy creates legacy tables, so only use it when they already exist.
    async fn usable(tool: &str) -> bool {
        if !has_program(tool).await {
            return false;
        }
        tool != "iptables-legacy"
            || std::fs::read_to_string("/proc/net/ip_tables_names").is_ok_and(|t| t.lines().any(|l| l == "filter"))
    }

    /// Our rules currently in a chain, as "-A CHAIN ..." argument lists.
    async fn ours(tool: &str, chain: &str) -> Vec<Vec<String>> {
        run(tool, &["-w", "-S", chain])
            .await
            .unwrap_or_default()
            .lines()
            .filter(|l| l.contains("--comment apctl"))
            .map(|l| l.split_whitespace().map(String::from).collect())
            .collect()
    }

    /// Accept rules for every AP interface (named apctl* or dedicated adapters); stale ones go.
    pub async fn ensure(ifaces: &[String]) -> Vec<String> {
        let names = ap_names(ifaces);
        let mut done = Vec::new();
        for tool in TOOLS {
            if !usable(tool).await {
                continue;
            }
            let Some(chain) = target(tool).await else { continue };
            for rule in ours(tool, chain).await {
                let iface = rule.iter().position(|a| a == "-i" || a == "-o").and_then(|i| rule.get(i + 1));
                if iface.is_some_and(|i| !names.contains(i)) {
                    let mut del = rule.clone();
                    del[0] = "-D".into();
                    del.insert(0, "-w".into());
                    let _ = run_s(tool, del).await;
                }
            }
            for name in &names {
                for rule in rules(name) {
                    let mut check = vec!["-w".to_string(), "-C".into(), chain.into()];
                    check.extend(rule.iter().cloned());
                    if run_s(tool, check).await.is_err() {
                        let mut ins = vec!["-w".to_string(), "-I".into(), chain.into(), "1".into()];
                        ins.extend(rule);
                        match run_s(tool, ins).await {
                            Ok(_) => log::info!("allowed forwarding for {name} in {tool} {chain}"),
                            Err(e) => log::warn!("{e:#}"),
                        }
                    }
                }
            }
            done.push(format!("{tool}/{chain}"));
        }
        done
    }

    pub async fn remove() {
        remove_from(&["DOCKER-USER", "FORWARD"]).await;
    }

    async fn remove_from(chains: &[&str]) {
        for tool in TOOLS {
            if !usable(tool).await {
                continue;
            }
            for chain in chains {
                for mut rule in ours(tool, chain).await {
                    rule[0] = "-D".into();
                    rule.insert(0, "-w".into());
                    let _ = run_s(tool, rule).await;
                }
            }
        }
    }

    /// Lets hotspot devices reach this computer when INPUT drops by default (ufw, hand-made
    /// rules): DHCP, DNS and apps they talk to directly, like LAN games.
    pub async fn ensure_input(ifaces: &[String]) -> Vec<String> {
        let names = ap_names(ifaces);
        let mut done = Vec::new();
        for tool in TOOLS {
            if !usable(tool).await {
                continue;
            }
            let policy = run(tool, &["-w", "-S", "INPUT"]).await.unwrap_or_default();
            if policy.lines().next() != Some("-P INPUT DROP") {
                continue;
            }
            for rule in ours(tool, "INPUT").await {
                let iface = rule.iter().position(|a| a == "-i").and_then(|i| rule.get(i + 1));
                if iface.is_some_and(|i| !names.contains(i)) {
                    let mut del = rule.clone();
                    del[0] = "-D".into();
                    del.insert(0, "-w".into());
                    let _ = run_s(tool, del).await;
                }
            }
            for name in &names {
                let [rule, _] = rules(name);
                let mut check = vec!["-w".to_string(), "-C".into(), "INPUT".into()];
                check.extend(rule.iter().cloned());
                if run_s(tool, check).await.is_err() {
                    let mut ins = vec!["-w".to_string(), "-I".into(), "INPUT".into(), "1".into()];
                    ins.extend(rule);
                    match run_s(tool, ins).await {
                        Ok(_) => log::info!("allowed traffic from {name} to this computer in {tool} INPUT"),
                        Err(e) => log::warn!("{e:#}"),
                    }
                }
            }
            done.push(format!("{tool}/INPUT"));
        }
        done
    }

    pub async fn remove_input() {
        remove_from(&["INPUT"]).await;
    }

    fn ap_names(ifaces: &[String]) -> Vec<String> {
        let mut names: Vec<String> = vec!["apctl+".into()];
        names.extend(ifaces.iter().filter(|i| !i.starts_with("apctl")).cloned());
        names
    }
}

/// Accept rules for hotspot interfaces in other nftables tables whose input or forward
/// chain drops by default: a drop there wins over an accept in our table.
pub mod nft_patch {
    use super::*;

    const TAG: &str = "comment \"apctl\"";

    #[derive(Clone, Copy, PartialEq)]
    pub enum Hook {
        Input,
        Forward,
    }

    impl Hook {
        fn name(self) -> &'static str {
            match self {
                Hook::Input => "input",
                Hook::Forward => "forward",
            }
        }

        /// (match direction, rule body) per interface.
        fn rules(self) -> &'static [(&'static str, &'static str)] {
            match self {
                Hook::Input => &[("iifname", "accept")],
                Hook::Forward => &[("iifname", "accept"), ("oifname", "ct state established,related accept")],
            }
        }
    }

    struct Chain {
        family: String,
        table: String,
        name: String,
    }

    /// Chains managed by iptables (ip/ip6 "filter" with upper-case names) and by firewalld
    /// are handled through those tools instead.
    async fn chains(hook: Hook, only_dropping: bool) -> Vec<Chain> {
        let out = run("nft", &["-j", "list", "chains"]).await.unwrap_or_default();
        let v: serde_json::Value = serde_json::from_str(&out).unwrap_or_default();
        let mut res = Vec::new();
        for it in v.get("nftables").and_then(|n| n.as_array()).into_iter().flatten() {
            let Some(c) = it.get("chain") else { continue };
            let s = |k: &str| c.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
            let (family, table, name) = (s("family"), s("table"), s("name"));
            let iptables = matches!(family.as_str(), "ip" | "ip6") && table == "filter" && matches!(name.as_str(), "INPUT" | "FORWARD");
            if s("hook") != hook.name() || table == "apctl" || table == "firewalld" || iptables {
                continue;
            }
            if !matches!(family.as_str(), "ip" | "ip6" | "inet") || (only_dropping && s("policy") != "drop") {
                continue;
            }
            res.push(Chain { family, table, name });
        }
        res
    }

    async fn ours(c: &Chain) -> Vec<(String, String, String)> {
        let out = run("nft", &["-a", "list", "chain", &c.family, &c.table, &c.name]).await.unwrap_or_default();
        parse_ours(&out)
    }

    /// Our rules in a chain listing as (direction, interface, handle).
    pub(super) fn parse_ours(listing: &str) -> Vec<(String, String, String)> {
        listing
            .lines()
            .filter(|l| l.contains(TAG))
            .filter_map(|l| {
                let dir = ["iifname", "oifname"].into_iter().find(|d| l.contains(&format!("{d} \"")))?;
                let iface = l.split(&format!("{dir} \"")).nth(1)?.split('"').next()?.to_string();
                let handle = l.rsplit("# handle ").next()?.trim().to_string();
                Some((dir.to_string(), iface, handle))
            })
            .collect()
    }

    pub async fn ensure(hook: Hook, ifaces: &[String]) -> Vec<String> {
        if !has_program("nft").await {
            return Vec::new();
        }
        let mut names: Vec<String> = vec!["apctl*".into()];
        names.extend(ifaces.iter().filter(|i| !i.starts_with("apctl")).cloned());
        let mut done = Vec::new();
        for c in chains(hook, true).await {
            let have = ours(&c).await;
            for (_, iface, handle) in &have {
                if !names.contains(iface) {
                    let _ = run("nft", &["delete", "rule", &c.family, &c.table, &c.name, "handle", handle]).await;
                }
            }
            // Inserted in reverse so they end up in order at the top.
            for name in &names {
                for (dir, body) in hook.rules().iter().rev() {
                    if have.iter().any(|(d, i, _)| d == dir && i == name) {
                        continue;
                    }
                    let rule = format!("insert rule {} {} {} {dir} \"{name}\" {body} {TAG}\n", c.family, c.table, c.name);
                    match run_input("nft", &["-f", "-"], Some(&rule)).await {
                        Ok(_) => log::info!("allowed {} traffic for {name} in nft {} {}/{}", hook.name(), c.family, c.table, c.name),
                        Err(e) => log::warn!("nft {} {}/{}: {e:#}", c.family, c.table, c.name),
                    }
                }
            }
            done.push(format!("{} {}/{}", c.family, c.table, c.name));
        }
        done
    }

    pub async fn remove(hook: Hook) {
        if !has_program("nft").await {
            return;
        }
        for c in chains(hook, false).await {
            for (_, _, handle) in ours(&c).await {
                let _ = run("nft", &["delete", "rule", &c.family, &c.table, &c.name, "handle", &handle]).await;
            }
        }
    }
}

/// DNS settings of a VPN interface, as the host uses them.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct VpnDns {
    pub servers: Vec<Ipv4Addr>,
    /// Domains to send to the VPN's servers; `search` ones also complete short names.
    pub domains: Vec<String>,
    pub search: Vec<String>,
    /// The VPN's servers answer every name, not only its domains.
    pub default: bool,
}

impl VpnDns {
    pub fn summary(&self) -> String {
        let servers = self.servers.iter().map(Ipv4Addr::to_string).collect::<Vec<_>>().join(", ");
        if self.default {
            format!("{servers} for all names")
        } else {
            format!("{servers} for {}", self.domains.join(", "))
        }
    }

    /// Nothing usable: no IPv4 server, or a split setup without domains.
    fn usable(self) -> Option<Self> {
        (!self.servers.is_empty() && (self.default || !self.domains.is_empty())).then_some(self)
    }
}

/// Reads the VPN interface's DNS from systemd-resolved, then NetworkManager, then the
/// wg-quick config, the same places the host's own lookups take it from.
pub async fn vpn_dns(iface: &str) -> Option<VpnDns> {
    if crate::host_dns::resolved_active().await {
        let dns = run("resolvectl", &["dns", iface]).await.unwrap_or_default();
        let domains = run("resolvectl", &["domain", iface]).await.unwrap_or_default();
        let default_route = run("resolvectl", &["default-route", iface]).await.unwrap_or_default();
        if let Some(v) = parse_resolved(&dns, &domains, &default_route).usable() {
            return Some(v);
        }
    }
    if has_program("nmcli").await {
        if let Ok(out) = run("nmcli", &["-t", "-g", "IP4.DNS,IP4.DOMAIN", "device", "show", iface]).await {
            if let Some(v) = parse_nm(&out).usable() {
                return Some(v);
            }
        }
    }
    let conf = std::fs::read_to_string(format!("/etc/wireguard/{iface}.conf")).ok()?;
    parse_wg_quick(&conf).usable()
}

fn ipv4_server(token: &str) -> Option<Ipv4Addr> {
    let host = token.split('#').next()?;
    host.parse().ok().or_else(|| host.parse::<SocketAddr>().ok().and_then(|sa| match sa.ip() {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(_) => None,
    }))
}

/// `resolvectl` prints `Link 7 (wg0): 10.8.0.1 ...`; domains prefixed with `~` only route
/// queries, `~.` makes the link answer everything.
pub fn parse_resolved(dns: &str, domains: &str, default_route: &str) -> VpnDns {
    let values = |out: &str| -> Vec<String> {
        out.split_once("):").map(|(_, v)| v.split_whitespace().map(String::from).collect()).unwrap_or_default()
    };
    let mut v = VpnDns { servers: values(dns).iter().filter_map(|t| ipv4_server(t)).collect(), ..Default::default() };
    for d in values(domains) {
        match d.strip_prefix('~') {
            Some(".") => v.default = true,
            Some(r) => v.domains.push(r.trim_end_matches('.').to_string()),
            None => {
                v.domains.push(d.trim_end_matches('.').to_string());
                v.search.push(d.trim_end_matches('.').to_string());
            }
        }
    }
    v.default |= values(default_route).first().is_some_and(|x| x == "yes") && v.domains.is_empty();
    v
}

/// `nmcli -t -g IP4.DNS,IP4.DOMAIN` prints one line per field, values separated by ` | `.
/// NetworkManager uses a VPN's servers for everything unless it lists domains.
pub fn parse_nm(out: &str) -> VpnDns {
    let mut lines = out.lines();
    let split = |l: Option<&str>| -> Vec<String> {
        l.unwrap_or("").split('|').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()
    };
    let servers = split(lines.next()).iter().filter_map(|t| ipv4_server(t)).collect();
    let domains = split(lines.next());
    VpnDns { servers, default: domains.is_empty(), search: domains.clone(), domains }
}

/// wg-quick's `DNS =` takes servers and search domains and makes them the only resolver.
pub fn parse_wg_quick(conf: &str) -> VpnDns {
    let mut v = VpnDns { default: true, ..Default::default() };
    for line in conf.lines() {
        let Some((k, val)) = line.split_once('=') else { continue };
        if !k.trim().eq_ignore_ascii_case("dns") {
            continue;
        }
        for t in val.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            match t.parse::<IpAddr>() {
                Ok(IpAddr::V4(a)) => v.servers.push(a),
                Ok(IpAddr::V6(_)) => {}
                Err(_) => {
                    v.domains.push(t.to_string());
                    v.search.push(t.to_string());
                }
            }
        }
    }
    v
}

pub mod nm {
    use super::*;

    pub async fn available() -> bool {
        has_program("nmcli").await && run("nmcli", &["-t", "-f", "RUNNING", "general"]).await.is_ok_and(|o| o.trim() == "running")
    }

    pub async fn set_unmanaged(iface: &str) {
        for _ in 0..10 {
            if run("nmcli", &["device", "set", iface, "managed", "no"]).await.is_ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        log::warn!("could not mark {iface} unmanaged in NetworkManager");
    }

    /// True while NetworkManager is associating or configuring the device (states 40 to 90).
    pub async fn activating(iface: &str) -> bool {
        let Ok(out) = run("nmcli", &["-t", "-g", "GENERAL.STATE", "device", "show", iface]).await else { return false };
        parse_state(&out).is_some_and(|n| (40..=90).contains(&n))
    }

    pub(super) fn parse_state(out: &str) -> Option<u32> {
        out.trim().split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()
    }

    pub async fn active_connection(iface: &str) -> Option<String> {
        let out = run("nmcli", &["-t", "-f", "UUID,DEVICE", "connection", "show", "--active"]).await.ok()?;
        out.lines().find_map(|l| {
            let (uuid, dev) = l.split_once(':')?;
            (dev == iface).then(|| uuid.to_string())
        })
    }

    pub async fn band(uuid: &str) -> Result<String> {
        Ok(run("nmcli", &["-g", "802-11-wireless.band", "connection", "show", uuid]).await?.trim().to_string())
    }

    pub async fn set_band(uuid: &str, band: &str) -> Result<()> {
        run("nmcli", &["connection", "modify", uuid, "802-11-wireless.band", band]).await.map(|_| ())
    }

    /// Re-activates in the background: nmcli blocks until association completes.
    pub fn reactivate(uuid: &str) {
        let uuid = uuid.to_string();
        tokio::spawn(async move {
            if let Err(e) = run("nmcli", &["--wait", "30", "connection", "up", &uuid]).await {
                log::warn!("re-activating uplink connection: {e:#}");
            }
        });
    }

    pub async fn disconnect(iface: &str) -> Result<()> {
        run("nmcli", &["device", "disconnect", iface]).await.map(|_| ())
    }

    pub fn connect(iface: &str) {
        let iface = iface.to_string();
        tokio::spawn(async move {
            if let Err(e) = run("nmcli", &["--wait", "30", "device", "connect", &iface]).await {
                log::warn!("reconnecting {iface}: {e:#}");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const USER_COMBOS: &str = "\tvalid interface combinations:
\t\t * #{ managed } <= 1, #{ P2P-client, P2P-GO } <= 1, #{ P2P-device } <= 1,
\t\t   total <= 3, #channels <= 2
\t\t * #{ managed } <= 1, #{ AP, P2P-client, P2P-GO } <= 1, #{ P2P-device } <= 1,
\t\t   total <= 3, #channels <= 1
\tHT Capability overrides:
\t\t * MCS: ff ff ff ff ff ff ff ff ff ff
";

    #[test]
    fn combinations_intel() {
        assert_eq!(parse_combinations(USER_COMBOS), (true, Some(1)));
        let no_ap = "valid interface combinations:\n * #{ managed } <= 1, #{ P2P-client } <= 1,\n   total <= 2, #channels <= 1\n";
        assert_eq!(parse_combinations(no_ap), (false, None));
        let v = parse_resolved("Link 7 (wg0): 10.8.0.1 fd00::1 10.8.0.2:53#dns.corp\n", "Link 7 (wg0): corp.example ~internal.\n", "Link 7 (wg0): yes\n");
        assert_eq!(v.servers, vec![Ipv4Addr::new(10, 8, 0, 1), Ipv4Addr::new(10, 8, 0, 2)]);
        assert_eq!((v.domains.clone(), v.search.clone(), v.default), (vec!["corp.example".into(), "internal".into()], vec!["corp.example".into()], false));
        let full = parse_resolved("Link 7 (wg0): 10.8.0.1\n", "Link 7 (wg0): ~.\n", "Link 7 (wg0): yes\n");
        assert!(full.default && full.domains.is_empty());
        let implicit = parse_resolved("Link 7 (wg0): 10.8.0.1\n", "Link 7 (wg0):\n", "Link 7 (wg0): yes\n");
        assert!(implicit.default);
        assert!(parse_resolved("Link 7 (wg0):\n", "", "").usable().is_none());
        let nm = parse_nm("10.8.0.1 | 10.8.0.2\ncorp.example\n");
        assert_eq!((nm.servers.len(), nm.default, nm.domains.clone()), (2, false, vec!["corp.example".into()]));
        assert!(parse_nm("10.8.0.1\n\n").default);
        let wq = parse_wg_quick("[Interface]\nPrivateKey = x\nDNS = 10.8.0.1, fd00::1, corp.example\n[Peer]\n");
        assert_eq!((wq.servers, wq.domains, wq.default), (vec![Ipv4Addr::new(10, 8, 0, 1)], vec!["corp.example".into()], true));
        let listing = "table inet filter {\n\tchain input { # handle 1\n\t\ttype filter hook input priority filter; policy drop;\n\t\tiifname \"apctl*\" accept comment \"apctl\" # handle 9\n\t\tct state established accept # handle 4\n\t}\n}\n";
        assert_eq!(nft_patch::parse_ours(listing), vec![("iifname".into(), "apctl*".into(), "9".into())]);
        let fwd = "\t\toifname \"apctl0\" ct state established,related accept comment \"apctl\" # handle 12\n";
        assert_eq!(nft_patch::parse_ours(fwd), vec![("oifname".into(), "apctl0".into(), "12".into())]);
        assert_eq!(nm::parse_state("50 (connecting (configuring))\n"), Some(50));
        assert_eq!(nm::parse_state("100 (connected)"), Some(100));
        assert_eq!(nm::parse_state(""), None);
        let either = "valid interface combinations:\n\t * #{ managed, AP } <= 1,\n\t   total <= 1, #channels <= 1\n";
        assert_eq!(parse_combinations(either), (false, None));
        let shared_group = "valid interface combinations:\n\t * #{ managed, AP, mesh point } <= 2,\n\t   total <= 2, #channels <= 2\n";
        assert_eq!(parse_combinations(shared_group), (true, Some(2)));
        let low_total = "valid interface combinations:\n\t * #{ managed } <= 1, #{ AP } <= 1,\n\t   total <= 1, #channels <= 1\n";
        assert_eq!(parse_combinations(low_total), (false, None));
        let ath = "valid interface combinations:\n\t * #{ managed } <= 2048, #{ AP, mesh point } <= 8, #{ P2P-client, P2P-GO } <= 1, #{ IBSS } <= 1,\n\t   total <= 2048, #channels <= 1, STA/AP BI must match\n\t * #{ managed } <= 1, #{ AP, P2P-GO } <= 1,\n\t   total <= 2, #channels <= 2\n";
        assert_eq!(parse_combinations(ath), (true, Some(2)));
        let p2p_go_only = "valid interface combinations:\n\t * #{ managed } <= 1, #{ P2P-GO } <= 1,\n\t   total <= 2, #channels <= 1\n";
        assert_eq!(parse_combinations(p2p_go_only), (false, None));
    }

    #[test]
    fn ap_modes() {
        let info = "\tSupported interface modes:\n\t\t * IBSS\n\t\t * managed\n\t\t * AP\n\t\t * monitor\n\tBand 1:\n";
        assert!(parse_ap_supported(info));
        assert!(!parse_ap_supported("\tSupported interface modes:\n\t\t * managed\n\t\t * monitor\n\tBand 1:\n\t\t * AP\n"));
    }

    #[test]
    fn link_parse() {
        let out = "Connected to 11:22:33:44:55:66 (on wlan0)\n\tSSID: Home Net\n\tfreq: 5180.0\n\tRX: 1 bytes\n";
        let l = parse_link("wlan0", out).unwrap();
        assert_eq!(l.freq, 5180);
        assert_eq!(l.ssid.as_deref(), Some("Home Net"));
        assert!(parse_link("wlan0", "Not connected.\n").is_none());
    }

    #[test]
    fn channels_new_and_old_format() {
        let new = "Band 1:
\t* 2412 MHz [1]
\t  Maximum TX power: 22.0 dBm
\t  Channel widths: 20MHz HT40+
\t* 2467 MHz [12]
\t  Maximum TX power: 22.0 dBm
\t  No IR
\t  Channel widths: 20MHz HT40-
Band 2:
\t* 5180 MHz [36]
\t  Maximum TX power: 22.0 dBm
\t  No IR
\t* 5260 MHz [52] (disabled)
";
        assert_eq!(parse_usable_freqs(new), vec![2412]);
        let old = "\t\tFrequencies:
\t\t\t* 2412 MHz [1] (22.0 dBm)
\t\t\t* 2467 MHz [12] (22.0 dBm) (no IR)
\t\t\t* 5180 MHz [36] (22.0 dBm)
\t\t\t* 5260 MHz [52] (disabled)
";
        assert_eq!(parse_usable_freqs(old), vec![2412, 5180]);
    }

    #[test]
    fn stations_and_leases() {
        let dump = "Station AA:bb:cc:dd:ee:01 (on apctl0)\n\tinactive time:\t10 ms\n\trx bytes:\t5000\n\ttx bytes:\t90000\n\tconnected time:\t42 seconds\nStation aa:bb:cc:dd:ee:02 (on apctl0)\n";
        let leases = "1700000000 aa:bb:cc:dd:ee:01 10.77.0.23 phone 01:aa\n1700000000 aa:bb:cc:dd:ee:02 10.77.0.24 * *\n";
        let c = clients(parse_station_dump(dump), leases);
        assert_eq!(c.len(), 2);
        assert_eq!(c[0].hostname.as_deref(), Some("phone"));
        assert_eq!(c[0].connected_secs, Some(42));
        assert_eq!((c[0].down_bytes, c[0].up_bytes), (90000, 5000));
        assert_eq!(c[1].ip, Some(Ipv4Addr::new(10, 77, 0, 24)));
        assert_eq!(c[1].hostname, None);
    }

    #[test]
    fn wg_parse() {
        let eps = "wg0\tABC=\t203.0.113.5:51820\nwg0\tDEF=\t(none)\nwg1\tGHI=\t[2001:db8::1]:443\n";
        let marks = "wg0\t0xca6c\nwg1\toff\n";
        let i = parse_wg(eps, marks);
        assert_eq!(i.endpoints.len(), 2);
        assert_eq!(i.fwmarks, vec![0xca6c]);
    }

    #[test]
    fn ap_mac() {
        assert_eq!(derive_ap_mac([0x3c, 0x22, 0xfb, 0x01, 0x02, 0x03], 0), "3e:22:fb:01:02:03");
        assert_eq!(derive_ap_mac([0x3e, 0x22, 0xfb, 0x01, 0x02, 0x03], 1), "3a:22:fb:01:02:04");
    }
}

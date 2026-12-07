//! VPN interfaces of any provider: which program owns them, which networks they carry,
//! and what has to stay allowed for their own traffic when this computer's internet is off.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::time::{Duration, Instant};

use apctl_common::VpnIface;
use ipnet::Ipv4Net;

use crate::sys::{self, list_ifaces, read_sys, run};

/// Fallback devices the kernel creates when a tunnel module loads; never VPNs.
const FALLBACK_DEVS: [&str; 10] =
    ["tunl0", "sit0", "ip6tnl0", "gre0", "gretap0", "erspan0", "ip6gre0", "ip_vti0", "ip6_vti0", "ip6tnl1"];
const OWNER_REFRESH: Duration = Duration::from_secs(30);
const MAX_NETS: usize = 512;

pub fn is_vpn_iface(i: &str) -> bool {
    if i == "lo" || i.starts_with("apctl") || i.starts_with("vnet") || FALLBACK_DEVS.contains(&i) {
        return false;
    }
    let base = format!("/sys/class/net/{i}");
    if Path::new(&format!("{base}/master")).exists() || Path::new(&format!("{base}/bridge")).exists() {
        return false;
    }
    let uevent = read_sys(&format!("{base}/uevent")).unwrap_or_default();
    if uevent.contains("DEVTYPE=wireguard") || uevent.contains("DEVTYPE=xfrm") || Path::new(&format!("{base}/tun_flags")).exists() {
        return true;
    }
    // none (tun, xfrm), ppp, ipip/vti, ip6 tunnels
    matches!(read_sys(&format!("{base}/type")).as_deref(), Some("65534" | "512" | "768" | "776"))
}

pub fn ifaces() -> Vec<String> {
    list_ifaces().into_iter().filter(|i| is_vpn_iface(i)).collect()
}

fn is_wireguard(i: &str) -> bool {
    read_sys(&format!("/sys/class/net/{i}/uevent")).unwrap_or_default().contains("DEVTYPE=wireguard")
}

fn admin_up(i: &str) -> bool {
    read_sys(&format!("/sys/class/net/{i}/flags"))
        .and_then(|f| u32::from_str_radix(f.trim_start_matches("0x"), 16).ok())
        .is_some_and(|f| f & 1 != 0)
}

#[derive(Clone, Debug, PartialEq)]
pub struct Owner {
    pub pid: u32,
    pub comm: String,
}

/// Processes holding /dev/net/tun for each tun/tap interface (from fdinfo's `iff:` line).
fn tun_owners() -> HashMap<String, Owner> {
    let mut res = HashMap::new();
    let Ok(rd) = std::fs::read_dir("/proc") else { return res };
    for e in rd.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
        let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else { continue };
        for fd in fds.flatten() {
            if std::fs::read_link(fd.path()).ok().as_deref() != Some(Path::new("/dev/net/tun")) {
                continue;
            }
            let info = std::fs::read_to_string(format!("/proc/{pid}/fdinfo/{}", fd.file_name().to_string_lossy())).unwrap_or_default();
            if let Some(iff) = info.lines().find_map(|l| l.strip_prefix("iff:")).map(str::trim) {
                let comm = read_sys(&format!("/proc/{pid}/comm")).unwrap_or_default();
                res.entry(iff.to_string()).or_insert(Owner { pid, comm });
            }
        }
    }
    res
}

/// Processes by name, for VPNs whose interface is not a tun device (PPP, IPsec).
fn find_procs(names: &[&str]) -> Vec<Owner> {
    let Ok(rd) = std::fs::read_dir("/proc") else { return Vec::new() };
    rd.flatten()
        .filter_map(|e| {
            let pid = e.file_name().to_str()?.parse::<u32>().ok()?;
            let comm = read_sys(&format!("/proc/{pid}/comm"))?;
            names.contains(&comm.as_str()).then_some(Owner { pid, comm })
        })
        .collect()
}

pub fn provider(iface: &str, owner: Option<&str>, wireguard: bool) -> &'static str {
    let by_owner = match owner.unwrap_or("") {
        "openvpn" => Some("OpenVPN"),
        "openconnect" => Some("OpenConnect"),
        "tailscaled" => Some("Tailscale"),
        "zerotier-one" => Some("ZeroTier"),
        "warp-svc" => Some("Cloudflare WARP"),
        "nordvpnd" => Some("NordVPN"),
        "mullvad-daemon" => Some("Mullvad"),
        "expressvpnd" | "expressvpn" => Some("ExpressVPN"),
        "pia-daemon" => Some("Private Internet Access"),
        "netbird" => Some("NetBird"),
        "nebula" => Some("Nebula"),
        "openfortivpn" => Some("Fortinet (openfortivpn)"),
        "vpnc" => Some("Cisco (vpnc)"),
        "sstpc" => Some("SSTP"),
        "hamachid" => Some("Hamachi"),
        "wireguard-go" | "boringtun" | "boringtun-cli" => Some("WireGuard"),
        _ => None,
    };
    if let Some(p) = by_owner {
        return p;
    }
    let n = iface.to_ascii_lowercase();
    let pre = |p: &str| n.starts_with(p);
    if pre("tailscale") {
        "Tailscale"
    } else if pre("zt") {
        "ZeroTier"
    } else if pre("nordlynx") || pre("nordtun") {
        "NordVPN"
    } else if pre("wg-mullvad") {
        "Mullvad"
    } else if pre("proton") || pre("pvpn") {
        "Proton VPN"
    } else if pre("cloudflarewarp") {
        "Cloudflare WARP"
    } else if pre("wt") && n[2..].chars().all(|c| c.is_ascii_digit()) && n.len() > 2 {
        "NetBird"
    } else if pre("ppp") {
        "PPP (L2TP, PPTP or SSTP)"
    } else if pre("ipsec") || pre("xfrm") || pre("vti") {
        "IPsec"
    } else if pre("ham") {
        "Hamachi"
    } else if wireguard {
        "WireGuard"
    } else if pre("tun") || pre("tap") {
        "OpenVPN or other tunnel"
    } else {
        "Tunnel"
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct VpnRoute {
    pub dst: Ipv4Net,
    pub gateway: Option<Ipv4Addr>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Tunnel {
    pub name: String,
    pub provider: &'static str,
    pub owner: Option<Owner>,
    pub admin_up: bool,
    /// Carries all traffic (a default route, or 0/1 + 128/1) somewhere in the routing tables.
    pub full: bool,
    pub gateway: Option<Ipv4Addr>,
    /// Networks routed through it, besides a default route.
    pub nets: Vec<VpnRoute>,
}

impl Tunnel {
    /// Has something to carry: a hotspot routed through it gets at least some traffic through.
    pub fn connected(&self) -> bool {
        self.admin_up && (self.full || !self.nets.is_empty())
    }

    pub fn note(&self) -> Option<String> {
        if !self.admin_up {
            return Some(format!("{} is down", self.name));
        }
        if self.full {
            return None;
        }
        Some(match self.provider {
            "Tailscale" => "No exit node is selected, so only tailnet addresses go through Tailscale and everything else is blocked. \
                            Choose one with: tailscale set --exit-node=<node>"
                .into(),
            "ZeroTier" => "This ZeroTier network has no default route, so only its own addresses are reachable. \
                           Allow default routes (zerotier-cli set <network> allowDefault=1) on a network that offers one."
                .into(),
            _ if self.nets.is_empty() => format!("{} has no routes yet", self.name),
            _ => {
                let shown: Vec<String> = self.nets.iter().take(3).map(|r| r.dst.to_string()).collect();
                let more = if self.nets.len() > 3 { format!(" and {} more", self.nets.len() - 3) } else { String::new() };
                format!("{} only carries {}{more}; everything else is blocked", self.name, shown.join(", "))
            }
        })
    }

    pub fn info(&self) -> VpnIface {
        VpnIface {
            name: self.name.clone(),
            provider: self.provider.to_string(),
            up: self.connected(),
            full_tunnel: self.full,
            networks: self.nets.iter().take(8).map(|r| r.dst.to_string()).collect(),
            note: self.note(),
        }
    }
}

/// Routes through `iface` from `ip -j -4 route show table all`, skipping tables `skip`
/// says are ours: (carries everything, its gateway, other networks).
pub fn parse_routes(json: &serde_json::Value, iface: &str, skip: &dyn Fn(&str) -> bool) -> (bool, Option<Ipv4Addr>, Vec<VpnRoute>) {
    let mut full = false;
    let mut halves = 0;
    let mut gw = None;
    let mut nets: Vec<VpnRoute> = Vec::new();
    for r in json.as_array().into_iter().flatten() {
        let s = |k: &str| r.get(k).and_then(|v| v.as_str());
        if s("dev") != Some(iface) || s("type").is_some_and(|t| t != "unicast") {
            continue;
        }
        let table = s("table").unwrap_or("main");
        if table == "local" || skip(table) {
            continue;
        }
        let gateway = s("gateway").and_then(|g| g.parse().ok());
        match s("dst") {
            Some("default") | Some("0.0.0.0/0") => {
                full = true;
                gw = gw.or(gateway);
            }
            Some("0.0.0.0/1") | Some("128.0.0.0/1") => {
                halves += 1;
                gw = gw.or(gateway);
            }
            Some(d) => {
                let net = d.parse::<Ipv4Net>().ok().or_else(|| d.parse::<Ipv4Addr>().ok().map(|a| Ipv4Net::new(a, 32).unwrap()));
                if let Some(net) = net.map(|n| n.trunc()) {
                    if nets.len() < MAX_NETS && !nets.iter().any(|x| x.dst == net) {
                        nets.push(VpnRoute { dst: net, gateway });
                    }
                }
            }
            None => {}
        }
    }
    (full || halves >= 2, gw, nets)
}

#[derive(Default)]
pub struct Scanner {
    owners: HashMap<String, Owner>,
    owners_for: Vec<String>,
    owners_at: Option<Instant>,
}

impl Scanner {
    pub async fn scan(&mut self, skip: &(dyn Fn(&str) -> bool + Sync)) -> Vec<Tunnel> {
        let names = ifaces();
        if names.is_empty() {
            return Vec::new();
        }
        if names != self.owners_for || self.owners_at.is_none_or(|t| t.elapsed() >= OWNER_REFRESH) {
            self.owners = tokio::task::spawn_blocking(tun_owners).await.unwrap_or_default();
            self.owners_for = names.clone();
            self.owners_at = Some(Instant::now());
        }
        let out = run("ip", &["-j", "-4", "route", "show", "table", "all"]).await.unwrap_or_default();
        let json: serde_json::Value = serde_json::from_str(&out).unwrap_or_default();
        names
            .into_iter()
            .map(|name| {
                let (full, gateway, nets) = parse_routes(&json, &name, skip);
                let owner = self.owners.get(&name).cloned();
                Tunnel {
                    provider: provider(&name, owner.as_ref().map(|o| o.comm.as_str()), is_wireguard(&name)),
                    admin_up: admin_up(&name),
                    owner,
                    full,
                    gateway,
                    nets,
                    name,
                }
            })
            .collect()
    }
}

pub fn find<'a>(tunnels: &'a [Tunnel], name: &str) -> Option<&'a Tunnel> {
    tunnels.iter().find(|t| t.name == name)
}

/// What the "this computer offline" firewall must still let out so VPNs keep working.
#[derive(Default, Debug, Clone, PartialEq)]
pub struct Bypass {
    pub endpoints: Vec<SocketAddr>,
    pub marks: Vec<u32>,
    /// (mask, value) pairs, e.g. Tailscale's 0x80000/0xff0000.
    pub masked_marks: Vec<(u32, u32)>,
    /// systemd services the VPN programs run in.
    pub cgroups: Vec<String>,
    /// ESP, GRE and IKE/L2TP ports, for IPsec and PPP based VPNs.
    pub tunnel_protos: bool,
    pub warnings: Vec<String>,
}

/// `/proc/<pid>/cgroup` on cgroup v2: `0::/system.slice/openvpn-client@work.service`.
fn service_cgroup(pid: u32) -> Option<String> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    let path = s.lines().find_map(|l| l.strip_prefix("0::/"))?.trim().to_string();
    let service = path.split('/').take_while(|c| !c.ends_with(".service")).count() + 1;
    let cut: Vec<&str> = path.split('/').take(service).collect();
    let cut = cut.join("/");
    (cut.ends_with(".service") && Path::new("/sys/fs/cgroup").join(&cut).is_dir()).then_some(cut)
}

pub async fn bypass(tunnels: &[Tunnel]) -> Bypass {
    let mut b = Bypass::default();
    if tunnels.iter().any(|t| is_wireguard(&t.name)) {
        match sys::wireguard_info().await {
            Some(w) => {
                b.endpoints = w.endpoints;
                b.marks = w.fwmarks;
            }
            None => {
                b.warnings.push("wireguard-tools (wg) is unavailable, so WireGuard handshakes may be blocked too".into());
                b.marks.push(0xca6c);
            }
        }
    }
    if tunnels.iter().any(|t| t.provider == "Tailscale") {
        b.masked_marks.push((0xff0000, 0x80000));
    }
    let mut owners: Vec<(String, Owner)> = tunnels.iter().filter_map(|t| Some((t.name.clone(), t.owner.clone()?))).collect();
    let ppp = tunnels.iter().any(|t| t.name.starts_with("ppp"));
    let ipsec = tunnels.iter().any(|t| t.provider == "IPsec");
    if ppp || ipsec {
        b.tunnel_protos = true;
        let names = ["pppd", "xl2tpd", "sstpc", "pptp", "charon", "charon-systemd", "charon-nm", "pluto", "iked"];
        for o in tokio::task::spawn_blocking(move || find_procs(&names)).await.unwrap_or_default() {
            owners.push((o.comm.clone(), o));
        }
    }
    for (name, o) in owners {
        match service_cgroup(o.pid) {
            Some(cg) => {
                if !b.cgroups.contains(&cg) {
                    b.cgroups.push(cg);
                }
            }
            // Covered by their fwmarks (Tailscale) or `wg show` endpoints (userspace WireGuard).
            None if matches!(o.comm.as_str(), "tailscaled" | "wireguard-go" | "boringtun" | "boringtun-cli") => {}
            None => b.warnings.push(format!(
                "{} ({}) does not run as a system service, so its own traffic is blocked while this computer is offline",
                name, o.comm
            )),
        }
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_full_split_and_ours() {
        let json: serde_json::Value = serde_json::from_str(
            r#"[
            {"dst":"default","dev":"tailscale0","table":"52"},
            {"dst":"100.100.100.100","dev":"tailscale0","table":"52"},
            {"type":"throw","dst":"127.0.0.0/8","table":"52"},
            {"dst":"0.0.0.0/1","gateway":"10.8.0.1","dev":"tun0"},
            {"dst":"128.0.0.0/1","gateway":"10.8.0.1","dev":"tun0"},
            {"dst":"10.8.0.0/24","dev":"tun0","protocol":"kernel","scope":"link","prefsrc":"10.8.0.6"},
            {"type":"local","dst":"10.8.0.6","dev":"tun0","table":"local"},
            {"dst":"default","dev":"wg0","table":"6101"},
            {"dst":"10.20.0.0/16","dev":"wg0"}
        ]"#,
        )
        .unwrap();
        let ours = |t: &str| t == "6101";
        let (full, gw, nets) = parse_routes(&json, "tailscale0", &ours);
        assert!(full && gw.is_none());
        assert_eq!(nets, vec![VpnRoute { dst: "100.100.100.100/32".parse().unwrap(), gateway: None }]);
        let (full, gw, nets) = parse_routes(&json, "tun0", &ours);
        assert!(full);
        assert_eq!(gw, Some("10.8.0.1".parse().unwrap()));
        assert_eq!(nets.len(), 1);
        let (full, _, nets) = parse_routes(&json, "wg0", &ours);
        assert!(!full && nets.len() == 1);
    }

    #[test]
    fn providers() {
        assert_eq!(provider("tun0", Some("openvpn"), false), "OpenVPN");
        assert_eq!(provider("tailscale0", None, false), "Tailscale");
        assert_eq!(provider("nordlynx", None, true), "NordVPN");
        assert_eq!(provider("wg0", None, true), "WireGuard");
        assert_eq!(provider("wt0", None, true), "NetBird");
        assert_eq!(provider("ztabcdef", Some("zerotier-one"), false), "ZeroTier");
        assert_eq!(provider("ppp0", None, false), "PPP (L2TP, PPTP or SSTP)");
    }

    #[test]
    fn split_note() {
        let t = Tunnel {
            name: "tailscale0".into(),
            provider: "Tailscale",
            owner: None,
            admin_up: true,
            full: false,
            gateway: None,
            nets: vec![VpnRoute { dst: "100.64.0.0/10".parse().unwrap(), gateway: None }],
        };
        assert!(t.connected() && t.note().unwrap().contains("exit-node"));
    }
}

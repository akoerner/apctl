use std::fmt::Write;

use apctl_common::{RouteMode, SpeedLimit};
use ipnet::Ipv4Net;

pub const TABLE: &str = "apctl";

#[derive(Debug, Clone)]
pub struct ApRules {
    pub iface: String,
    /// Gateway address with prefix.
    pub subnet: Ipv4Net,
    pub route: RouteMode,
    pub vpn_iface: String,
    pub force_dns: bool,
    /// Conntrack mark for flows created under the current route; older flows are reset.
    pub mark: u32,
    /// Devices may reach any service on this computer, not only DHCP, DNS and ping.
    pub host_access: bool,
    pub devices: Vec<DeviceRules>,
    /// Cap for the whole hotspot's internet traffic.
    pub limit: SpeedLimit,
    /// Home network: uplink interfaces and their subnets that devices may reach whatever
    /// the route.
    pub lan: Vec<(String, Ipv4Net)>,
}

#[derive(Debug, Clone, Default)]
pub struct DeviceRules {
    pub mac: String,
    /// Current address, needed to match traffic towards the device.
    pub ip: Option<std::net::Ipv4Addr>,
    pub paused: bool,
    pub route: Option<RouteMode>,
    pub limit: SpeedLimit,
    /// Packet mark that selects the device's routing table.
    pub mark: Option<u32>,
}

#[derive(Debug, Clone, Default)]
pub struct Ruleset {
    pub aps: Vec<ApRules>,
    pub host_internet: bool,
    /// We enabled ip_forward ourselves, so forwarding between other interfaces was off before.
    pub forward_owned: bool,
    /// VPN traffic that stays allowed while this computer's internet is off.
    pub vpn: crate::vpn::Bypass,
    /// Host DNS redirect: (resolv.conf servers, uid of the blocking resolver).
    pub host_redirect: Option<(Vec<std::net::Ipv4Addr>, u32)>,
    /// Bridges carrying bridged hotspots; their traffic is switched, not routed by us.
    pub bridges: Vec<String>,
}

impl Ruleset {
    pub fn is_empty(&self) -> bool {
        self.aps.is_empty() && self.host_internet && self.host_redirect.is_none()
    }
}

const REJECT: [&str; 2] = ["meta l4proto tcp reject with tcp reset", "reject with icmpx admin-prohibited"];

/// A policer: traffic above the rate is dropped and TCP slows down to it. The burst of a
/// quarter second keeps short spikes from being cut.
fn over(kbit: u32) -> String {
    let bytes = u64::from(kbit) * 125;
    format!("limit rate over {bytes} bytes/second burst {} bytes drop", (bytes / 4).max(16 * 1024))
}

/// One transaction: create-then-delete makes the delete safe when the table is absent.
pub fn render(r: &Ruleset) -> String {
    let mut s = format!("table inet {TABLE}\ndelete table inet {TABLE}\n");
    if r.is_empty() {
        return s;
    }
    let ap_set = if r.aps.is_empty() {
        "\"apctl*\"".to_string()
    } else {
        format!("{{ {} }}", r.aps.iter().map(|a| format!("\"{}\"", a.iface)).collect::<Vec<_>>().join(", "))
    };
    let w = &mut s;
    let _ = writeln!(w, "table inet {TABLE} {{");

    let ep4: Vec<String> = r.vpn.endpoints.iter().filter(|e| e.is_ipv4()).map(|e| format!("{} . {}", e.ip(), e.port())).collect();
    let ep6: Vec<String> = r.vpn.endpoints.iter().filter(|e| e.is_ipv6()).map(|e| format!("{} . {}", e.ip(), e.port())).collect();

    if !r.aps.is_empty() {
        let _ = writeln!(w, "  chain forward {{");
        let _ = writeln!(w, "    type filter hook forward priority -10; policy accept;");
        for b in &r.bridges {
            let _ = writeln!(w, "    iifname \"{b}\" oifname \"{b}\" accept");
        }
        for ap in &r.aps {
            let _ = writeln!(w, "    iifname \"{}\" jump from_{}", ap.iface, ap.iface);
            for d in &ap.devices {
                let Some(ip) = d.ip else { continue };
                if d.paused {
                    let _ = writeln!(w, "    oifname \"{}\" ip daddr {ip} drop", ap.iface);
                } else if let Some(k) = d.limit.down_kbit {
                    let _ = writeln!(w, "    oifname \"{}\" ip daddr {ip} {}", ap.iface, over(k));
                }
            }
            if let Some(k) = ap.limit.down_kbit {
                let _ = writeln!(w, "    oifname \"{}\" {}", ap.iface, over(k));
            }
            let _ = writeln!(w, "    oifname \"{}\" ct state established,related accept", ap.iface);
            let _ = writeln!(w, "    oifname \"{}\" drop", ap.iface);
        }
        if r.forward_owned {
            let _ = writeln!(w, "    iifname != {ap_set} oifname != {ap_set} drop");
        }
        let _ = writeln!(w, "  }}");

        // Shared by forwarded client traffic and by the gateway's own upstream DNS queries.
        for ap in &r.aps {
            let net = ap.subnet.trunc();
            let _ = writeln!(w, "  chain from_{} {{", ap.iface);
            for d in &ap.devices {
                if d.paused {
                    let _ = writeln!(w, "    ether saddr {} {}", d.mac, REJECT[0]);
                    let _ = writeln!(w, "    ether saddr {} {}", d.mac, REJECT[1]);
                } else if let Some(k) = d.limit.up_kbit {
                    let _ = writeln!(w, "    ether saddr {} {}", d.mac, over(k));
                }
            }
            if let Some(k) = ap.limit.up_kbit {
                let _ = writeln!(w, "    {}", over(k));
            }
            let _ = writeln!(w, "    ct state new ct mark set {:#x}", ap.mark);
            // Flows from before a route change carry stale NAT; reset TCP so clients reconnect.
            let _ = writeln!(w, "    ct mark != {:#x} {}", ap.mark, REJECT[0]);
            let _ = writeln!(w, "    ct mark != {:#x} drop", ap.mark);
            if ap.force_dns {
                let _ = writeln!(w, "    tcp dport 853 reject with tcp reset");
            }
            for (iface, lan) in &ap.lan {
                let _ = writeln!(w, "    oifname \"{iface}\" ip daddr {} ip saddr {net} accept", lan.trunc());
            }
            for d in &ap.devices {
                let Some(route) = d.route else { continue };
                let m = &d.mac;
                match route {
                    RouteMode::Local => {}
                    RouteMode::Uplink => {
                        let _ = writeln!(w, "    ether saddr {m} oifname != {ap_set} oifname != \"{}\" ip saddr {net} accept", ap.vpn_iface);
                    }
                    RouteMode::Vpn => {
                        let _ = writeln!(
                            w,
                            "    ether saddr {m} oifname \"{}\" tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu",
                            ap.vpn_iface
                        );
                        let _ = writeln!(w, "    ether saddr {m} oifname \"{}\" ip saddr {net} accept", ap.vpn_iface);
                    }
                }
                for rej in REJECT {
                    let _ = writeln!(w, "    ether saddr {m} {rej}");
                }
            }
            match ap.route {
                RouteMode::Local => {}
                RouteMode::Uplink => {
                    let _ = writeln!(w, "    oifname {ap_set} {}", REJECT[1]);
                    let _ = writeln!(w, "    oifname \"{}\" {}", ap.vpn_iface, REJECT[1]);
                    let _ = writeln!(w, "    ip saddr {net} accept");
                }
                RouteMode::Vpn => {
                    let _ = writeln!(
                        w,
                        "    oifname \"{}\" tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu",
                        ap.vpn_iface
                    );
                    let _ = writeln!(w, "    oifname \"{}\" ip saddr {net} accept", ap.vpn_iface);
                }
            }
            for rej in REJECT {
                let _ = writeln!(w, "    {rej}");
            }
            let _ = writeln!(w, "  }}");
        }

        let restricted: Vec<&ApRules> = r.aps.iter().filter(|a| !a.host_access).collect();
        if !restricted.is_empty() {
            let _ = writeln!(w, "  chain input {{");
            let _ = writeln!(w, "    type filter hook input priority -10; policy accept;");
            for ap in &restricted {
                let _ = writeln!(w, "    iifname \"{}\" jump to_host_{}", ap.iface, ap.iface);
            }
            let _ = writeln!(w, "  }}");
            // DNS arrives here after the force_dns DNAT, so redirected queries pass too.
            for ap in &restricted {
                let _ = writeln!(w, "  chain to_host_{} {{", ap.iface);
                let _ = writeln!(w, "    ct state established,related accept");
                let _ = writeln!(w, "    udp dport 67 accept");
                let _ = writeln!(w, "    meta l4proto {{ tcp, udp }} th dport 53 accept");
                let _ = writeln!(w, "    icmp type echo-request accept");
                for rej in REJECT {
                    let _ = writeln!(w, "    {rej}");
                }
                let _ = writeln!(w, "  }}");
            }
        }

        let marked: Vec<(&ApRules, &DeviceRules, u32)> =
            r.aps.iter().flat_map(|a| a.devices.iter().filter_map(move |d| d.mark.map(|m| (a, d, m)))).collect();
        if !marked.is_empty() {
            let _ = writeln!(w, "  chain mark_devices {{");
            let _ = writeln!(w, "    type filter hook prerouting priority -150; policy accept;");
            for (ap, d, m) in marked {
                let _ = writeln!(w, "    iifname \"{}\" ether saddr {} meta mark set {m:#x}", ap.iface, d.mac);
            }
            let _ = writeln!(w, "  }}");
        }

        let _ = writeln!(w, "  chain prerouting {{");
        let _ = writeln!(w, "    type nat hook prerouting priority -100; policy accept;");
        for ap in r.aps.iter().filter(|a| a.force_dns) {
            let gw = ap.subnet.addr();
            let _ = writeln!(w, "    iifname \"{}\" ip daddr != {gw} meta l4proto {{ tcp, udp }} th dport 53 dnat ip to {gw}", ap.iface);
        }
        let _ = writeln!(w, "  }}");

        let _ = writeln!(w, "  chain postrouting {{");
        let _ = writeln!(w, "    type nat hook postrouting priority 100; policy accept;");
        for ap in &r.aps {
            let _ = writeln!(w, "    ip saddr {} oifname != \"{}\" masquerade", ap.subnet.trunc(), ap.iface);
        }
        let _ = writeln!(w, "  }}");
    }

    if let Some((servers, uid)) = &r.host_redirect {
        let list: Vec<String> = servers.iter().map(|s| s.to_string()).collect();
        let _ = writeln!(w, "  chain host_dns {{");
        let _ = writeln!(w, "    type nat hook output priority -100; policy accept;");
        let _ = writeln!(w, "    meta skuid {uid} return");
        for ap in &r.aps {
            let _ = writeln!(w, "    ip saddr {} return", ap.subnet.trunc());
        }
        let _ = writeln!(
            w,
            "    ip daddr {{ {} }} meta l4proto {{ tcp, udp }} th dport 53 dnat ip to 127.0.0.1:{}",
            list.join(", "),
            crate::host_dns::REDIRECT_PORT
        );
        let _ = writeln!(w, "  }}");
    }

    let _ = writeln!(w, "  chain output {{");
    let _ = writeln!(w, "    type filter hook output priority -10; policy accept;");
    let _ = writeln!(w, "    oifname \"lo\" accept");
    for ap in &r.aps {
        let _ = writeln!(w, "    ip saddr {} oifname != \"{}\" jump from_{}", ap.subnet.trunc(), ap.iface, ap.iface);
    }
    if !r.host_internet {
        let _ = writeln!(w, "    oifname {ap_set} accept");
        let _ = writeln!(w, "    udp dport {{ 67, 68 }} accept");
        let _ = writeln!(w, "    meta l4proto ipv6-icmp accept");
        if !ep4.is_empty() {
            let _ = writeln!(w, "    ip daddr . udp dport {{ {} }} accept", ep4.join(", "));
        }
        if !ep6.is_empty() {
            let _ = writeln!(w, "    ip6 daddr . udp dport {{ {} }} accept", ep6.join(", "));
        }
        if !r.vpn.marks.is_empty() {
            let marks: Vec<String> = r.vpn.marks.iter().map(|m| format!("{m:#x}")).collect();
            let _ = writeln!(w, "    meta mark {{ {} }} accept", marks.join(", "));
        }
        for (mask, val) in &r.vpn.masked_marks {
            let _ = writeln!(w, "    meta mark & {mask:#x} == {val:#x} accept");
        }
        for cg in &r.vpn.cgroups {
            let _ = writeln!(w, "    socket cgroupv2 level {} \"{cg}\" accept", cg.split('/').count());
        }
        if r.vpn.tunnel_protos {
            let _ = writeln!(w, "    meta l4proto {{ esp, gre }} accept");
            let _ = writeln!(w, "    udp dport {{ 500, 1701, 4500 }} accept");
        }
        let _ = writeln!(w, "    reject with icmpx admin-prohibited");
    }
    let _ = writeln!(w, "  }}");
    let _ = writeln!(w, "}}");
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ap(route: RouteMode) -> ApRules {
        ApRules {
            iface: "apctl0".into(),
            subnet: "10.77.0.1/24".parse().unwrap(),
            route,
            vpn_iface: "wg0".into(),
            force_dns: true,
            mark: 0x41500001,
            host_access: true,
            devices: Vec::new(),
            limit: SpeedLimit::default(),
            lan: Vec::new(),
        }
    }

    #[test]
    fn empty_only_deletes() {
        let r = Ruleset { host_internet: true, ..Default::default() };
        assert_eq!(render(&r), "table inet apctl\ndelete table inet apctl\n");
        let r = Ruleset { host_internet: true, host_redirect: Some((vec!["192.168.1.1".parse().unwrap()], 65534)), ..Default::default() };
        let s = render(&r);
        assert!(s.contains("meta skuid 65534 return"));
        assert!(s.contains("ip daddr { 192.168.1.1 } meta l4proto { tcp, udp } th dport 53 dnat ip to 127.0.0.1:53535"));
    }

    #[test]
    fn vpn_mode() {
        let r = Ruleset { aps: vec![ap(RouteMode::Vpn)], host_internet: true, ..Default::default() };
        let s = render(&r);
        assert!(s.contains("oifname \"wg0\" ip saddr 10.77.0.0/24 accept"));
        assert!(s.contains("maxseg size set rt mtu"));
        assert!(s.contains("ip saddr 10.77.0.0/24 oifname != \"apctl0\" masquerade"));
        assert!(s.contains("ip saddr 10.77.0.0/24 oifname != \"apctl0\" jump from_apctl0"));
        assert!(s.contains("ct mark != 0x41500001 meta l4proto tcp reject with tcp reset"));
        assert!(s.contains("dnat ip to 10.77.0.1"));
        assert!(!s.contains("udp dport { 67, 68 }"));
    }

    #[test]
    fn local_mode_and_host_block() {
        let r = Ruleset {
            aps: vec![ap(RouteMode::Local)],
            host_internet: false,
            forward_owned: true,
            vpn: crate::vpn::Bypass {
                endpoints: vec!["203.0.113.5:51820".parse().unwrap(), "[2001:db8::1]:443".parse().unwrap()],
                marks: vec![0xca6c],
                masked_marks: vec![(0xff0000, 0x80000)],
                cgroups: vec!["system.slice/openvpn-client@work.service".into()],
                tunnel_protos: false,
                warnings: Vec::new(),
            },
            host_redirect: None,
            bridges: Vec::new(),
        };
        let s = render(&r);
        assert!(s.contains("tcp dport 853 reject with tcp reset\n    meta l4proto tcp reject"));
        assert!(s.contains("ip daddr . udp dport { 203.0.113.5 . 51820 } accept"));
        assert!(s.contains("ip6 daddr . udp dport { 2001:db8::1 . 443 } accept"));
        assert!(s.contains("meta mark { 0xca6c } accept"));
        assert!(s.contains("meta mark & 0xff0000 == 0x80000 accept"));
        assert!(s.contains("socket cgroupv2 level 2 \"system.slice/openvpn-client@work.service\" accept"));
        assert!(s.contains("iifname != { \"apctl0\" } oifname != { \"apctl0\" } drop"));
        assert!(!s.contains("chain input"), "devices reach the host by default");
    }

    #[test]
    fn host_access_off() {
        let r = Ruleset { aps: vec![ApRules { host_access: false, ..ap(RouteMode::Uplink) }], host_internet: true, ..Default::default() };
        let s = render(&r);
        assert!(s.contains("type filter hook input priority -10; policy accept;\n    iifname \"apctl0\" jump to_host_apctl0"));
        assert!(s.contains("chain to_host_apctl0 {\n    ct state established,related accept\n    udp dport 67 accept\n    meta l4proto { tcp, udp } th dport 53 accept\n    icmp type echo-request accept\n    meta l4proto tcp reject with tcp reset\n    reject with icmpx admin-prohibited\n  }"));
    }

    #[test]
    fn devices_limits_and_home_network() {
        let a = ApRules {
            devices: vec![
                DeviceRules { mac: "aa:bb:cc:00:00:01".into(), ip: Some("10.77.0.20".parse().unwrap()), paused: true, ..Default::default() },
                DeviceRules {
                    mac: "aa:bb:cc:00:00:02".into(),
                    ip: Some("10.77.0.21".parse().unwrap()),
                    route: Some(RouteMode::Vpn),
                    limit: SpeedLimit { down_kbit: Some(8000), up_kbit: Some(1000) },
                    mark: Some(0x4151_0000),
                    ..Default::default()
                },
            ],
            limit: SpeedLimit { down_kbit: Some(50_000), up_kbit: None },
            lan: vec![("wlp59s0".into(), "192.168.1.50/24".parse().unwrap())],
            ..ap(RouteMode::Uplink)
        };
        let r = Ruleset { aps: vec![a], host_internet: true, bridges: vec!["br0".into()], ..Default::default() };
        let s = render(&r);
        for want in [
            "iifname \"br0\" oifname \"br0\" accept",
            "oifname \"apctl0\" ip daddr 10.77.0.20 drop",
            "oifname \"apctl0\" ip daddr 10.77.0.21 limit rate over 1000000 bytes/second burst 250000 bytes drop",
            "oifname \"apctl0\" limit rate over 6250000 bytes/second burst 1562500 bytes drop\n    oifname \"apctl0\" ct state established",
            "ether saddr aa:bb:cc:00:00:01 meta l4proto tcp reject with tcp reset",
            "ether saddr aa:bb:cc:00:00:02 limit rate over 125000 bytes/second burst 31250 bytes drop",
            "oifname \"wlp59s0\" ip daddr 192.168.1.0/24 ip saddr 10.77.0.0/24 accept",
            "ether saddr aa:bb:cc:00:00:02 oifname \"wg0\" ip saddr 10.77.0.0/24 accept",
            "ether saddr aa:bb:cc:00:00:02 reject with icmpx admin-prohibited",
            "iifname \"apctl0\" ether saddr aa:bb:cc:00:00:02 meta mark set 0x41510000",
        ] {
            assert!(s.contains(want), "missing {want}\n{s}");
        }
    }
}

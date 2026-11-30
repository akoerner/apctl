use std::fmt::Write;
use std::net::SocketAddr;

use apctl_common::RouteMode;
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
}

#[derive(Debug, Clone, Default)]
pub struct Ruleset {
    pub aps: Vec<ApRules>,
    pub host_internet: bool,
    /// We enabled ip_forward ourselves, so forwarding between other interfaces was off before.
    pub forward_owned: bool,
    pub wg_endpoints: Vec<SocketAddr>,
    pub wg_fwmarks: Vec<u32>,
    /// Host DNS redirect: (resolv.conf servers, uid of the blocking resolver).
    pub host_redirect: Option<(Vec<std::net::Ipv4Addr>, u32)>,
}

impl Ruleset {
    pub fn is_empty(&self) -> bool {
        self.aps.is_empty() && self.host_internet && self.host_redirect.is_none()
    }
}

const REJECT: [&str; 2] = ["meta l4proto tcp reject with tcp reset", "reject with icmpx admin-prohibited"];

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

    let ep4: Vec<String> = r.wg_endpoints.iter().filter(|e| e.is_ipv4()).map(|e| format!("{} . {}", e.ip(), e.port())).collect();
    let ep6: Vec<String> = r.wg_endpoints.iter().filter(|e| e.is_ipv6()).map(|e| format!("{} . {}", e.ip(), e.port())).collect();

    if !r.aps.is_empty() {
        let _ = writeln!(w, "  chain forward {{");
        let _ = writeln!(w, "    type filter hook forward priority -10; policy accept;");
        for ap in &r.aps {
            let _ = writeln!(w, "    iifname \"{}\" jump from_{}", ap.iface, ap.iface);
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
            let _ = writeln!(w, "    ct state new ct mark set {:#x}", ap.mark);
            // Flows from before a route change carry stale NAT; reset TCP so clients reconnect.
            let _ = writeln!(w, "    ct mark != {:#x} {}", ap.mark, REJECT[0]);
            let _ = writeln!(w, "    ct mark != {:#x} drop", ap.mark);
            if ap.force_dns {
                let _ = writeln!(w, "    tcp dport 853 reject with tcp reset");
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

        let _ = writeln!(w, "  chain prerouting {{");
        let _ = writeln!(w, "    type nat hook prerouting priority -100; policy accept;");
        for ap in r.aps.iter().filter(|a| a.force_dns) {
            let gw = ap.subnet.addr();
            let _ = writeln!(w, "    iifname \"{}\" ip daddr != {gw} meta l4proto {{ tcp, udp }} th dport 53 dnat ip to {gw}", ap.iface);
        }
        let _ = writeln!(w, "  }}");

        let _ = writeln!(w, "  chain postrouting {{");
        let _ = writeln!(w, "    type nat hook postrouting priority 100; policy accept;");
        for ap in r.aps.iter().filter(|a| a.route != RouteMode::Local) {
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
        if !r.wg_fwmarks.is_empty() {
            let marks: Vec<String> = r.wg_fwmarks.iter().map(|m| format!("{m:#x}")).collect();
            let _ = writeln!(w, "    meta mark {{ {} }} accept", marks.join(", "));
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
        ApRules { iface: "apctl0".into(), subnet: "10.77.0.1/24".parse().unwrap(), route, vpn_iface: "wg0".into(), force_dns: true, mark: 0x41500001 }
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
            wg_endpoints: vec!["203.0.113.5:51820".parse().unwrap(), "[2001:db8::1]:443".parse().unwrap()],
            wg_fwmarks: vec![0xca6c],
            host_redirect: None,
        };
        let s = render(&r);
        assert!(!s.contains("masquerade"));
        assert!(s.contains("tcp dport 853 reject with tcp reset\n    meta l4proto tcp reject"));
        assert!(s.contains("ip daddr . udp dport { 203.0.113.5 . 51820 } accept"));
        assert!(s.contains("ip6 daddr . udp dport { 2001:db8::1 . 443 } accept"));
        assert!(s.contains("meta mark { 0xca6c } accept"));
        assert!(s.contains("iifname != { \"apctl0\" } oifname != { \"apctl0\" } drop"));
    }
}

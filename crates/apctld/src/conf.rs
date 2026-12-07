use std::fmt::Write;
use std::net::Ipv4Addr;

use apctl_common::{freq_band, freq_to_channel, Band, Profile, Security};

use crate::sys::VpnDns;
use ipnet::Ipv4Net;

pub const ACCEPT_FILE: &str = "accept.macs";
pub const DENY_FILE: &str = "deny.macs";

/// One MAC per line, as hostapd's accept/deny files expect.
pub fn mac_file(macs: &[String]) -> String {
    macs.iter().map(|m| format!("{m}\n")).collect()
}

pub fn hostapd(p: &Profile, ap_iface: &str, freq: u32, ctrl_dir: &str) -> String {
    let mut s = String::new();
    let band = freq_band(freq).unwrap_or(Band::G2);
    let channel = freq_to_channel(freq).unwrap_or(6);
    let mut kv = |k: &str, v: &dyn std::fmt::Display| {
        let _ = writeln!(s, "{k}={v}");
    };
    kv("interface", &ap_iface);
    kv("driver", &"nl80211");
    kv("ctrl_interface", &ctrl_dir);
    kv("ctrl_interface_group", &0);
    kv("ssid", &p.ssid);
    if !p.ssid.is_ascii() {
        kv("utf8_ssid", &1);
    }
    kv("hw_mode", &if band == Band::G5 { "a" } else { "g" });
    kv("channel", &channel);
    kv("ieee80211n", &1);
    kv("wmm_enabled", &1);
    if band == Band::G5 {
        kv("ieee80211ac", &1);
    }
    if let Some(c) = &p.country {
        kv("country_code", c);
        kv("ieee80211d", &1);
    }
    kv("ignore_broadcast_ssid", &u8::from(p.hidden));
    kv("ap_isolate", &u8::from(p.isolate_clients));
    // The lists live next to the control directory; they change at runtime through the
    // control socket, and the files keep them across hostapd restarts.
    let dir = std::path::Path::new(ctrl_dir).parent().unwrap_or(std::path::Path::new("."));
    kv("macaddr_acl", &u8::from(p.mac_allow_only));
    kv("accept_mac_file", &dir.join(ACCEPT_FILE).display());
    kv("deny_mac_file", &dir.join(DENY_FILE).display());
    if p.bridged {
        kv("bridge", &p.bridge);
    }
    if let Some(n) = p.max_clients {
        kv("max_num_sta", &n);
    }
    if p.wps && matches!(p.security, Security::Wpa2 | Security::Wpa2Wpa3) {
        kv("wps_state", &2);
        kv("eap_server", &1);
        kv("ap_setup_locked", &1);
        kv("config_methods", &"push_button virtual_push_button keypad");
        kv("device_name", &"apctl hotspot");
        kv("manufacturer", &"apctl");
    }
    match p.security {
        Security::Open => {}
        Security::Wpa2 => {
            kv("auth_algs", &1);
            kv("wpa", &2);
            kv("wpa_key_mgmt", &"WPA-PSK");
            kv("rsn_pairwise", &"CCMP");
            kv("wpa_passphrase", &p.passphrase);
        }
        Security::Wpa2Wpa3 => {
            kv("auth_algs", &1);
            kv("wpa", &2);
            kv("wpa_key_mgmt", &"WPA-PSK SAE");
            kv("rsn_pairwise", &"CCMP");
            kv("ieee80211w", &1);
            kv("sae_require_mfp", &1);
            kv("wpa_passphrase", &p.passphrase);
        }
        Security::Wpa3 => {
            kv("auth_algs", &1);
            kv("wpa", &2);
            kv("wpa_key_mgmt", &"SAE");
            kv("rsn_pairwise", &"CCMP");
            kv("ieee80211w", &2);
            kv("sae_pwe", &2);
            kv("wpa_passphrase", &p.passphrase);
        }
        Security::Legacy => {
            kv("auth_algs", &1);
            kv("wpa", &3);
            kv("wpa_key_mgmt", &"WPA-PSK");
            kv("wpa_pairwise", &"TKIP CCMP");
            kv("rsn_pairwise", &"CCMP");
            kv("ieee80211w", &0);
            kv("eapol_version", &1);
            kv("wpa_group_rekey", &0);
            kv("wpa_ptk_rekey", &0);
            kv("wpa_strict_rekey", &0);
            kv("disassoc_low_ack", &0);
            kv("wpa_passphrase", &p.passphrase);
        }
    }
    s
}

pub fn dhcp_range(net: &Ipv4Net) -> (Ipv4Addr, Ipv4Addr) {
    let first = u32::from(net.network()) + 1;
    let last = u32::from(net.broadcast()) - 1;
    let gw = u32::from(net.addr());
    let (mut start, end) = if last - first >= 32 { (first + 9, last) } else { (first, last) };
    if start == gw {
        start += 1;
    }
    (Ipv4Addr::from(start), Ipv4Addr::from(end))
}

/// dnsmasq serves DHCP and DNS. Upstream queries are sent from the gateway address, so
/// the AP's policy routing and firewall rules apply to them like to client traffic.
/// The blocklist lives in `{run_dir}/blocklist.conf` (a servers-file, empty when ad blocking
/// is off), so toggling or updating it only needs a SIGHUP.
/// With `vpn`, names go to the VPN's servers as on the host: all of them, or only its domains.
pub fn dnsmasq(p: &Profile, ap_iface: &str, address: &Ipv4Net, run_dir: &str, vpn: Option<&VpnDns>) -> String {
    let (start, end) = dhcp_range(address);
    let gw = address.addr();
    let dom = &p.domain;
    let mut s = String::new();
    let mut line = |l: String| {
        s.push_str(&l);
        s.push('\n');
    };
    line(format!("interface={ap_iface}"));
    for l in ["bind-dynamic", "except-interface=lo", "no-resolv", "no-hosts", "no-poll", "domain-needed", "bogus-priv"] {
        line(l.into());
    }
    line("cache-size=10000".into());
    line(format!("domain={dom}"));
    line(format!("local=/{dom}/"));
    match vpn {
        Some(v) if v.default => {
            for d in &v.servers {
                line(format!("server={d}@{gw}"));
            }
        }
        _ => {
            for d in &p.dns {
                line(format!("server={d}@{gw}"));
            }
        }
    }
    if let Some(v) = vpn {
        for dom in &v.domains {
            for d in &v.servers {
                line(format!("server=/{dom}/{d}@{gw}"));
            }
        }
    }
    line(format!("host-record=gateway.{dom},gateway,{gw}"));
    for r in &p.dns_records {
        if r.name.contains('.') {
            line(format!("host-record={},{}", r.name, r.ip));
        } else {
            line(format!("host-record={0}.{dom},{0},{1}", r.name, r.ip));
        }
    }
    line("dhcp-authoritative".into());
    line(format!("dhcp-range={start},{end},{},12h", address.netmask()));
    line(format!("dhcp-option=option:router,{gw}"));
    line(format!("dhcp-option=option:dns-server,{gw}"));
    if let Some(v) = vpn.filter(|v| !v.search.is_empty()) {
        line(format!("dhcp-option=option:domain-search,{dom},{}", v.search.join(",")));
    }
    // Names of reserved devices are served from names.hosts, following where they are now.
    for r in &p.reservations {
        match &r.hostname {
            Some(h) if r.matches_by_name() => line(format!("dhcp-host={h},{}", r.ip)),
            Some(h) => line(format!("dhcp-host={},{},{h}", r.mac, r.ip)),
            None => line(format!("dhcp-host={},{}", r.mac, r.ip)),
        }
    }
    line(format!("dhcp-leasefile={run_dir}/leases"));
    line(format!("pid-file={run_dir}/dnsmasq.pid"));
    line(format!("servers-file={run_dir}/blocklist.conf"));
    line(format!("addn-hosts={run_dir}/names.hosts"));
    line("log-queries=extra".into());
    line("log-async=50".into());
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostapd_conf() {
        let mut p = Profile::new("t", "Café", "password1");
        p.country = Some("DE".into());
        let c = hostapd(&p, "apctl0", 5180, "/run/apctl/t/hostapd");
        assert!(c.contains("hw_mode=a\n"));
        assert!(c.contains("channel=36\n"));
        assert!(c.contains("ieee80211ac=1\n"));
        assert!(c.contains("country_code=DE\n"));
        assert!(c.contains("wpa_key_mgmt=WPA-PSK\n"));
        p.security = Security::Wpa3;
        let c = hostapd(&p, "apctl0", 2437, "/x");
        assert!(c.contains("hw_mode=g\nchannel=6\n"));
        assert!(c.contains("ieee80211w=2\n"));
        assert!(!c.contains("wps_state"));
        p.security = Security::Wpa2;
        p.wps = true;
        let c = hostapd(&p, "apctl0", 2437, "/x");
        assert!(c.contains("wps_state=2\n") && c.contains("ap_setup_locked=1\n"));
        p.security = Security::Legacy;
        let c = hostapd(&p, "apctl0", 2437, "/x");
        assert!(c.contains("wpa=3\n") && c.contains("eapol_version=1\n") && !c.contains("wps_state"));
        p.security = Security::Open;
        assert!(!hostapd(&p, "apctl0", 2437, "/x").contains("wpa"));
    }

    #[test]
    fn dhcp() {
        let n: Ipv4Net = "10.77.0.1/24".parse().unwrap();
        assert_eq!(dhcp_range(&n), (Ipv4Addr::new(10, 77, 0, 10), Ipv4Addr::new(10, 77, 0, 254)));
        let n: Ipv4Net = "192.168.5.1/29".parse().unwrap();
        assert_eq!(dhcp_range(&n), (Ipv4Addr::new(192, 168, 5, 2), Ipv4Addr::new(192, 168, 5, 6)));
        let mut p = Profile::new("t", "x", "password1");
        p.reservations.push(apctl_common::Reservation { mac: "00:1b:21:dd:ee:01".into(), ip: "10.77.0.50".parse().unwrap(), hostname: Some("nas".into()) });
        p.dns_records.push(apctl_common::DnsRecord { name: "printer".into(), ip: "192.168.1.9".parse().unwrap() });
        p.dns_records.push(apctl_common::DnsRecord { name: "nas.office".into(), ip: "192.168.1.10".parse().unwrap() });
        let c = dnsmasq(&p, "apctl0", &"10.77.0.1/24".parse().unwrap(), "/run/apctl/t", None);
        for want in [
            "server=1.1.1.1@10.77.0.1\n",
            "server=9.9.9.9@10.77.0.1\n",
            "dhcp-option=option:dns-server,10.77.0.1\n",
            "local=/lan/\n",
            "dhcp-host=00:1b:21:dd:ee:01,10.77.0.50,nas\n",
            "host-record=printer.lan,printer,192.168.1.9\n",
            "host-record=nas.office,192.168.1.10\n",
            "servers-file=/run/apctl/t/blocklist.conf\n",
        ] {
            assert!(c.contains(want), "missing {want}");
        }
        assert!(!c.contains("port=0"));
        p.reservations.push(apctl_common::Reservation { mac: "ca:49:17:de:0b:79".into(), ip: "10.77.0.237".parse().unwrap(), hostname: Some("0xdeadc0de".into()) });
        let c = dnsmasq(&p, "apctl0", &"10.77.0.1/24".parse().unwrap(), "/run/apctl/t", None);
        assert!(c.contains("dhcp-host=0xdeadc0de,10.77.0.237\n"), "randomized MAC matches by name");
    }

    #[test]
    fn dnsmasq_vpn_dns() {
        let p = Profile::new("t", "x", "password123");
        let addr = "10.77.0.1/24".parse().unwrap();
        let split = VpnDns {
            servers: vec!["10.8.0.1".parse().unwrap()],
            domains: vec!["corp.example".into(), "internal".into()],
            search: vec!["corp.example".into()],
            default: false,
        };
        let c = dnsmasq(&p, "apctl0", &addr, "/r", Some(&split));
        for want in [
            "server=1.1.1.1@10.77.0.1\n",
            "server=/corp.example/10.8.0.1@10.77.0.1\n",
            "server=/internal/10.8.0.1@10.77.0.1\n",
            "dhcp-option=option:domain-search,lan,corp.example\n",
        ] {
            assert!(c.contains(want), "missing {want}");
        }
        let full = VpnDns { servers: vec!["10.8.0.1".parse().unwrap()], default: true, ..Default::default() };
        let c = dnsmasq(&p, "apctl0", &addr, "/r", Some(&full));
        assert!(c.contains("server=10.8.0.1@10.77.0.1\n") && !c.contains("server=1.1.1.1"));
        assert!(!c.contains("domain-search"));
    }
}

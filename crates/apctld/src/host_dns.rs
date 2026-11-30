use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use apctl_common::HostDnsStatus;

use crate::proc::{self, Managed, QuerySink};
use crate::sys;

/// Dummy link carrying the blocking resolver: resolved only sends a link's DNS traffic to
/// addresses it can route over that link, so the resolver listens on the link's own address.
pub const LINK: &str = "apctl-dns";
pub const ADDR: Ipv4Addr = Ipv4Addr::new(169, 254, 53, 53);
/// Listener for the redirect method, which needs no extra link.
pub const REDIRECT_PORT: u16 = 53535;
const CHECK_EVERY: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Method {
    /// systemd-resolved routes "~." to our link; other links lose default-route meanwhile.
    Resolved,
    /// Host DNS to the resolv.conf servers is DNAT'ed to our resolver.
    Redirect,
}

#[derive(Debug, PartialEq, Clone)]
pub struct ResolvedLink {
    pub name: String,
    pub servers: Vec<String>,
    pub default_route: bool,
}

pub struct HostDns {
    pub enabled: bool,
    /// Hotspot interfaces (dedicated adapters have arbitrary names) never used as upstream.
    pub exclude: Vec<String>,
    method: Option<Method>,
    dnsmasq: Option<Managed>,
    upstream: Vec<String>,
    /// Hotspot zones forwarded to their resolvers: (domain or reverse zone, gateway).
    zones: Vec<(String, String)>,
    flipped: Vec<String>,
    redirect_servers: Vec<Ipv4Addr>,
    nobody: Option<u32>,
    problem: Option<String>,
    run_dir: PathBuf,
    state_file: PathBuf,
    last_check: Option<Instant>,
}

/// Parses `resolvectl dns` / `resolvectl default-route` output lines "Link 3 (wlan0): ...".
pub fn parse_links(dns: &str, default_route: &str) -> Vec<ResolvedLink> {
    let line_of = |l: &str| -> Option<(String, String)> {
        let rest = l.trim().strip_prefix("Link ")?;
        let (_, rest) = rest.split_once(" (")?;
        let (name, val) = rest.split_once("):")?;
        Some((name.to_string(), val.trim().to_string()))
    };
    let mut links: Vec<ResolvedLink> = dns
        .lines()
        .filter_map(line_of)
        .map(|(name, v)| ResolvedLink { name, servers: v.split_whitespace().map(String::from).collect(), default_route: false })
        .collect();
    for (name, v) in default_route.lines().filter_map(line_of) {
        if let Some(l) = links.iter_mut().find(|l| l.name == name) {
            l.default_route = v == "yes";
        }
    }
    links
}

pub fn global_servers(dns: &str) -> Vec<String> {
    dns.lines()
        .find_map(|l| l.trim().strip_prefix("Global:"))
        .map(|v| v.split_whitespace().map(String::from).collect())
        .unwrap_or_default()
}

/// resolvectl notation ("1.2.3.4:53", "[::1]:53", "fe80::1%wlan0", "9.9.9.9#dns.quad9.net")
/// to a dnsmasq server value.
pub fn to_dnsmasq_server(s: &str) -> Option<String> {
    let s = s.split('#').next()?;
    if let Some(rest) = s.strip_prefix('[') {
        let (addr, port) = rest.split_once(']')?;
        let port = port.strip_prefix(':').unwrap_or("53");
        return Some(match addr.split_once('%') {
            Some((a, i)) => format!("{a}#{port}@{i}"),
            None => format!("{addr}#{port}"),
        });
    }
    if let Some((a, i)) = s.split_once('%') {
        return Some(format!("{a}@{i}"));
    }
    if s.matches(':').count() == 1 {
        let (a, p) = s.split_once(':')?;
        return Some(format!("{a}#{p}"));
    }
    (!s.is_empty()).then(|| s.to_string())
}

pub async fn resolved_active() -> bool {
    sys::has_program("resolvectl").await
        && sys::run("systemctl", &["is-active", "systemd-resolved"]).await.is_ok_and(|o| o.trim() == "active")
}

/// The in-addr.arpa zone of a subnet, when its prefix falls on an octet boundary.
pub fn reverse_zone(net: &ipnet::Ipv4Net) -> Option<String> {
    let n = net.prefix_len();
    if n == 0 || !n.is_multiple_of(8) {
        return None;
    }
    let o = net.network().octets();
    let parts: Vec<String> = o[..(n / 8) as usize].iter().rev().map(|b| b.to_string()).collect();
    Some(format!("{}.in-addr.arpa", parts.join(".")))
}

/// Routes a hotspot's domain (and reverse zone) on this computer to the hotspot's resolver,
/// so its client names resolve here too. Uses resolved's per-link routing domains.
pub async fn register_zone(link: &str, domain: &str, net: &ipnet::Ipv4Net) -> Result<bool> {
    let gw = net.addr().to_string();
    let mut want = vec![format!("~{domain}")];
    want.extend(reverse_zone(net).map(|z| format!("~{z}")));
    let cur_dns = sys::run("resolvectl", &["dns", link]).await.unwrap_or_default();
    let cur_dom = sys::run("resolvectl", &["domain", link]).await.unwrap_or_default();
    let cur_tokens: Vec<&str> = cur_dom.split_whitespace().collect();
    let dns_ok = cur_dns.split_whitespace().any(|t| t == gw);
    let dom_ok = want.iter().all(|w| cur_tokens.contains(&w.as_str())) && cur_tokens.iter().filter(|t| t.starts_with('~')).count() == want.len();
    if dns_ok && dom_ok {
        return Ok(false);
    }
    sys::run("resolvectl", &["dns", link, &gw]).await?;
    let mut args = vec!["domain", link];
    args.extend(want.iter().map(String::as_str));
    sys::run("resolvectl", &args).await?;
    sys::run("resolvectl", &["default-route", link, "no"]).await?;
    let _ = sys::run("resolvectl", &["flush-caches"]).await;
    Ok(true)
}

fn resolv_conf_servers() -> Vec<Ipv4Addr> {
    std::fs::read_to_string("/etc/resolv.conf")
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver"))
        .filter_map(|v| v.trim().parse::<Ipv4Addr>().ok())
        .filter(|a| *a != ADDR)
        .collect()
}

fn nobody_uid() -> Option<u32> {
    let name = std::ffi::CString::new("nobody").ok()?;
    let pw = unsafe { libc::getpwnam(name.as_ptr()) };
    (!pw.is_null()).then(|| unsafe { (*pw).pw_uid })
}

fn is_vpn(link: &str) -> bool {
    sys::vpn_ifaces().iter().any(|v| v == link)
}

impl HostDns {
    pub fn new(run_dir: PathBuf, state_dir: &Path) -> Self {
        HostDns {
            enabled: false,
            exclude: Vec::new(),
            method: None,
            dnsmasq: None,
            upstream: Vec::new(),
            zones: Vec::new(),
            flipped: Vec::new(),
            redirect_servers: Vec::new(),
            nobody: None,
            problem: None,
            run_dir,
            state_file: state_dir.join("host-dns.json"),
            last_check: None,
        }
    }

    pub fn status(&self) -> HostDnsStatus {
        HostDnsStatus {
            enabled: self.enabled,
            active: self.dnsmasq.is_some() && self.method.is_some(),
            method: self.method.map(|m| match m {
                Method::Resolved => "systemd-resolved".into(),
                Method::Redirect => "redirect".into(),
            }),
            problem: self.problem.clone(),
        }
    }

    /// (servers, uid to exempt) for the nftables redirect, when that method is active.
    pub fn redirect_rule(&self) -> Option<(Vec<Ipv4Addr>, u32)> {
        match (self.method, self.nobody) {
            (Some(Method::Redirect), Some(uid)) if self.dnsmasq.is_some() && !self.redirect_servers.is_empty() => {
                Some((self.redirect_servers.clone(), uid))
            }
            _ => None,
        }
    }

    fn save_state(&self) {
        if self.flipped.is_empty() {
            let _ = std::fs::remove_file(&self.state_file);
        } else {
            let _ = std::fs::write(&self.state_file, serde_json::to_string(&self.flipped).unwrap_or_default());
        }
    }

    /// Undoes changes a crashed run left in systemd-resolved.
    pub async fn cleanup_stale(state_dir: &Path) {
        let file = state_dir.join("host-dns.json");
        if let Ok(s) = std::fs::read_to_string(&file) {
            let links: Vec<String> = serde_json::from_str(&s).unwrap_or_default();
            for l in links.iter().filter(|l| sys::iface_exists(l)) {
                let _ = sys::run("resolvectl", &["default-route", l, "yes"]).await;
            }
            let _ = std::fs::remove_file(&file);
        }
        if sys::iface_exists(LINK) {
            let _ = sys::run("ip", &["link", "del", LINK]).await;
        }
    }

    async fn ensure_link(&self) -> Result<()> {
        if !sys::iface_exists(LINK) {
            sys::run("ip", &["link", "add", LINK, "type", "dummy"]).await.context("creating dummy link (is the 'dummy' kernel module available?)")?;
            if sys::nm::available().await {
                let _ = sys::run("nmcli", &["device", "set", LINK, "managed", "no"]).await;
            }
        }
        // resolved ignores DNS servers of links without a global-scope address.
        let addr = format!("{ADDR}/32");
        let _ = sys::run("ip", &["addr", "replace", &addr, "dev", LINK]).await;
        sys::run("ip", &["link", "set", LINK, "up"]).await?;
        Ok(())
    }

    async fn start_dnsmasq(&mut self, compiled: Option<&Path>, sink: &QuerySink) -> Result<()> {
        if let Some(d) = self.dnsmasq.take() {
            d.stop().await;
        }
        std::fs::create_dir_all(&self.run_dir)?;
        self.sync_blocklist(compiled)?;
        let rd = self.run_dir.to_string_lossy();
        let listen = match self.method {
            Some(Method::Redirect) => format!("listen-address=127.0.0.1\nport={REDIRECT_PORT}\nuser=nobody\n"),
            _ => format!("listen-address={ADDR}\n"),
        };
        let conf = format!(
            "{listen}bind-interfaces\nno-resolv\nno-hosts\nno-poll\ncache-size=10000\nlog-queries=extra\nlog-async=50\npid-file={rd}/dnsmasq.pid\nservers-file={rd}/blocklist.conf\n"
        );
        let mut conf = conf;
        for u in &self.upstream {
            conf.push_str(&format!("server={u}\n"));
        }
        for (zone, gw) in &self.zones {
            conf.push_str(&format!("server=/{zone}/{gw}\n"));
        }
        let path = self.run_dir.join("dnsmasq.conf");
        std::fs::write(&path, conf)?;
        self.dnsmasq = Some(proc::dnsmasq(&path.to_string_lossy(), "host/dnsmasq", Some(sink.clone())).await?);
        Ok(())
    }

    fn sync_blocklist(&self, compiled: Option<&Path>) -> Result<()> {
        let path = self.run_dir.join("blocklist.conf");
        let _ = std::fs::remove_file(&path);
        match compiled {
            Some(c) => std::os::unix::fs::symlink(c, &path)?,
            None => std::fs::write(&path, "")?,
        }
        Ok(())
    }

    pub fn reload_blocklist(&mut self, compiled: Option<&Path>) {
        if self.dnsmasq.is_some() {
            let _ = self.sync_blocklist(compiled);
            if let Some(d) = &self.dnsmasq {
                d.signal(libc::SIGHUP);
            }
        }
    }

    /// Converges towards `enabled`; cheap to call every tick.
    pub async fn reconcile(&mut self, enabled: bool, compiled: Option<&Path>, sink: &QuerySink, zones: Vec<(String, String)>) {
        let zones_changed = zones != self.zones;
        self.zones = zones;
        if zones_changed && enabled && self.dnsmasq.is_some() {
            if let Err(e) = self.start_dnsmasq(compiled, sink).await {
                log::warn!("host DNS: {e:#}");
            }
        }
        let changed = self.enabled != enabled;
        self.enabled = enabled;
        if !enabled {
            if self.method.is_some() || self.dnsmasq.is_some() {
                self.disable().await;
            }
            return;
        }
        if let Some(d) = self.dnsmasq.as_mut() {
            if !d.alive() {
                log::warn!("host DNS: dnsmasq exited: {}", d.last_output());
                self.dnsmasq = None;
            }
        }
        if !changed && self.dnsmasq.is_some() && self.last_check.is_some_and(|t| t.elapsed() < CHECK_EVERY) {
            return;
        }
        self.last_check = Some(Instant::now());
        match self.apply(compiled, sink).await {
            Ok(()) => self.problem = None,
            Err(e) => {
                if self.problem.as_deref() != Some(&format!("{e:#}")) {
                    log::warn!("host DNS: {e:#}");
                }
                self.problem = Some(format!("{e:#}"));
            }
        }
    }

    async fn apply(&mut self, compiled: Option<&Path>, sink: &QuerySink) -> Result<()> {
        let resolved = resolved_active().await;
        let mut method = if resolved { Method::Resolved } else { Method::Redirect };
        if method == Method::Resolved {
            if let Err(e) = self.ensure_link().await {
                log::warn!("host DNS: {e:#}; falling back to redirecting DNS traffic");
                method = Method::Redirect;
            }
        }
        if self.method.is_some_and(|m| m != method) {
            self.disable().await;
            if method == Method::Resolved {
                self.ensure_link().await?;
            }
        }

        let upstream = match method {
            Method::Resolved => {
                let dns = sys::run("resolvectl", &["dns"]).await?;
                let dr = sys::run("resolvectl", &["default-route"]).await.unwrap_or_default();
                let links: Vec<ResolvedLink> = parse_links(&dns, &dr).into_iter().filter(|l| l.name != LINK && l.name != "lo" && !l.name.starts_with("apctl") && !self.exclude.contains(&l.name)).collect();
                let candidates: Vec<&ResolvedLink> =
                    links.iter().filter(|l| !l.servers.is_empty() && (l.default_route || self.flipped.contains(&l.name))).collect();
                // With a full-tunnel VPN, keep its DNS exclusive so queries do not leak outside it.
                let vpn: Vec<&ResolvedLink> = candidates.iter().copied().filter(|l| is_vpn(&l.name)).collect();
                let chosen = if vpn.is_empty() { candidates } else { vpn };
                let mut up: Vec<String> = chosen.iter().flat_map(|l| l.servers.iter()).filter_map(|s| to_dnsmasq_server(s)).collect();
                up.extend(global_servers(&dns).iter().filter_map(|s| to_dnsmasq_server(s)));
                up.retain(|s| !s.starts_with(&ADDR.to_string()));
                up.dedup();
                self.flipped.retain(|l| links.iter().any(|x| &x.name == l));
                if up.is_empty() && !self.upstream.is_empty() {
                    self.upstream.clone()
                } else {
                    up
                }
            }
            Method::Redirect => {
                self.nobody = nobody_uid();
                if self.nobody.is_none() {
                    bail!("no 'nobody' user to run the resolver as");
                }
                self.redirect_servers = resolv_conf_servers();
                self.redirect_servers.iter().map(|s| s.to_string()).collect()
            }
        };
        if upstream.is_empty() {
            bail!("no upstream DNS servers found; this computer's DNS is left unchanged");
        }
        self.method = Some(method);
        if upstream != self.upstream || self.dnsmasq.is_none() {
            log::info!("host DNS: blocking resolver ({method:?}) using {}", upstream.join(", "));
            self.upstream = upstream;
            self.start_dnsmasq(compiled, sink).await?;
        }

        if method == Method::Resolved {
            let dr = sys::run("resolvectl", &["default-route"]).await.unwrap_or_default();
            let dns = sys::run("resolvectl", &["dns"]).await.unwrap_or_default();
            let links = parse_links(&dns, &dr);
            let mut flipped_any = false;
            for l in links.iter().filter(|l| l.name != LINK && l.name != "lo" && !l.name.starts_with("apctl") && !self.exclude.contains(&l.name) && l.default_route) {
                sys::run("resolvectl", &["default-route", &l.name, "no"]).await?;
                if !self.flipped.contains(&l.name) {
                    self.flipped.push(l.name.clone());
                }
                flipped_any = true;
            }
            self.save_state();
            let ours = links.iter().find(|l| l.name == LINK);
            if ours.is_none_or(|l| !l.default_route || !l.servers.iter().any(|s| s.starts_with(&ADDR.to_string()))) {
                sys::run("resolvectl", &["dns", LINK, &ADDR.to_string()]).await?;
                sys::run("resolvectl", &["domain", LINK, "~."]).await?;
                sys::run("resolvectl", &["default-route", LINK, "yes"]).await?;
                flipped_any = true;
            }
            if flipped_any {
                let _ = sys::run("resolvectl", &["flush-caches"]).await;
            }
        }
        Ok(())
    }

    pub async fn disable(&mut self) {
        if self.method == Some(Method::Resolved) || !self.flipped.is_empty() {
            for l in std::mem::take(&mut self.flipped) {
                if sys::iface_exists(&l) {
                    let _ = sys::run("resolvectl", &["default-route", &l, "yes"]).await;
                }
            }
            self.save_state();
        }
        if sys::iface_exists(LINK) {
            let _ = sys::run("ip", &["link", "del", LINK]).await;
        }
        if let Some(d) = self.dnsmasq.take() {
            d.stop().await;
        }
        if self.method == Some(Method::Resolved) {
            let _ = sys::run("resolvectl", &["flush-caches"]).await;
        }
        if self.method.is_some() {
            log::info!("host DNS: ad blocking for this computer turned off");
        }
        self.method = None;
        self.upstream.clear();
        self.redirect_servers.clear();
        self.problem = None;
        self.last_check = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reverse_zones() {
        let z = |s: &str| reverse_zone(&s.parse().unwrap());
        assert_eq!(z("10.77.0.1/24").as_deref(), Some("0.77.10.in-addr.arpa"));
        assert_eq!(z("172.20.5.1/16").as_deref(), Some("20.172.in-addr.arpa"));
        assert_eq!(z("192.168.5.1/29"), None);
    }

    #[test]
    fn resolvectl_parsing() {
        let dns = "Global: 9.9.9.9#dns.quad9.net\nLink 2 (wlp59s0): 192.168.1.1 fe80::1%wlp59s0\nLink 5 (kroy): 10.8.0.1:53\nLink 9 (apctl-dns): 169.254.53.53\n";
        let dr = "Link 2 (wlp59s0): yes\nLink 5 (kroy): no\nLink 9 (apctl-dns): yes\n";
        let links = parse_links(dns, dr);
        assert_eq!(links.len(), 3);
        assert!(links[0].default_route && !links[1].default_route);
        assert_eq!(links[0].servers, vec!["192.168.1.1", "fe80::1%wlp59s0"]);
        assert_eq!(global_servers(dns), vec!["9.9.9.9#dns.quad9.net"]);
        let conv: Vec<String> = ["192.168.1.1", "10.8.0.1:53", "fe80::1%wlp59s0", "[2001:db8::1]:5353", "9.9.9.9#dns.quad9.net"]
            .iter()
            .filter_map(|s| to_dnsmasq_server(s))
            .collect();
        assert_eq!(conv, vec!["192.168.1.1", "10.8.0.1#53", "fe80::1@wlp59s0", "2001:db8::1#5353", "9.9.9.9"]);
    }
}

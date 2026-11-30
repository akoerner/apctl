use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use apctl_common::{AdblockConfig, AdblockSummary, DomainCheck, FilterList, ListKind, ListState};

use crate::sys;

const IGNORED: &[&str] = &["localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost", "ip6-loopback"];
const MAX_LIST_BYTES: &str = "209715200";

/// Connectivity and captive-portal checks. Blocking these makes phones and laptops
/// report "no internet", so they are never blocked.
pub const PROTECTED: &[&str] = &[
    "connectivitycheck.gstatic.com",
    "connectivitycheck.android.com",
    "clients1.google.com",
    "clients3.google.com",
    "clients4.google.com",
    "play.googleapis.com",
    "captive.apple.com",
    "www.apple.com",
    "www.appleiphonecell.com",
    "msftconnecttest.com",
    "www.msftconnecttest.com",
    "ipv6.msftconnecttest.com",
    "msftncsi.com",
    "www.msftncsi.com",
    "dns.msftncsi.com",
    "nmcheck.gnome.org",
    "connectivity-check.ubuntu.com",
    "detectportal.firefox.com",
    "network-test.debian.org",
    "conncheck.opensuse.org",
    "networkcheck.kde.org",
    "time.android.com",
];

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub struct Adblock {
    pub config: AdblockConfig,
    pub states: Vec<ListState>,
    pub domains: usize,
    pub updating: bool,
    config_path: PathBuf,
    dir: PathBuf,
}

impl Adblock {
    pub fn load(config_path: PathBuf, dir: PathBuf) -> Self {
        let mut config = match std::fs::read_to_string(&config_path) {
            Ok(s) => toml::from_str::<AdblockConfig>(&s).unwrap_or_else(|e| {
                log::warn!("{}: {e}; using defaults", config_path.display());
                AdblockConfig::default()
            }),
            Err(_) => AdblockConfig::default(),
        };
        config.merge_catalog();
        let states: Vec<ListState> = std::fs::read_to_string(dir.join("state.json"))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        let domains = std::fs::read_to_string(dir.join("blocklist.conf"))
            .map(|s| s.lines().filter(|l| l.starts_with("server=/") && !l.ends_with("/#")).count())
            .unwrap_or(0);
        Adblock { config, states, domains, updating: false, config_path, dir }
    }

    pub fn save_config(&self) -> Result<()> {
        if let Some(parent) = self.config_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&self.config_path, toml::to_string_pretty(&self.config)?)
            .with_context(|| format!("writing {}", self.config_path.display()))
    }

    pub fn save_states(&self) {
        let _ = std::fs::create_dir_all(&self.dir);
        let _ = std::fs::write(self.dir.join("state.json"), serde_json::to_string_pretty(&self.states).unwrap_or_default());
    }

    pub fn dir(&self) -> PathBuf {
        self.dir.clone()
    }

    pub fn compiled_path(&self) -> PathBuf {
        self.dir.join("blocklist.conf")
    }

    /// Only handed to dnsmasq once it exists, so a fresh install still starts.
    pub fn compiled_if_present(&self) -> Option<PathBuf> {
        let p = self.compiled_path();
        p.exists().then_some(p)
    }

    pub fn state(&self, id: &str) -> Option<&ListState> {
        self.states.iter().find(|s| s.id == id)
    }

    pub fn needs_download(&self, list: &FilterList, force: bool) -> bool {
        if force || !cache_path(&self.dir, &list.id).exists() {
            return true;
        }
        let hours = self.config.update_hours as u64;
        hours > 0 && self.state(&list.id).and_then(|s| s.updated).is_none_or(|u| now().saturating_sub(u) >= hours * 3600)
    }

    pub fn due(&self) -> bool {
        self.config.lists.iter().filter(|l| l.enabled).any(|l| self.needs_download(l, false))
    }

    pub fn summary(&self) -> AdblockSummary {
        AdblockSummary {
            domains: self.domains,
            updating: self.updating,
            last_update: self.states.iter().filter_map(|s| s.updated).max(),
        }
    }
}

pub fn cache_path(dir: &Path, id: &str) -> PathBuf {
    let safe: String = id.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).collect();
    dir.join("lists").join(format!("{safe}.txt"))
}

fn clean_domain(raw: &str) -> Option<String> {
    let d = raw.trim().trim_end_matches('.').trim_start_matches("*.").to_ascii_lowercase();
    if d.len() > 253 || !d.contains('.') || IGNORED.contains(&d.as_str()) {
        return None;
    }
    let ok = d.split('.').all(|l| {
        !l.is_empty() && l.len() <= 63 && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    });
    if !ok || d.parse::<std::net::IpAddr>().is_ok() || d.split('.').all(|l| l.chars().all(|c| c.is_ascii_digit())) {
        return None;
    }
    Some(d)
}

/// Domains from `||example.com^` with no options or path.
fn adblock_rule(rest: &str) -> Option<String> {
    let body = rest.strip_suffix('^').or_else(|| rest.strip_suffix("^$important"))?;
    if body.contains(['/', '*', '$', '^', '|']) {
        return None;
    }
    clean_domain(body)
}

/// Parses hosts files, plain or wildcard domain lists and adblock-style DNS filters.
/// Returns (blocked, allowed); allowed only comes from `@@||domain^` exceptions.
pub fn parse(text: &str) -> (Vec<String>, Vec<String>) {
    let mut block = Vec::new();
    let mut allow = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(['#', '!', '[']) {
            continue;
        }
        let line = line.split(" #").next().unwrap_or(line).split("\t#").next().unwrap_or(line).trim();
        if let Some(rest) = line.strip_prefix("@@||") {
            allow.extend(adblock_rule(rest));
        } else if let Some(rest) = line.strip_prefix("||") {
            block.extend(adblock_rule(rest));
        } else {
            let mut tokens = line.split_whitespace();
            let first = tokens.next().unwrap_or("");
            if first.parse::<std::net::IpAddr>().is_ok() {
                block.extend(tokens.filter_map(clean_domain));
            } else if tokens.next().is_none() {
                block.extend(clean_domain(first));
            }
        }
    }
    (block, allow)
}

fn parents(d: &str) -> impl Iterator<Item = &str> {
    d.match_indices('.').map(move |(i, _)| &d[i + 1..]).filter(|p| p.contains('.'))
}

fn self_or_parent_in<'a>(d: &'a str, set: &HashSet<String>) -> Option<&'a str> {
    std::iter::once(d).chain(parents(d)).find(|x| set.contains(*x))
}

fn read_list(dir: &Path, l: &FilterList) -> Option<(Vec<String>, Vec<String>)> {
    std::fs::read_to_string(cache_path(dir, &l.id)).ok().map(|t| parse(&t))
}

pub struct Compiled {
    pub text: String,
    pub domains: usize,
    pub counts: Vec<(String, usize)>,
}

/// Builds a dnsmasq servers-file: `server=/d/` answers d and its subdomains locally (NXDOMAIN);
/// `server=/d/#` lets an allowed subdomain of a blocked parent through (longest match wins).
/// A servers-file is re-read on SIGHUP, so updates need no restart.
pub fn compile(cfg: &AdblockConfig, dir: &Path) -> Compiled {
    let mut block: HashSet<String> = HashSet::new();
    let mut list_allow: HashSet<String> = HashSet::new();
    let mut counts = Vec::new();
    for l in cfg.lists.iter().filter(|l| l.enabled) {
        let Some((b, a)) = read_list(dir, l) else { continue };
        counts.push((l.id.clone(), b.len() + a.len()));
        match l.kind {
            ListKind::Block => {
                block.extend(b);
                list_allow.extend(a);
            }
            ListKind::Allow => {
                list_allow.extend(b);
                list_allow.extend(a);
            }
        }
    }
    let protected: HashSet<String> = PROTECTED.iter().map(|d| d.to_string()).collect();
    let user_block: HashSet<String> =
        cfg.block.iter().filter_map(|d| clean_domain(d)).filter(|d| !protected.contains(d)).collect();
    let mut allow: HashSet<String> = list_allow.into_iter().filter(|d| !user_block.contains(d)).collect();
    allow.extend(cfg.allow.iter().filter_map(|d| clean_domain(d)));
    allow.extend(protected.iter().cloned());
    block.extend(user_block.iter().cloned());

    block.retain(|d| !protected.contains(d) && (user_block.contains(d) && !allow.contains(d) || self_or_parent_in(d, &allow).is_none()));
    let snapshot = block.clone();
    block.retain(|d| parents(d).all(|p| !snapshot.contains(p)));

    let mut blocked: Vec<&String> = block.iter().collect();
    blocked.sort();
    let mut overrides: Vec<&String> = allow.iter().filter(|a| parents(a).any(|p| block.contains(p))).collect();
    overrides.sort();

    let mut text = String::with_capacity(blocked.len() * 24);
    text.push_str("# generated by apctld; do not edit\n");
    for d in &blocked {
        text.push_str("server=/");
        text.push_str(d);
        text.push_str("/\n");
    }
    for a in &overrides {
        text.push_str("server=/");
        text.push_str(a);
        text.push_str("/#\n");
    }
    Compiled { text, domains: blocked.len(), counts }
}

pub async fn download(list: &FilterList, dir: &Path) -> Result<usize> {
    if !sys::has_program("curl").await {
        bail!("curl is not installed");
    }
    let path = cache_path(dir, &list.id);
    std::fs::create_dir_all(path.parent().expect("has parent"))?;
    let tmp = path.with_extension("tmp");
    let tmp_s = tmp.to_string_lossy().into_owned();
    let res = sys::run(
        "curl",
        &["-fsSL", "--compressed", "--max-time", "180", "--max-filesize", MAX_LIST_BYTES, "-A", "apctl", "-o", &tmp_s, &list.url],
    )
    .await;
    if let Err(e) = res {
        let _ = std::fs::remove_file(&tmp);
        let msg = e.to_string();
        bail!("download failed: {}", msg.rsplit(": curl: ").next().unwrap_or(&msg));
    }
    let text = std::fs::read_to_string(&tmp).context("list is not valid text")?;
    let (b, a) = parse(&text);
    if b.is_empty() && a.is_empty() {
        let _ = std::fs::remove_file(&tmp);
        bail!("no domains found; the URL may not point to a blocklist");
    }
    std::fs::rename(&tmp, &path)?;
    Ok(b.len() + a.len())
}

pub fn write_compiled(path: &Path, text: &str) -> Result<bool> {
    if std::fs::read_to_string(path).is_ok_and(|old| old == text) {
        return Ok(false);
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(text.as_bytes())?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)?;
    Ok(true)
}

pub fn check(domain: &str, cfg: &AdblockConfig, dir: &Path, compiled: &Path) -> DomainCheck {
    let d = clean_domain(domain).unwrap_or_else(|| domain.trim().to_ascii_lowercase());
    let mut blocked: HashSet<String> = HashSet::new();
    let mut overrides: HashSet<String> = HashSet::new();
    for line in std::fs::read_to_string(compiled).unwrap_or_default().lines() {
        if let Some(x) = line.strip_prefix("server=/").and_then(|r| r.strip_suffix("/#")) {
            overrides.insert(x.to_string());
        } else if let Some(x) = line.strip_prefix("server=/").and_then(|r| r.strip_suffix('/')) {
            blocked.insert(x.to_string());
        }
    }
    let hit = std::iter::once(d.as_str()).chain(parents(&d)).find(|x| blocked.contains(*x) || overrides.contains(*x));
    let mut res = DomainCheck { domain: d.clone(), blocked: false, matched: None, allowed_by: None, sources: Vec::new() };
    match hit {
        Some(x) if blocked.contains(x) => {
            res.blocked = true;
            res.matched = Some(x.to_string());
            if cfg.block.iter().any(|b| b == x) {
                res.sources.push("custom".into());
            }
            for l in cfg.lists.iter().filter(|l| l.enabled && l.kind == ListKind::Block) {
                if read_list(dir, l).is_some_and(|(b, _)| b.iter().any(|e| e == x)) {
                    res.sources.push(l.name.clone());
                }
            }
        }
        Some(x) => res.allowed_by = Some(x.to_string()),
        None => {
            let mut allow: HashSet<String> = cfg.allow.iter().cloned().collect();
            for l in cfg.lists.iter().filter(|l| l.enabled && l.kind == ListKind::Allow) {
                if let Some((b, a)) = read_list(dir, l) {
                    allow.extend(b);
                    allow.extend(a);
                }
            }
            res.allowed_by = self_or_parent_in(&d, &allow).map(String::from);
        }
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOSTS: &str = "# StevenBlack\n127.0.0.1 localhost\n0.0.0.0 0.0.0.0\n0.0.0.0 ads.example.com tracker.example.net # comment\n0.0.0.0 sub.ads.example.com\n::1 ip6-localhost\n";
    const DOMAINS: &str = "# HaGeZi\nwww.000webhostapp.com\n*.wild.example.org\nnot a domain line\n1.2.3.4\nEXAMPLE.CO.UK.\n";
    const ADGUARD: &str = "! AdGuard\n||doubleclick.net^\n||ads.example.io^$important\n||path.example.com/ads^\n||*.cdn.example^\n@@||good.doubleclick.net^\n/regex/\n";

    #[test]
    fn parse_formats() {
        let (b, a) = parse(HOSTS);
        assert_eq!(b, vec!["ads.example.com", "tracker.example.net", "sub.ads.example.com"]);
        assert!(a.is_empty());
        let (b, _) = parse(DOMAINS);
        assert_eq!(b, vec!["www.000webhostapp.com", "wild.example.org", "example.co.uk"]);
        let (b, a) = parse(ADGUARD);
        assert_eq!(b, vec!["doubleclick.net", "ads.example.io"]);
        assert_eq!(a, vec!["good.doubleclick.net"]);
    }

    #[test]
    fn compile_and_check() {
        let dir = std::env::temp_dir().join(format!("apctl-ab-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("lists")).unwrap();
        let mk = |id: &str, kind| FilterList { id: id.into(), name: id.into(), url: "https://x".into(), kind, enabled: true, builtin: false, description: String::new() };
        std::fs::write(cache_path(&dir, "hosts"), HOSTS).unwrap();
        std::fs::write(cache_path(&dir, "ag"), ADGUARD).unwrap();
        std::fs::write(cache_path(&dir, "allow"), "tracker.example.net\nkeep.example.org\n").unwrap();
        let cfg = AdblockConfig {
            update_hours: 24,
            host: false,
            allow: vec!["ok.ads.example.com".into()],
            block: vec!["keep.example.org".into(), "extra.test".into(), "captive.apple.com".into(), "gstatic.com".into()],
            lists: vec![mk("hosts", ListKind::Block), mk("ag", ListKind::Block), mk("allow", ListKind::Allow)],
        };
        let c = compile(&cfg, &dir);
        let lines: Vec<&str> = c.text.lines().skip(1).collect();
        assert_eq!(
            lines,
            vec![
                "server=/ads.example.com/",
                "server=/ads.example.io/",
                "server=/doubleclick.net/",
                "server=/extra.test/",
                "server=/gstatic.com/",
                "server=/keep.example.org/",
                "server=/connectivitycheck.gstatic.com/#",
                "server=/good.doubleclick.net/#",
                "server=/ok.ads.example.com/#",
            ]
        );
        assert_eq!(c.domains, 6);
        let compiled = dir.join("blocklist.conf");
        assert!(write_compiled(&compiled, &c.text).unwrap());
        assert!(!write_compiled(&compiled, &c.text).unwrap());

        let r = check("x.sub.ads.example.com", &cfg, &dir, &compiled);
        assert!(r.blocked);
        assert_eq!(r.matched.as_deref(), Some("ads.example.com"));
        assert_eq!(r.sources, vec!["hosts".to_string()]);
        let r = check("good.doubleclick.net", &cfg, &dir, &compiled);
        assert!(!r.blocked);
        assert_eq!(r.allowed_by.as_deref(), Some("good.doubleclick.net"));
        let r = check("tracker.example.net", &cfg, &dir, &compiled);
        assert!(!r.blocked);
        assert_eq!(r.allowed_by.as_deref(), Some("tracker.example.net"));
        assert!(check("extra.test", &cfg, &dir, &compiled).sources.contains(&"custom".to_string()));
        let _ = std::fs::remove_dir_all(dir);
    }
}

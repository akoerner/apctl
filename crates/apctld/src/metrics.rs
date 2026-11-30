use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;

use apctl_common::{ClientCount, DomainCount, MetricPoint, MetricsReport, QueryEvent, QueryStatus};
use serde::{Deserialize, Serialize};

const MINUTES: usize = 24 * 60;
const HOURS: usize = 30 * 24;
const RECENT: usize = 1000;
const MAX_DOMAINS: usize = 20_000;
const TOP: usize = 25;

#[derive(Serialize, Deserialize, Default)]
pub struct Metrics {
    minutes: VecDeque<MetricPoint>,
    hours: VecDeque<MetricPoint>,
    blocked: HashMap<String, u64>,
    allowed: HashMap<String, u64>,
    clients: HashMap<String, (u64, u64)>,
    recent: VecDeque<QueryEvent>,
    since: u64,
    #[serde(skip)]
    pending: HashMap<(String, u64), (u64, String, String, String)>,
    /// Local DNS domain per source, so local names are not counted as blocked.
    #[serde(skip)]
    domains: HashMap<String, String>,
    /// Gateway addresses: queries from them are apctld's own health checks.
    #[serde(skip)]
    pub ignore: HashSet<String>,
    #[serde(skip)]
    pub dirty: bool,
}

fn is_local(domain: &str, local: Option<&String>) -> bool {
    !domain.contains('.')
        || domain.ends_with(".arpa")
        || local.is_some_and(|l| domain == l || domain.strip_suffix(l.as_str()).is_some_and(|p| p.ends_with('.')))
}

impl Metrics {
    pub fn load(path: &Path, now: u64) -> Self {
        let mut m: Metrics = std::fs::read_to_string(path).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
        if m.since == 0 {
            m.since = now;
        }
        m
    }

    pub fn save(&mut self, path: &Path) {
        if !self.dirty {
            return;
        }
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let tmp = path.with_extension("tmp");
        if std::fs::write(&tmp, serde_json::to_vec(self).unwrap_or_default()).is_ok() && std::fs::rename(&tmp, path).is_ok() {
            self.dirty = false;
        }
    }

    pub fn reset(&mut self, now: u64) {
        let (domains, ignore) = (std::mem::take(&mut self.domains), std::mem::take(&mut self.ignore));
        *self = Metrics { since: now, domains, ignore, dirty: true, ..Default::default() };
    }

    pub fn set_domain(&mut self, source: &str, domain: &str) {
        self.domains.insert(source.to_string(), domain.to_string());
    }

    /// Consumes one `log-queries=extra` line: "dnsmasq[pid]: <serial> <ip>/<port> <action> ...".
    pub fn ingest(&mut self, source: &str, line: &str, now: u64) {
        let body = line.split_once("]: ").map_or(line, |(_, b)| b);
        let mut it = body.split_whitespace();
        let (Some(serial), Some(_), Some(action)) = (it.next().and_then(|s| s.parse::<u64>().ok()), it.next(), it.next()) else {
            return;
        };
        let key = (source.to_string(), serial);
        if let Some(qtype) = action.strip_prefix("query[").and_then(|a| a.strip_suffix(']')) {
            let domain = it.next().unwrap_or("").to_ascii_lowercase();
            let client = match (it.next(), it.next()) {
                (Some("from"), Some(c)) => c.to_string(),
                _ => return,
            };
            if self.ignore.contains(&client) {
                return;
            }
            let client = if source == "host" { "this computer".to_string() } else { client };
            self.pending.insert(key, (now, client, domain, qtype.to_string()));
            if self.pending.len() > 5000 {
                self.pending.retain(|_, v| now.saturating_sub(v.0) < 30);
            }
            return;
        }
        let Some((t, client, domain, qtype)) = self.pending.remove(&key) else { return };
        let local = is_local(&domain, self.domains.get(source));
        let status = match action {
            "forwarded" | "reply" => QueryStatus::Forwarded,
            "cached" | "cached-stale" => QueryStatus::Cached,
            "config" if !local && (body.ends_with(" is NXDOMAIN") || body.contains(" is NODATA")) => QueryStatus::Blocked,
            _ => QueryStatus::Local,
        };
        self.record(QueryEvent { t, client, domain, qtype, status, source: source.to_string() });
    }

    fn bump(series: &mut VecDeque<MetricPoint>, t: u64, blocked: bool, cap: usize) {
        if series.back().is_none_or(|p| p.t < t) {
            series.push_back(MetricPoint { t, total: 0, blocked: 0 });
            while series.len() > cap {
                series.pop_front();
            }
        }
        if let Some(p) = series.iter_mut().rev().find(|p| p.t == t) {
            p.total += 1;
            p.blocked += u64::from(blocked);
        }
    }

    pub fn record(&mut self, e: QueryEvent) {
        let blocked = e.status == QueryStatus::Blocked;
        Self::bump(&mut self.minutes, e.t / 60 * 60, blocked, MINUTES);
        Self::bump(&mut self.hours, e.t / 3600 * 3600, blocked, HOURS);
        let map = match e.status {
            QueryStatus::Blocked => Some(&mut self.blocked),
            QueryStatus::Forwarded | QueryStatus::Cached => Some(&mut self.allowed),
            QueryStatus::Local => None,
        };
        if let Some(map) = map {
            *map.entry(e.domain.clone()).or_default() += 1;
            if map.len() > MAX_DOMAINS {
                map.retain(|_, c| *c > 1);
            }
        }
        let c = self.clients.entry(e.client.clone()).or_default();
        c.0 += 1;
        c.1 += u64::from(blocked);
        self.recent.push_back(e);
        while self.recent.len() > RECENT {
            self.recent.pop_front();
        }
        self.dirty = true;
    }

    pub fn report(&self, range: &str, now: u64, names: &HashMap<String, String>, blocklist_domains: usize) -> MetricsReport {
        let (step, n, hourly) = match range {
            "1h" => (60, 60, false),
            "7d" => (3600, 168, true),
            "30d" => (21600, 120, true),
            _ => (900, 96, false),
        };
        let end = now / step * step;
        let start = end.saturating_sub((n - 1) * step);
        let src = if hourly { &self.hours } else { &self.minutes };
        let mut series: Vec<MetricPoint> = (0..n).map(|i| MetricPoint { t: start + i * step, total: 0, blocked: 0 }).collect();
        for p in src.iter().filter(|p| p.t >= start && p.t < end + step) {
            let i = ((p.t - start) / step) as usize;
            series[i].total += p.total;
            series[i].blocked += p.blocked;
        }
        let top = |m: &HashMap<String, u64>| {
            let mut v: Vec<DomainCount> = m.iter().map(|(d, c)| DomainCount { domain: d.clone(), count: *c }).collect();
            v.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.domain.cmp(&b.domain)));
            v.truncate(TOP);
            v
        };
        let mut clients: Vec<ClientCount> = self
            .clients
            .iter()
            .map(|(ip, (t, b))| ClientCount { client: ip.clone(), name: names.get(ip).cloned(), total: *t, blocked: *b })
            .collect();
        clients.sort_by_key(|c| std::cmp::Reverse(c.total));
        clients.truncate(TOP);
        MetricsReport {
            range: range.to_string(),
            step_secs: step,
            total: series.iter().map(|p| p.total).sum(),
            blocked: series.iter().map(|p| p.blocked).sum(),
            series,
            since: self.since,
            top_blocked: top(&self.blocked),
            top_allowed: top(&self.allowed),
            clients,
            recent: self.recent.iter().rev().take(200).cloned().collect(),
            blocklist_domains,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Captured from dnsmasq 2.91 with log-queries=extra.
    const LOG: &str = "dnsmasq[147]: 1 10.77.0.23/33267 query[A] example.com from 10.77.0.23
dnsmasq[147]: 1 10.77.0.23/33267 forwarded example.com to 127.0.0.1#5400
dnsmasq[147]: 1 10.77.0.23/33267 reply example.com is 198.18.0.9
dnsmasq[147]: 3 10.77.0.23/56214 query[A] ads.test from 10.77.0.23
dnsmasq[147]: 3 10.77.0.23/56214 config ads.test is NXDOMAIN
dnsmasq[147]: 4 10.77.0.50/49675 query[AAAA] x.ads.test from 10.77.0.50
dnsmasq[147]: 4 10.77.0.50/49675 config x.ads.test is NODATA-IPv6
dnsmasq[147]: 5 10.77.0.23/33571 query[A] gateway.lan from 10.77.0.23
dnsmasq[147]: 5 10.77.0.23/33571 config gateway.lan is 10.77.0.1
dnsmasq[147]: 6 10.77.0.23/55847 query[A] unknown.lan from 10.77.0.23
dnsmasq[147]: 6 10.77.0.23/55847 config unknown.lan is NXDOMAIN
dnsmasq[147]: 7 10.77.0.23/57741 query[A] phone.lan from 10.77.0.23
dnsmasq[147]: 7 10.77.0.23/57741 /run/apctl/x/names.hosts phone.lan is 10.77.0.99
dnsmasq[147]: 8 10.77.0.23/42234 query[A] example.com from 10.77.0.23
dnsmasq[147]: 8 10.77.0.23/42234 cached example.com is 198.18.0.9
dnsmasq[147]: 9 10.77.0.1/1111 query[A] connectivitycheck.gstatic.com from 10.77.0.1
dnsmasq[147]: 9 10.77.0.1/1111 forwarded connectivitycheck.gstatic.com to 1.1.1.1
dnsmasq-dhcp[147]: DHCPACK(apctl0) 10.77.0.23 aa:bb:cc:dd:ee:ff phone";

    #[test]
    fn ingest_and_report() {
        let mut m = Metrics::load(Path::new("/nonexistent"), 1_000_000);
        m.set_domain("home", "lan");
        m.ignore.insert("10.77.0.1".into());
        for (i, l) in LOG.lines().enumerate() {
            m.ingest("home", l, 1_000_000 + i as u64);
        }
        let statuses: Vec<(String, QueryStatus)> = m.recent.iter().map(|e| (e.domain.clone(), e.status)).collect();
        assert_eq!(
            statuses,
            vec![
                ("example.com".into(), QueryStatus::Forwarded),
                ("ads.test".into(), QueryStatus::Blocked),
                ("x.ads.test".into(), QueryStatus::Blocked),
                ("gateway.lan".into(), QueryStatus::Local),
                ("unknown.lan".into(), QueryStatus::Local),
                ("phone.lan".into(), QueryStatus::Local),
                ("example.com".into(), QueryStatus::Cached),
            ]
        );
        let names = HashMap::from([("10.77.0.23".to_string(), "phone".to_string())]);
        let r = m.report("1h", 1_000_100, &names, 42);
        assert_eq!((r.total, r.blocked), (7, 2));
        assert_eq!(r.series.len(), 60);
        assert_eq!(r.series.iter().map(|p| p.total).sum::<u64>(), 7);
        assert_eq!(r.top_blocked.len(), 2);
        assert_eq!(r.top_allowed[0], DomainCount { domain: "example.com".into(), count: 2 });
        assert_eq!(r.clients[0].name.as_deref(), Some("phone"));
        assert_eq!(r.clients[0].total, 6);
        assert_eq!(r.recent[0].status, QueryStatus::Cached);

        let path = std::env::temp_dir().join(format!("apctl-metrics-{}.json", std::process::id()));
        m.save(&path);
        let back = Metrics::load(&path, 0);
        assert_eq!(back.report("24h", 1_000_100, &names, 0).total, 7);
        let _ = std::fs::remove_file(path);
        m.reset(2_000_000);
        assert_eq!(m.report("30d", 2_000_000, &names, 0).total, 0);
    }
}

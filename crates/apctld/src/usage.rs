//! Data through each hotspot, per device, in hourly buckets kept for 31 days.
//!
//! Byte counts come from hostapd's station counters (`iw station dump`), which work for
//! routed and bridged hotspots alike. Counters restart when a device reconnects, so only
//! growth since the last reading is added.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

pub use apctl_common::local_midnight;
use apctl_common::{DeviceUsage, HotspotUsage, UsagePoint, UsageReport};
use serde::{Deserialize, Serialize};

const HOUR: u64 = 3600;
const KEEP: u64 = 31 * 86400;

#[derive(Serialize, Deserialize, Default)]
struct HotspotData {
    /// Hour start -> MAC -> (down, up).
    hours: BTreeMap<u64, BTreeMap<String, (u64, u64)>>,
    names: BTreeMap<String, String>,
    /// MACs that have joined before, for "new device" notices.
    known: BTreeSet<String>,
}

#[derive(Serialize, Deserialize, Default)]
pub struct Usage {
    hotspots: BTreeMap<String, HotspotData>,
    #[serde(skip)]
    last: HashMap<(String, String), (u64, u64)>,
    #[serde(skip)]
    pub dirty: bool,
}

impl Usage {
    pub fn load(path: &Path) -> Self {
        std::fs::read_to_string(path).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
    }

    pub fn save(&mut self, path: &Path) {
        if !self.dirty {
            return;
        }
        match serde_json::to_string(self) {
            Ok(s) => {
                let tmp = path.with_extension("tmp");
                if std::fs::write(&tmp, s).and_then(|()| std::fs::rename(&tmp, path)).is_ok() {
                    self.dirty = false;
                }
            }
            Err(e) => log::warn!("saving data usage: {e}"),
        }
    }

    /// Records a station's counters (bytes to and from the device since it associated).
    pub fn observe(&mut self, hotspot: &str, mac: &str, down_total: u64, up_total: u64, now: u64) {
        let key = (hotspot.to_string(), mac.to_string());
        let (down, up) = match self.last.insert(key, (down_total, up_total)) {
            // A smaller counter means the device reconnected and counting started over.
            Some((d, u)) if down_total >= d && up_total >= u => (down_total - d, up_total - u),
            Some(_) => (down_total, up_total),
            // First reading this run: the traffic before it was counted by the previous run
            // or happened while we were not looking; start from here.
            None => (0, 0),
        };
        if down == 0 && up == 0 {
            return;
        }
        let h = self.hotspots.entry(hotspot.to_string()).or_default();
        let e = h.hours.entry(now - now % HOUR).or_default().entry(mac.to_string()).or_default();
        e.0 += down;
        e.1 += up;
        self.dirty = true;
    }

    /// Forgets the counter baseline of devices that left, so a rejoin starts from zero.
    pub fn forget_absent(&mut self, hotspot: &str, present: &[String]) {
        self.last.retain(|(h, m), _| h != hotspot || present.contains(m));
    }

    pub fn set_name(&mut self, hotspot: &str, mac: &str, name: &str) {
        let h = self.hotspots.entry(hotspot.to_string()).or_default();
        if h.names.get(mac).map(String::as_str) != Some(name) {
            h.names.insert(mac.to_string(), name.to_string());
            self.dirty = true;
        }
    }

    pub fn name(&self, hotspot: &str, mac: &str) -> Option<String> {
        self.hotspots.get(hotspot)?.names.get(mac).cloned()
    }

    /// True the first time a MAC is seen on a hotspot.
    pub fn first_join(&mut self, hotspot: &str, mac: &str) -> bool {
        let fresh = self.hotspots.entry(hotspot.to_string()).or_default().known.insert(mac.to_string());
        self.dirty |= fresh;
        fresh
    }

    #[cfg(test)]
    pub fn is_known(&self, hotspot: &str, mac: &str) -> bool {
        self.hotspots.get(hotspot).is_some_and(|h| h.known.contains(mac))
    }

    pub fn total_since(&self, hotspot: &str, since: u64) -> (u64, u64) {
        let Some(h) = self.hotspots.get(hotspot) else { return (0, 0) };
        h.hours.range(since - since % HOUR..).flat_map(|(_, m)| m.values()).fold((0, 0), |a, v| (a.0 + v.0, a.1 + v.1))
    }

    pub fn prune(&mut self, now: u64) {
        let cutoff = now.saturating_sub(KEEP);
        for h in self.hotspots.values_mut() {
            let before = h.hours.len();
            h.hours.retain(|t, _| *t >= cutoff);
            self.dirty |= h.hours.len() != before;
        }
    }

    pub fn reset(&mut self) {
        for h in self.hotspots.values_mut() {
            h.hours.clear();
        }
        self.dirty = true;
    }

    /// Hotspots in `profiles` order first, then any others that still have data.
    pub fn report(&self, range: &str, now: u64, profiles: &[String]) -> UsageReport {
        let (n, step, start) = match range {
            "7d" => {
                let step = 6 * HOUR;
                let end = now - now % step;
                (28u64, step, end - 27 * step)
            }
            "30d" => {
                let today = local_midnight(now);
                (30, 86400, today - 29 * 86400)
            }
            _ => {
                let end = now - now % HOUR;
                (24, HOUR, end - 23 * HOUR)
            }
        };
        let mut order: Vec<String> = profiles.to_vec();
        order.extend(self.hotspots.keys().filter(|k| !profiles.contains(k)).cloned());
        let hotspots = order
            .into_iter()
            .filter_map(|name| {
                let h = self.hotspots.get(&name)?;
                let mut series: Vec<UsagePoint> = (0..n).map(|i| UsagePoint { t: start + i * step, down: 0, up: 0 }).collect();
                let mut devices: BTreeMap<&str, (u64, u64)> = BTreeMap::new();
                for (t, macs) in h.hours.range(start..) {
                    let i = ((t - start) / step) as usize;
                    for (mac, (d, u)) in macs {
                        if let Some(p) = series.get_mut(i) {
                            p.down += d;
                            p.up += u;
                        }
                        let e = devices.entry(mac).or_default();
                        e.0 += d;
                        e.1 += u;
                    }
                }
                let mut devices: Vec<DeviceUsage> = devices
                    .into_iter()
                    .map(|(mac, (down, up))| DeviceUsage { mac: mac.to_string(), name: h.names.get(mac).cloned(), down, up })
                    .collect();
                devices.sort_by_key(|d| std::cmp::Reverse(d.down + d.up));
                let (down, up) = series.iter().fold((0, 0), |a, p| (a.0 + p.down, a.1 + p.up));
                Some(HotspotUsage { profile: name, down, up, series, devices })
            })
            .collect();
        UsageReport { range: range.into(), step_secs: step, hotspots }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_growth_and_reconnects() {
        let mut u = Usage::default();
        let t = 1_700_000_000 - 1_700_000_000 % HOUR;
        u.observe("home", "aa", 1000, 100, t);
        assert_eq!(u.total_since("home", t), (0, 0), "first reading is the baseline");
        u.observe("home", "aa", 5000, 300, t + 10);
        assert_eq!(u.total_since("home", t), (4000, 200));
        u.observe("home", "aa", 700, 50, t + 20);
        assert_eq!(u.total_since("home", t), (4700, 250), "counter restarted after a reconnect");
        u.observe("home", "bb", 0, 0, t + HOUR);
        u.observe("home", "bb", 2000, 1000, t + HOUR + 5);

        let r = u.report("24h", t + HOUR + 10, &["home".into()]);
        assert_eq!(r.hotspots.len(), 1);
        let h = &r.hotspots[0];
        assert_eq!((h.down, h.up), (6700, 1250));
        assert_eq!(h.series.len(), 24);
        assert_eq!((h.series[22].down, h.series[23].down), (4700, 2000));
        assert_eq!(h.devices[0].mac, "aa");

        assert!(u.first_join("home", "aa"));
        assert!(!u.first_join("home", "aa"));
        u.prune(t + 40 * 86400);
        assert_eq!(u.total_since("home", 0), (0, 0));
        assert!(u.is_known("home", "aa"), "known devices outlive their usage data");
    }
}

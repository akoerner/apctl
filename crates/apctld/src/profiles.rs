use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

use anyhow::{Context, Result};
use apctl_common::Profile;
use ipnet::Ipv4Net;

pub struct Store {
    dir: PathBuf,
}

impl Store {
    pub fn new(dir: PathBuf) -> Self {
        Store { dir }
    }

    pub fn load_all(&self) -> BTreeMap<String, Profile> {
        let mut map = BTreeMap::new();
        let Ok(rd) = std::fs::read_dir(&self.dir) else { return map };
        for entry in rd.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("toml") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()).map(String::from) else { continue };
            let parsed = std::fs::read_to_string(&path)
                .map_err(anyhow::Error::from)
                .and_then(|s| toml::from_str::<Profile>(&s).map_err(anyhow::Error::from));
            match parsed {
                Ok(mut p) => {
                    p.name = stem.clone();
                    if let Err(e) = p.validate() {
                        log::warn!("profile {}: {e}", path.display());
                        continue;
                    }
                    map.insert(stem, p);
                }
                Err(e) => log::warn!("profile {}: {e:#}", path.display()),
            }
        }
        map
    }

    pub fn save(&self, p: &Profile) -> Result<()> {
        std::fs::create_dir_all(&self.dir).with_context(|| format!("creating {}", self.dir.display()))?;
        let path = self.dir.join(format!("{}.toml", p.name));
        let tmp = self.dir.join(format!(".{}.toml.tmp", p.name));
        let body = toml::to_string_pretty(p)?;
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
        f.write_all(body.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, &path).with_context(|| format!("writing {}", path.display()))?;
        Ok(())
    }

    pub fn delete(&self, name: &str) -> Result<()> {
        let path = self.dir.join(format!("{name}.toml"));
        match std::fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e).with_context(|| format!("removing {}", path.display())),
            _ => Ok(()),
        }
    }
}

pub fn overlaps(a: &Ipv4Net, b: &Ipv4Net) -> bool {
    a.trunc().contains(&b.network()) || b.trunc().contains(&a.network())
}

pub fn allocate_address(taken: &[Ipv4Net]) -> Option<Ipv4Net> {
    (0..=255u8)
        .map(|n| Ipv4Net::new(std::net::Ipv4Addr::new(10, 77, n, 1), 24).expect("valid prefix"))
        .find(|c| !taken.iter().any(|t| overlaps(c, t)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_roundtrip() {
        let dir = std::env::temp_dir().join(format!("apctl-test-{}", std::process::id()));
        let store = Store::new(dir.clone());
        let mut p = Profile::new("home", "Home AP", "password1");
        p.address = Some("10.77.4.1/24".parse().unwrap());
        store.save(&p).unwrap();
        let all = store.load_all();
        assert_eq!(all.get("home"), Some(&p));
        store.delete("home").unwrap();
        assert!(store.load_all().is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn allocation_skips_taken() {
        let taken: Vec<Ipv4Net> = vec!["10.77.0.1/24".parse().unwrap(), "10.77.1.0/24".parse().unwrap()];
        assert_eq!(allocate_address(&taken), Some("10.77.2.1/24".parse().unwrap()));
        let all: Vec<Ipv4Net> = vec!["10.0.0.0/8".parse().unwrap()];
        assert_eq!(allocate_address(&all), None);
    }
}

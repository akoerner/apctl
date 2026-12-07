mod adblock;
mod bcast_relay;
mod conf;
mod daemon;
mod host_dns;
mod mdns;
mod metrics;
mod dbus;
mod nft;
mod proc;
mod profiles;
mod reflect;
mod sleep;
mod sys;
mod usage;
mod vpn;

use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use apctl_common::Status;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::{mpsc, watch, Mutex, Notify};

use daemon::{Daemon, Paths};

const TICK: Duration = Duration::from_secs(2);

/// Wakes the reconcile loop on wireless events (connect, disconnect, channel switch).
async fn watch_iw_events(kick: Arc<Notify>) {
    loop {
        let child = sys::command("iw").arg("event").stdout(Stdio::piped()).stderr(Stdio::null()).spawn();
        match child {
            Ok(mut c) => {
                let mut lines = BufReader::new(c.stdout.take().expect("piped")).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let l = line.to_ascii_lowercase();
                    if ["connected", "disconnected", "ch_switch", "deauth", "new station", "del station", "auth"]
                        .iter()
                        .any(|k| l.contains(k))
                    {
                        log::debug!("iw event: {line}");
                        kick.notify_one();
                    }
                }
                let _ = c.wait().await;
            }
            Err(e) => log::warn!("cannot run iw event: {e}"),
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

/// Serializes blocklist updates; requests arriving during a run are merged into one follow-up.
async fn adblock_updates(daemon: Arc<Mutex<Daemon>>, mut rx: mpsc::UnboundedReceiver<bool>) {
    while let Some(mut force) = rx.recv().await {
        while let Ok(f) = rx.try_recv() {
            force |= f;
        }
        let (cfg, dir, todo) = {
            let mut d = daemon.lock().await;
            d.adblock.updating = true;
            d.publish();
            let todo: Vec<_> = d.adblock.config.lists.iter().filter(|l| l.enabled && d.adblock.needs_download(l, force)).cloned().collect();
            (d.adblock.config.clone(), d.adblock.dir(), todo)
        };
        let mut results = Vec::new();
        for l in &todo {
            log::info!("adblock: downloading {} ({})", l.name, l.url);
            let r = adblock::download(l, &dir).await;
            if let Err(e) = &r {
                log::warn!("adblock: {}: {e:#}", l.name);
            }
            results.push((l.id.clone(), r));
        }
        let compile_cfg = cfg.clone();
        let compile_dir = dir.clone();
        let compiled = tokio::task::spawn_blocking(move || adblock::compile(&compile_cfg, &compile_dir)).await;

        let mut d = daemon.lock().await;
        let failed: Vec<String> = results
            .iter()
            .filter_map(|(id, r)| r.as_ref().err().map(|e| format!("{}: {e:#}", cfg.lists.iter().find(|l| &l.id == id).map_or(id.as_str(), |l| l.name.as_str()))))
            .collect();
        if !failed.is_empty() {
            d.emit_global(apctl_common::EventKind::BlocklistFailed, "Block list update failed", failed.join("\n"));
        }
        for (id, r) in results {
            let idx = match d.adblock.states.iter().position(|s| s.id == id) {
                Some(i) => i,
                None => {
                    d.adblock.states.push(apctl_common::ListState { id: id.clone(), ..Default::default() });
                    d.adblock.states.len() - 1
                }
            };
            let st = &mut d.adblock.states[idx];
            match r {
                Ok(n) => {
                    st.domains = n;
                    st.updated = Some(adblock::now());
                    st.error = None;
                }
                Err(e) => st.error = Some(format!("{e:#}")),
            }
        }
        let mut changed = false;
        if let Ok(c) = compiled {
            for (id, n) in &c.counts {
                if let Some(st) = d.adblock.states.iter_mut().find(|s| &s.id == id) {
                    st.domains = *n;
                }
            }
            match adblock::write_compiled(&d.adblock.compiled_path(), &c.text) {
                Ok(ch) => {
                    changed = ch;
                    d.adblock.domains = c.domains;
                    log::info!("adblock: {} domains blocked{}", c.domains, if ch { " (updated)" } else { "" });
                }
                Err(e) => log::error!("adblock: writing blocklist: {e:#}"),
            }
        }
        d.adblock.save_states();
        d.adblock.updating = false;
        d.adblock_compiled(changed).await;
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut log = env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"));
    if std::env::var_os("JOURNAL_STREAM").is_some() {
        log.format_timestamp(None);
    }
    log.init();

    if unsafe { libc::geteuid() } != 0 {
        anyhow::bail!("apctld must run as root");
    }

    let (tx, rx) = watch::channel(Status::default());
    let (update_tx, update_rx) = mpsc::unbounded_channel();
    let (query_tx, mut query_rx) = mpsc::unbounded_channel::<(String, String)>();
    let (event_tx, event_rx) = mpsc::unbounded_channel();
    let mut d = Daemon::new(Paths::from_env(), tx, update_tx, query_tx, event_tx).await;
    let metrics = d.metrics.clone();
    tokio::spawn(async move {
        while let Some((source, line)) = query_rx.recv().await {
            metrics.lock().expect("metrics").ingest(&source, &line, adblock::now());
        }
    });
    d.cleanup_stale().await;
    d.reconcile_all().await;
    let daemon = Arc::new(Mutex::new(d));
    let kick = Arc::new(Notify::new());

    let conn = dbus::serve(daemon.clone(), rx, kick.clone(), event_rx).await?;
    log::info!("apctld ready on the system bus as {}", apctl_common::BUS_NAME);

    tokio::spawn(watch_iw_events(kick.clone()));
    tokio::spawn(sleep::watch(conn.clone(), daemon.clone(), kick.clone()));
    tokio::spawn(adblock_updates(daemon.clone(), update_rx));
    let loop_daemon = daemon.clone();
    let loop_kick = kick.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = tokio::time::sleep(TICK) => {}
                _ = loop_kick.notified() => tokio::time::sleep(Duration::from_millis(300)).await,
            }
            loop_daemon.lock().await.reconcile_all().await;
        }
    });

    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;
    tokio::select! {
        _ = term.recv() => {}
        _ = int.recv() => {}
    }
    log::info!("shutting down");
    daemon.lock().await.shutdown().await;
    Ok(())
}

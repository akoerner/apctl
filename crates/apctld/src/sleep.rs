use std::sync::Arc;

use futures_util::StreamExt;
use tokio::sync::{Mutex, Notify};
use zbus::zvariant::OwnedFd;

use crate::daemon::Daemon;

#[zbus::proxy(
    interface = "org.freedesktop.login1.Manager",
    default_service = "org.freedesktop.login1",
    default_path = "/org/freedesktop/login1"
)]
trait Login1 {
    fn inhibit(&self, what: &str, who: &str, why: &str, mode: &str) -> zbus::Result<OwnedFd>;

    #[zbus(signal)]
    fn prepare_for_sleep(&self, start: bool) -> zbus::Result<()>;
}

/// A delay lock makes logind wait (up to InhibitDelayMaxSec) until the hotspots are down.
async fn delay_lock(login: &Login1Proxy<'_>) -> Option<OwnedFd> {
    match login.inhibit("sleep", "apctl", "Stopping Wi-Fi hotspots", "delay").await {
        Ok(fd) => Some(fd),
        Err(e) => {
            log::warn!("cannot take a sleep delay lock: {e}");
            None
        }
    }
}

/// Stops hotspots before suspend and holds them back after resume until Wi-Fi is reconnected.
pub async fn watch(conn: zbus::Connection, daemon: Arc<Mutex<Daemon>>, kick: Arc<Notify>) {
    let login = match Login1Proxy::new(&conn).await {
        Ok(p) => p,
        Err(e) => return log::warn!("systemd-logind not available, sleep handling off: {e}"),
    };
    let mut signals = match login.receive_prepare_for_sleep().await {
        Ok(s) => s,
        Err(e) => return log::warn!("cannot watch for sleep: {e}"),
    };
    let mut lock = delay_lock(&login).await;
    while let Some(sig) = signals.next().await {
        let Ok(args) = sig.args() else { continue };
        if args.start {
            log::info!("going to sleep, stopping hotspots");
            daemon.lock().await.suspend().await;
            lock = None;
        } else {
            log::info!("resumed, hotspots wait for Wi-Fi to reconnect");
            daemon.lock().await.resume().await;
            if lock.is_none() {
                lock = delay_lock(&login).await;
            }
            kick.notify_one();
        }
    }
}

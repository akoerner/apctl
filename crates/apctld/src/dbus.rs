use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;

use apctl_common::{
    AdblockConfig, AdblockStatus, DeviceRule, Event, Interfaces, ListState, Profile, RouteMode, Status, BUS_NAME, OBJECT_PATH,
    POLKIT_ACTION,
};
use tokio::sync::{mpsc, watch, Mutex, Notify};
use zbus::message::Header;
use zbus::names::BusName;
use zbus::object_server::SignalEmitter;
use zbus::zvariant::Value;
use zbus::{fdo, interface, Connection};

use crate::daemon::Daemon;
use crate::sys;

pub struct Api {
    daemon: Arc<Mutex<Daemon>>,
    rt: tokio::runtime::Handle,
    status: watch::Receiver<Status>,
    kick: Arc<Notify>,
}

fn failed(e: anyhow::Error) -> fdo::Error {
    fdo::Error::Failed(format!("{e:#}"))
}

impl Api {
    /// zbus dispatches on its own executor; process and timer work needs tokio.
    async fn on_rt<T: Send + 'static>(&self, f: impl Future<Output = T> + Send + 'static) -> fdo::Result<T> {
        self.rt.spawn(f).await.map_err(|e| fdo::Error::Failed(format!("internal error: {e}")))
    }
}

async fn authorize(conn: &Connection, hdr: &Header<'_>) -> fdo::Result<()> {
    let sender = hdr.sender().ok_or_else(|| fdo::Error::AccessDenied("no sender".into()))?.to_owned();
    let dbus = fdo::DBusProxy::new(conn).await?;
    let uid = dbus.get_connection_unix_user(BusName::Unique(sender.as_ref())).await?;
    if uid == 0 {
        return Ok(());
    }
    let mut subject_details: HashMap<&str, Value<'_>> = HashMap::new();
    subject_details.insert("name", Value::from(sender.as_str()));
    let subject = ("system-bus-name", subject_details);
    let details: HashMap<&str, &str> = HashMap::new();
    let reply = conn
        .call_method(
            Some("org.freedesktop.PolicyKit1"),
            "/org/freedesktop/PolicyKit1/Authority",
            Some("org.freedesktop.PolicyKit1.Authority"),
            "CheckAuthorization",
            &(subject, POLKIT_ACTION, details, 1u32, ""),
        )
        .await
        .map_err(|e| match e {
            zbus::Error::MethodError(n, _, _) if n.as_str() == "org.freedesktop.DBus.Error.ServiceUnknown" => {
                fdo::Error::AccessDenied("polkit is not running; run as root or install polkit".into())
            }
            e => fdo::Error::AccessDenied(format!("polkit check failed: {e}")),
        })?;
    let (authorized, challenge, _): (bool, bool, HashMap<String, String>) = reply.body().deserialize()?;
    if authorized {
        Ok(())
    } else if challenge {
        Err(fdo::Error::AccessDenied("authentication required but no polkit agent answered".into()))
    } else {
        Err(fdo::Error::AccessDenied("not authorized to manage hotspots".into()))
    }
}

#[interface(name = "org.apctl.Daemon1")]
impl Api {
    async fn status(&self) -> String {
        serde_json::to_string(&*self.status.borrow()).unwrap_or_default()
    }

    async fn start(&self, #[zbus(header)] hdr: Header<'_>, #[zbus(connection)] conn: &Connection, profile: String) -> fdo::Result<()> {
        authorize(conn, &hdr).await?;
        let d = self.daemon.clone();
        self.on_rt(async move { d.lock().await.start(&profile).await }).await?.map_err(failed)?;
        self.kick.notify_one();
        Ok(())
    }

    async fn stop(&self, #[zbus(header)] hdr: Header<'_>, #[zbus(connection)] conn: &Connection, profile: String) -> fdo::Result<()> {
        authorize(conn, &hdr).await?;
        let d = self.daemon.clone();
        self.on_rt(async move { d.lock().await.stop(&profile).await }).await
    }

    async fn stop_all(&self, #[zbus(header)] hdr: Header<'_>, #[zbus(connection)] conn: &Connection) -> fdo::Result<()> {
        authorize(conn, &hdr).await?;
        let d = self.daemon.clone();
        self.on_rt(async move { d.lock().await.stop_all().await }).await
    }

    async fn set_route(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        profile: String,
        mode: String,
    ) -> fdo::Result<()> {
        let mode: RouteMode = mode.parse().map_err(fdo::Error::InvalidArgs)?;
        authorize(conn, &hdr).await?;
        let d = self.daemon.clone();
        self.on_rt(async move { d.lock().await.set_route(&profile, mode).await }).await?.map_err(failed)
    }

    async fn set_host_internet(&self, #[zbus(header)] hdr: Header<'_>, #[zbus(connection)] conn: &Connection, enabled: bool) -> fdo::Result<()> {
        authorize(conn, &hdr).await?;
        let d = self.daemon.clone();
        self.on_rt(async move { d.lock().await.set_host_internet(enabled).await }).await
    }

    /// Includes the passphrase, so it needs the same authorization as changes.
    async fn get_profile(&self, #[zbus(header)] hdr: Header<'_>, #[zbus(connection)] conn: &Connection, name: String) -> fdo::Result<String> {
        authorize(conn, &hdr).await?;
        let d = self.daemon.lock().await;
        let p = d.profiles.get(&name).ok_or_else(|| fdo::Error::Failed(format!("no profile named '{name}'")))?;
        Ok(serde_json::to_string(p).unwrap_or_default())
    }

    async fn save_profile(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        profile_json: String,
    ) -> fdo::Result<String> {
        let p: Profile = serde_json::from_str(&profile_json).map_err(|e| fdo::Error::InvalidArgs(e.to_string()))?;
        p.validate().or_else(|e| if p.address.is_none() && e.contains("address") { Ok(()) } else { Err(e) }).map_err(fdo::Error::InvalidArgs)?;
        authorize(conn, &hdr).await?;
        let d = self.daemon.clone();
        let saved = self.on_rt(async move { d.lock().await.save_profile(p).await }).await?.map_err(failed)?;
        self.kick.notify_one();
        Ok(serde_json::to_string(&saved).unwrap_or_default())
    }

    async fn delete_profile(&self, #[zbus(header)] hdr: Header<'_>, #[zbus(connection)] conn: &Connection, name: String) -> fdo::Result<()> {
        authorize(conn, &hdr).await?;
        let d = self.daemon.clone();
        self.on_rt(async move {
            let mut d = d.lock().await;
            let r = d.delete_profile(&name).await;
            d.publish();
            r
        })
        .await?
        .map_err(failed)
    }

    async fn interfaces(&self) -> fdo::Result<String> {
        let ifs = self
            .on_rt(async {
                let mut wifi = Vec::new();
                for i in sys::wifi_ifaces() {
                    wifi.push(sys::wifi_info(&i).await);
                }
                let tunnels = crate::vpn::Scanner::default().scan(&crate::daemon::is_our_table).await;
                Interfaces {
                    wifi,
                    vpn: tunnels.iter().map(|t| t.name.clone()).collect(),
                    vpns: tunnels.iter().map(crate::vpn::Tunnel::info).collect(),
                    bridges: sys::bridges(),
                    wired: sys::wired_ifaces(),
                }
            })
            .await?;
        Ok(serde_json::to_string(&ifs).unwrap_or_default())
    }

    async fn set_profile_adblock(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        name: String,
        enabled: bool,
    ) -> fdo::Result<()> {
        authorize(conn, &hdr).await?;
        let d = self.daemon.clone();
        self.on_rt(async move { d.lock().await.set_profile_adblock(&name, enabled).await }).await?.map_err(failed)
    }

    async fn get_adblock(&self) -> String {
        let d = self.daemon.lock().await;
        let a = &d.adblock;
        let st = AdblockStatus {
            config: a.config.clone(),
            lists: a.config.lists.iter().map(|l| a.state(&l.id).cloned().unwrap_or(ListState { id: l.id.clone(), ..Default::default() })).collect(),
            summary: a.summary(),
        };
        serde_json::to_string(&st).unwrap_or_default()
    }

    async fn set_adblock_config(&self, #[zbus(header)] hdr: Header<'_>, #[zbus(connection)] conn: &Connection, config_json: String) -> fdo::Result<()> {
        let cfg: AdblockConfig = serde_json::from_str(&config_json).map_err(|e| fdo::Error::InvalidArgs(e.to_string()))?;
        cfg.validate().map_err(fdo::Error::InvalidArgs)?;
        authorize(conn, &hdr).await?;
        self.daemon.lock().await.set_adblock_config(cfg).map_err(failed)
    }

    async fn update_blocklists(&self, #[zbus(header)] hdr: Header<'_>, #[zbus(connection)] conn: &Connection) -> fdo::Result<()> {
        authorize(conn, &hdr).await?;
        self.daemon.lock().await.request_adblock_update(true);
        Ok(())
    }

    async fn check_domain(&self, domain: String) -> fdo::Result<String> {
        let (cfg, dir, compiled) = {
            let d = self.daemon.lock().await;
            (d.adblock.config.clone(), d.adblock.dir(), d.adblock.compiled_path())
        };
        let r = self
            .on_rt(async move { tokio::task::spawn_blocking(move || crate::adblock::check(&domain, &cfg, &dir, &compiled)).await })
            .await?
            .map_err(|e| fdo::Error::Failed(e.to_string()))?;
        Ok(serde_json::to_string(&r).unwrap_or_default())
    }

    async fn get_metrics(&self, range: String) -> String {
        let d = self.daemon.lock().await;
        serde_json::to_string(&d.metrics_report(&range)).unwrap_or_default()
    }

    async fn reset_metrics(&self, #[zbus(header)] hdr: Header<'_>, #[zbus(connection)] conn: &Connection) -> fdo::Result<()> {
        authorize(conn, &hdr).await?;
        self.daemon.lock().await.reset_metrics();
        Ok(())
    }

    async fn set_host_adblock(&self, #[zbus(header)] hdr: Header<'_>, #[zbus(connection)] conn: &Connection, enabled: bool) -> fdo::Result<()> {
        authorize(conn, &hdr).await?;
        let d = self.daemon.clone();
        self.on_rt(async move { d.lock().await.set_host_adblock(enabled).await }).await?.map_err(failed)
    }

    async fn wps_push_button(&self, #[zbus(header)] hdr: Header<'_>, #[zbus(connection)] conn: &Connection, profile: String) -> fdo::Result<()> {
        authorize(conn, &hdr).await?;
        let d = self.daemon.clone();
        self.on_rt(async move { d.lock().await.wps(&profile, "WPS_PBC").await }).await?.map_err(failed)
    }

    async fn wps_pin(&self, #[zbus(header)] hdr: Header<'_>, #[zbus(connection)] conn: &Connection, profile: String, pin: String) -> fdo::Result<()> {
        let pin: String = pin.chars().filter(|c| !matches!(c, ' ' | '-')).collect();
        if !(pin.len() == 4 || pin.len() == 8) || !pin.chars().all(|c| c.is_ascii_digit()) {
            return Err(fdo::Error::InvalidArgs("the WPS PIN shown on the device has 4 or 8 digits".into()));
        }
        authorize(conn, &hdr).await?;
        let d = self.daemon.clone();
        self.on_rt(async move { d.lock().await.wps(&profile, &format!("WPS_PIN any {pin} 120")).await }).await?.map_err(failed)
    }

    async fn wps_cancel(&self, #[zbus(header)] hdr: Header<'_>, #[zbus(connection)] conn: &Connection, profile: String) -> fdo::Result<()> {
        authorize(conn, &hdr).await?;
        let d = self.daemon.clone();
        self.on_rt(async move { d.lock().await.wps(&profile, "WPS_CANCEL").await }).await?.map_err(failed)
    }

    async fn set_device(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        profile: String,
        rule_json: String,
    ) -> fdo::Result<()> {
        let rule: DeviceRule = serde_json::from_str(&rule_json).map_err(|e| fdo::Error::InvalidArgs(e.to_string()))?;
        authorize(conn, &hdr).await?;
        let d = self.daemon.clone();
        self.on_rt(async move { d.lock().await.set_device(&profile, rule).await }).await?.map_err(failed)?;
        self.kick.notify_one();
        Ok(())
    }

    async fn set_mac_access(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        profile: String,
        mac: String,
        list: String,
    ) -> fdo::Result<()> {
        authorize(conn, &hdr).await?;
        let d = self.daemon.clone();
        self.on_rt(async move { d.lock().await.set_mac_access(&profile, &mac, &list).await }).await?.map_err(failed)?;
        self.kick.notify_one();
        Ok(())
    }

    async fn get_usage(&self, range: String) -> String {
        let d = self.daemon.lock().await;
        serde_json::to_string(&d.usage_report(&range)).unwrap_or_default()
    }

    async fn reset_usage(&self, #[zbus(header)] hdr: Header<'_>, #[zbus(connection)] conn: &Connection) -> fdo::Result<()> {
        authorize(conn, &hdr).await?;
        self.daemon.lock().await.reset_usage();
        Ok(())
    }

    #[zbus(signal)]
    async fn status_changed(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn hotspot_event(emitter: &SignalEmitter<'_>, event_json: &str) -> zbus::Result<()>;
}

pub async fn serve(
    daemon: Arc<Mutex<Daemon>>,
    status: watch::Receiver<Status>,
    kick: Arc<Notify>,
    mut events: mpsc::UnboundedReceiver<Event>,
) -> anyhow::Result<Connection> {
    let api = Api { daemon, rt: tokio::runtime::Handle::current(), status: status.clone(), kick };
    let conn = zbus::connection::Builder::system()?.name(BUS_NAME)?.serve_at(OBJECT_PATH, api)?.build().await?;
    let iface = conn.object_server().interface::<_, Api>(OBJECT_PATH).await?;
    let ev_iface = iface.clone();
    tokio::spawn(async move {
        while let Some(e) = events.recv().await {
            log::info!("event: {} {}", e.title, e.body);
            let json = serde_json::to_string(&e).unwrap_or_default();
            if let Err(err) = Api::hotspot_event(ev_iface.signal_emitter(), &json).await {
                log::debug!("emitting HotspotEvent: {err}");
            }
        }
    });
    let mut rx = status;
    tokio::spawn(async move {
        while rx.changed().await.is_ok() {
            if let Err(e) = Api::status_changed(iface.signal_emitter()).await {
                log::debug!("emitting StatusChanged: {e}");
            }
        }
    });
    Ok(conn)
}

use std::rc::Rc;

use adw::prelude::*;
use apctl_common::{error_text, parse, Profile, ProfileBundle};
use gtk::{gio, glib};

use crate::Ui;

fn json_filter() -> gio::ListStore {
    let f = gtk::FileFilter::new();
    f.set_name(Some("Profile files (JSON)"));
    f.add_pattern("*.json");
    let store = gio::ListStore::new::<gtk::FileFilter>();
    store.append(&f);
    store
}

pub fn export(ui: &Rc<Ui>) {
    let names: Vec<String> = ui.status.borrow().as_ref().map(|s| s.profiles.iter().map(|p| p.name.clone()).collect()).unwrap_or_default();
    if names.is_empty() {
        return ui.toast("There are no profiles to export");
    }
    let ui = ui.clone();
    glib::spawn_future_local(async move { export_saved(&ui, names, "Export profiles").await });
}

pub fn export_one(ui: &Rc<Ui>, name: &str) {
    let (ui, name) = (ui.clone(), name.to_string());
    glib::spawn_future_local(async move { export_saved(&ui, vec![name], "Export profile").await });
}

async fn export_saved(ui: &Rc<Ui>, names: Vec<String>, title: &str) {
    let Some(proxy) = ui.proxy() else { return };
    let mut profiles = Vec::new();
    for n in &names {
        match proxy.get_profile(n).await.map_err(|e| error_text(&e)).and_then(|s| parse::<Profile>(&s)) {
            Ok(p) => profiles.push(p),
            Err(e) => return ui.toast(&e),
        }
    }
    if let Some(msg) = save_bundle(&ui.window, profiles, title).await {
        ui.toast(&msg);
    }
}

/// Asks for a file and writes the profiles as a bundle that `apctl profile import` and the
/// GUI read. The file holds passwords, so it is readable by the owner only, also when an
/// existing file is replaced. Returns a message to show, or None when cancelled.
pub async fn save_bundle(parent: &impl IsA<gtk::Window>, profiles: Vec<Profile>, title: &str) -> Option<String> {
    let initial = match profiles.as_slice() {
        [one] => format!("{}.json", one.name),
        _ => "apctl-profiles.json".into(),
    };
    let dialog = gtk::FileDialog::builder().title(title).initial_name(initial).filters(&json_filter()).build();
    let file = dialog.save_future(Some(parent)).await.ok()?;
    let Some(path) = file.path() else { return Some("Choose a local file".into()) };
    let names: Vec<String> = profiles.iter().map(|p| p.name.clone()).collect();
    let text = serde_json::to_string_pretty(&ProfileBundle::new(profiles)).unwrap_or_default();
    let res = {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)
            .and_then(|mut f| {
                f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
                f.write_all(text.as_bytes())
            })
    };
    let shown = path.file_name().map_or_else(|| path.display().to_string(), |f| f.to_string_lossy().into_owned());
    Some(match (res, names.as_slice()) {
        (Ok(()), [one]) => format!("Exported '{one}' to {shown}; it contains the password"),
        (Ok(()), _) => format!("Exported {} profiles to {shown}; it contains passwords", names.len()),
        (Err(e), _) => format!("{}: {e}", path.display()),
    })
}

pub fn import(ui: &Rc<Ui>) {
    let ui = ui.clone();
    glib::spawn_future_local(async move {
        let dialog = gtk::FileDialog::builder().title("Import profiles").filters(&json_filter()).build();
        let Ok(file) = dialog.open_future(Some(&ui.window)).await else { return };
        let Some(path) = file.path() else { return ui.toast("Choose a local file") };
        let profiles = match std::fs::read_to_string(&path).map_err(|e| e.to_string()).and_then(|t| ProfileBundle::parse(&t)) {
            Ok(p) => p,
            Err(e) => return ui.toast(&e),
        };
        let existing: Vec<String> = ui.status.borrow().as_ref().map(|s| s.profiles.iter().map(|p| p.name.clone()).collect()).unwrap_or_default();
        let clashes: Vec<String> = profiles.iter().filter(|p| existing.contains(&p.name)).map(|p| p.name.clone()).collect();
        if clashes.is_empty() {
            return save_all(&ui, profiles, false).await;
        }
        let msg = adw::MessageDialog::new(
            Some(&ui.window),
            Some("Some profiles already exist"),
            Some(&format!("{} of {} profiles exist here: {}", clashes.len(), profiles.len(), clashes.join(", "))),
        );
        msg.add_responses(&[("cancel", "Cancel"), ("skip", "Skip existing"), ("replace", "Replace existing")]);
        msg.set_response_appearance("replace", adw::ResponseAppearance::Destructive);
        msg.set_default_response(Some("skip"));
        let resp = msg.choose_future().await;
        if resp != "cancel" {
            save_all(&ui, profiles, resp == "replace").await;
        }
    });
}

async fn save_all(ui: &Rc<Ui>, profiles: Vec<Profile>, replace: bool) {
    let Some(proxy) = ui.proxy() else { return };
    let existing: Vec<String> = ui.status.borrow().as_ref().map(|s| s.profiles.iter().map(|p| p.name.clone()).collect()).unwrap_or_default();
    let (mut done, mut skipped, mut errors) = (0, 0, Vec::new());
    for mut p in profiles {
        if existing.contains(&p.name) && !replace {
            skipped += 1;
            continue;
        }
        let mut res = proxy.save_profile(&serde_json::to_string(&p).unwrap_or_default()).await.map_err(|e| error_text(&e));
        if res.as_ref().is_err_and(|e| e.contains("overlaps")) {
            p.address = None;
            p.reservations.clear();
            res = proxy.save_profile(&serde_json::to_string(&p).unwrap_or_default()).await.map_err(|e| error_text(&e));
        }
        match res {
            Ok(_) => done += 1,
            Err(e) => errors.push(format!("{}: {e}", p.name)),
        }
    }
    let mut msg = format!("Imported {done} profile(s)");
    if skipped > 0 {
        msg.push_str(&format!(", skipped {skipped}"));
    }
    if !errors.is_empty() {
        msg.push_str(&format!("; failed: {}", errors.join("; ")));
    }
    ui.toast(&msg);
    ui.refresh().await;
}

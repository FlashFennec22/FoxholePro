//! Blocklists: popular presets, any AdGuard-style / hosts / domain list by URL, or a file.

use super::{
    theme::{self, badge, card, error_text, fmt_num, ACCENT, AMBER, GREEN},
    App,
};
use crate::backend::{count_rules, Cmd};
use eframe::egui::{self, RichText, Ui};
use foxhole_core::{
    config::{new_list_id, ListConfig, MAX_LIST_BYTES},
    lists::decode,
    presets::LISTS,
    store::Upload,
};
use std::collections::HashMap;

#[derive(Default)]
pub struct State {
    preset: Option<usize>,
    name: String,
    url: String,
    check: Option<(u64, Check)>,
    url_error: Option<String>,
    file: Option<Picked>,
    file_error: Option<String>,
    /// Rule counts of imported lists not applied yet, by list id.
    pending: HashMap<String, usize>,
}

enum Check {
    Running,
    Ok(usize),
    Err(String),
}

struct Picked {
    name: String,
    content: String,
    rules: usize,
}

impl State {
    pub fn check_done(&mut self, id: u64, r: Result<usize, String>) {
        if let Some((cid, c)) = &mut self.check {
            if *cid == id {
                *c = match r {
                    Ok(n) => Check::Ok(n),
                    Err(e) => Check::Err(e),
                };
            }
        }
    }

    pub fn after_apply(&mut self) {
        self.pending.clear();
    }
}

pub fn page(app: &mut App, ui: &mut Ui) {
    theme::page_title(
        ui,
        "Blocklists",
        "Names on these lists, and all their subdomains, are blocked. Lists are downloaded again automatically; \
         the last good copy is kept if a download fails.",
    );
    let status = app.status.clone();
    ui.horizontal(|ui| {
        let refreshing = status.as_ref().is_some_and(|s| s.refreshing);
        if refreshing {
            ui.spinner();
            ui.label("Updating…");
        } else if ui.add_enabled(status.is_some(), egui::Button::new("Update all now")).clicked() {
            app.backend.send(Cmd::Refresh);
        }
    });
    ui.add_space(6.0);

    let n = app.draft.as_ref().map_or(0, |d| d.config.lists.len());
    let mut remove = None;
    if n == 0 {
        card(ui, |ui| theme::weak(ui, "No blocklists. Add one below; until then only your own rules block anything."));
    }
    for i in 0..n {
        let l = app.draft.as_ref().unwrap().config.lists[i].clone();
        let live = status.as_ref().and_then(|s| s.lists.iter().find(|x| x.id == l.id));
        card(ui, |ui| {
            ui.horizontal(|ui| {
                let mut enabled = l.enabled;
                if ui.checkbox(&mut enabled, "").on_hover_text("Use this list").changed() {
                    app.draft.as_mut().unwrap().config.lists[i].enabled = enabled;
                }
                ui.label(RichText::new(&l.name).strong().size(15.0));
                if let Some(c) = app.lists.pending.get(&l.id) {
                    ui.label(format!("{} rules", fmt_num(*c as u64)));
                    badge(ui, "Not applied yet", ACCENT);
                } else {
                    match live {
                        Some(x) => match (x.rules, x.enabled) {
                            (Some(r), _) => ui.label(format!("{} rules", fmt_num(r))),
                            (None, true) => ui.label(RichText::new("waiting for download").weak()),
                            (None, false) => ui.label(RichText::new("off").weak()),
                        },
                        None => ui.label(RichText::new("downloaded after Apply").weak()),
                    };
                    if let Some(t) = live.and_then(|x| x.updated_at) {
                        let when = if l.is_imported() { format!("imported {}", theme::ago(t)) } else { format!("updated {}", theme::ago(t)) };
                        ui.label(RichText::new(when).weak());
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Remove").clicked() {
                        remove = Some(i);
                    }
                });
            });
            let source = l.url.clone().unwrap_or_else(|| "Imported from a file".into());
            ui.add(egui::Label::new(RichText::new(source).weak().small()).truncate());
            if let Some(e) = live.and_then(|x| x.error.as_ref()) {
                ui.label(RichText::new(format!("Last update failed: {e}")).color(AMBER).small());
            }
        });
        ui.add_space(6.0);
    }
    if let Some(i) = remove {
        let d = app.draft.as_mut().unwrap();
        let l = d.config.lists.remove(i);
        d.uploads.retain(|u| u.id != l.id);
        app.lists.pending.remove(&l.id);
    }

    // Big lists cost memory (roughly 40 bytes per rule); warn before it gets silly.
    let approx: u64 = app.draft.as_ref().map_or(0, |d| {
        d.config
            .lists
            .iter()
            .filter(|l| l.enabled)
            .map(|l| {
                status
                    .as_ref()
                    .and_then(|s| s.lists.iter().find(|x| x.id == l.id).and_then(|x| x.rules))
                    .or_else(|| LISTS.iter().find(|p| p.id == l.id).map(|p| p.approx_rules as u64))
                    .unwrap_or(0)
            })
            .sum()
    });
    if approx > 2_000_000 {
        ui.label(
            RichText::new(format!(
                "These lists add up to about {} rules, which takes around {} MB of memory. Lists overlap, so a couple of good ones usually do as well.",
                fmt_num(approx),
                approx * 40 / 1_000_000
            ))
            .color(AMBER),
        );
    }

    theme::section(ui, "Add a blocklist");
    card(ui, |ui| add_preset(app, ui));
    ui.add_space(6.0);
    card(ui, |ui| add_url(app, ui));
    ui.add_space(6.0);
    card(ui, |ui| add_file(app, ui));
}

fn taken_ids(app: &App) -> Vec<String> {
    app.draft.as_ref().map(|d| d.config.lists.iter().map(|l| l.id.clone()).collect()).unwrap_or_default()
}

fn add_preset(app: &mut App, ui: &mut Ui) {
    ui.label(RichText::new("Popular lists").strong());
    let ids = taken_ids(app);
    ui.horizontal(|ui| {
        let selected = app.lists.preset.map(|i| LISTS[i].name.to_string()).unwrap_or_else(|| "Choose a list…".into());
        egui::ComboBox::from_id_salt("list-preset").width(320.0).selected_text(selected).show_ui(ui, |ui| {
            for (i, p) in LISTS.iter().enumerate() {
                let added = ids.iter().any(|id| id == p.id);
                let text = format!("{}{}", p.name, if added { "  (added)" } else { "" });
                ui.selectable_value(&mut app.lists.preset, Some(i), text).on_hover_text(p.description);
            }
        });
        if let Some(i) = app.lists.preset {
            let p = &LISTS[i];
            let added = ids.iter().any(|id| id == p.id);
            if ui.add_enabled(!added, egui::Button::new("Add")).clicked() {
                app.draft.as_mut().unwrap().config.lists.push(p.to_list());
                app.lists.preset = None;
            }
        }
    });
    if let Some(i) = app.lists.preset {
        let p = &LISTS[i];
        ui.label(RichText::new(format!("{} About {} rules.", p.description, fmt_num(p.approx_rules as u64))).weak().small());
    }
}

fn add_url(app: &mut App, ui: &mut Ui) {
    ui.label(RichText::new("From a URL").strong());
    theme::weak(ui, "AdGuard-style (||example.com^), hosts-file and plain domain lists all work. The address must start with https://.");
    egui::Grid::new("list-url").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
        ui.label("Name");
        ui.add(egui::TextEdit::singleline(&mut app.lists.name).hint_text("My list").desired_width(420.0));
        ui.end_row();
        ui.label("URL");
        if ui.add(egui::TextEdit::singleline(&mut app.lists.url).hint_text("https://example.com/blocklist.txt").desired_width(420.0)).changed() {
            app.lists.check = None;
        }
        ui.end_row();
    });
    let url = app.lists.url.trim().to_string();
    ui.horizontal(|ui| {
        let ready = url.starts_with("https://");
        if ui.add_enabled(ready, egui::Button::new("Check")).on_hover_text("Download it once and count its rules").clicked() {
            let id = app.next_id();
            app.lists.check = Some((id, Check::Running));
            app.backend.send(Cmd::CheckList { id, url: url.clone() });
        }
        if ui.add_enabled(ready, egui::Button::new("Add")).clicked() {
            let name = if app.lists.name.trim().is_empty() {
                url.trim_start_matches("https://").split('/').next().unwrap_or("List").to_string()
            } else {
                app.lists.name.trim().to_string()
            };
            let ids = taken_ids(app);
            let taken: Vec<&str> = ids.iter().map(String::as_str).collect();
            let list = ListConfig { id: new_list_id(&name, &taken), name, url: Some(url.clone()), mirrors: vec![], enabled: true };
            let probe = foxhole_core::Config { lists: vec![list.clone()], ..Default::default() };
            match probe.validate() {
                Ok(()) if app.draft.as_ref().unwrap().config.lists.iter().any(|l| l.url.as_deref() == Some(url.as_str())) => {
                    app.lists.url_error = Some("That list is already added.".into());
                }
                Ok(()) => {
                    app.draft.as_mut().unwrap().config.lists.push(list);
                    app.lists.name.clear();
                    app.lists.url.clear();
                    app.lists.check = None;
                    app.lists.url_error = None;
                }
                Err(e) => app.lists.url_error = Some(format!("{e:#}")),
            }
        }
        if !url.is_empty() && !ready {
            ui.label(RichText::new("Must start with https://").color(AMBER));
        }
    });
    match &app.lists.check {
        Some((_, Check::Running)) => {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Downloading…");
            });
        }
        Some((_, Check::Ok(n))) => {
            ui.label(RichText::new(format!("✔ {} rules Foxhole Pro can use.", fmt_num(*n as u64))).color(GREEN));
        }
        Some((_, Check::Err(e))) => error_text(ui, &format!("✖ {e}")),
        None => {}
    }
    if let Some(e) = &app.lists.url_error {
        error_text(ui, e);
    }
}

fn add_file(app: &mut App, ui: &mut Ui) {
    ui.label(RichText::new("From a file").strong());
    theme::weak(ui, "Its rules are copied into Foxhole Pro, so later changes to the file need importing again.");
    if ui.button("Choose file…").clicked() {
        app.lists.file_error = None;
        if let Some(path) = rfd::FileDialog::new().add_filter("Blocklists", &["txt", "list", "hosts", "conf"]).add_filter("All files", &["*"]).pick_file() {
            match std::fs::metadata(&path).map(|m| m.len()) {
                Ok(len) if len > MAX_LIST_BYTES as u64 => app.lists.file_error = Some("That file is too large.".into()),
                Ok(_) => match std::fs::read(&path) {
                    Ok(bytes) => {
                        let content = decode(bytes);
                        let rules = count_rules(&content);
                        if rules == 0 {
                            app.lists.file_error = Some("That file has no rules Foxhole Pro can use.".into());
                        } else {
                            let name = path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "Imported list".into());
                            app.lists.file = Some(Picked { name, content, rules });
                        }
                    }
                    Err(e) => app.lists.file_error = Some(format!("Couldn't read it: {e}")),
                },
                Err(e) => app.lists.file_error = Some(format!("Couldn't read it: {e}")),
            }
        }
    }
    let mut add = false;
    let mut cancel = false;
    if let Some(f) = &mut app.lists.file {
        ui.horizontal(|ui| {
            ui.label("Name");
            ui.add(egui::TextEdit::singleline(&mut f.name).desired_width(300.0));
            ui.label(RichText::new(format!("{} rules", fmt_num(f.rules as u64))).color(GREEN));
            add = ui.button("Add").clicked();
            cancel = ui.button("Cancel").clicked();
        });
    }
    if cancel {
        app.lists.file = None;
    }
    if add {
        let f = app.lists.file.take().unwrap();
        let ids = taken_ids(app);
        let taken: Vec<&str> = ids.iter().map(String::as_str).collect();
        let name = if f.name.trim().is_empty() { "Imported list".to_string() } else { f.name.trim().to_string() };
        let id = new_list_id(&name, &taken);
        let d = app.draft.as_mut().unwrap();
        d.config.lists.push(ListConfig { id: id.clone(), name, url: None, mirrors: vec![], enabled: true });
        d.uploads.push(Upload { id: id.clone(), content: f.content });
        app.lists.pending.insert(id, f.rules);
    }
    if let Some(e) = &app.lists.file_error {
        error_text(ui, e);
    }
}

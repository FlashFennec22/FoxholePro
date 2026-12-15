//! Recent DNS queries, with why each was blocked or let through, and one-click fixes.

use super::{
    rules::add_rule,
    theme::{self, AMBER, BLUE, GREEN, GREY, RED},
    App, Tab,
};
use crate::backend::{Backend, Cmd};
use eframe::egui::{self, RichText, Ui};
use egui_extras::{Column, TableBuilder};
use foxhole_core::querylog::{Entry, Outcome};
use std::{collections::VecDeque, time::Instant};

const KEEP: usize = 5000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Filter {
    All,
    Blocked,
    Allowed,
    Forwarded,
    Failed,
}

impl Filter {
    fn label(self) -> &'static str {
        match self {
            Filter::All => "Everything",
            Filter::Blocked => "Blocked",
            Filter::Allowed => "Allowed by a rule",
            Filter::Forwarded => "Resolved",
            Filter::Failed => "Failed",
        }
    }

    fn matches(self, o: Outcome) -> bool {
        match self {
            Filter::All => true,
            Filter::Blocked => o == Outcome::Blocked,
            Filter::Allowed => o == Outcome::Allowed,
            Filter::Forwarded => matches!(o, Outcome::Resolved | Outcome::Cached | Outcome::Allowed),
            Filter::Failed => o == Outcome::Failed,
        }
    }
}

pub struct State {
    entries: VecDeque<Entry>,
    last_id: u64,
    enabled: bool,
    search: String,
    filter: Filter,
    paused: bool,
    last_poll: Option<Instant>,
    started_at: Option<u64>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            entries: VecDeque::new(),
            last_id: 0,
            enabled: true,
            search: String::new(),
            filter: Filter::All,
            paused: false,
            last_poll: None,
            started_at: None,
        }
    }
}

impl State {
    pub fn poll(&mut self, backend: &Backend) {
        if self.paused || self.last_poll.is_some_and(|t| t.elapsed().as_millis() < 1000) {
            return;
        }
        self.last_poll = Some(Instant::now());
        backend.send(Cmd::QueryLog { after: self.last_id });
    }

    pub fn receive(&mut self, entries: Vec<Entry>, enabled: bool) {
        self.enabled = enabled;
        for e in entries {
            // Overlapping polls can return the same entries twice.
            if e.id > self.last_id {
                self.last_id = e.id;
                self.entries.push_back(e);
            }
        }
        while self.entries.len() > KEEP {
            self.entries.pop_front();
        }
    }

    /// Entry ids start again from 1 when the service restarts.
    pub fn service_started(&mut self, at: u64) {
        if self.started_at.is_some_and(|old| old != at) {
            self.entries.clear();
            self.last_id = 0;
        }
        self.started_at = Some(at);
    }
}

fn local_time(ms: u64) -> String {
    use chrono::TimeZone;
    match chrono::Local.timestamp_millis_opt(ms as i64) {
        chrono::LocalResult::Single(t) => t.format("%H:%M:%S").to_string(),
        _ => String::new(),
    }
}

fn outcome_text(o: Outcome) -> RichText {
    match o {
        Outcome::Blocked => RichText::new("Blocked").color(RED).strong(),
        Outcome::Allowed => RichText::new("Allowed").color(GREEN).strong(),
        Outcome::Resolved => RichText::new("Resolved"),
        Outcome::Cached => RichText::new("Cached").color(BLUE),
        Outcome::Failed => RichText::new("Failed").color(AMBER),
    }
}

fn reason(e: &Entry) -> String {
    match (e.outcome, &e.rule, &e.list) {
        (Outcome::Blocked | Outcome::Allowed, Some(rule), Some(list)) => format!("{rule} · {list}"),
        (Outcome::Blocked | Outcome::Allowed, Some(rule), None) => format!("{rule} · My rules"),
        (Outcome::Cached, ..) => "from cache".into(),
        (Outcome::Failed, ..) => "no resolver answered".into(),
        _ => e.upstream.clone().unwrap_or_default(),
    }
}

pub fn page(app: &mut App, ui: &mut Ui) {
    if let Some(s) = &app.status {
        app.log.service_started(s.started_at);
    }
    theme::page_title(ui, "Query log", "Recent DNS lookups from this PC, newest first. Kept in memory only, never saved to disk.");

    if !app.log.enabled {
        theme::card(ui, |ui| {
            ui.label("The query log is turned off.");
            if ui.link("Turn it on in Settings").clicked() {
                app.tab = Tab::Settings;
            }
        });
        return;
    }

    ui.horizontal(|ui| {
        ui.add(egui::TextEdit::singleline(&mut app.log.search).hint_text("Search domains…").desired_width(240.0));
        egui::ComboBox::from_id_salt("log-filter").selected_text(app.log.filter.label()).show_ui(ui, |ui| {
            for f in [Filter::All, Filter::Blocked, Filter::Allowed, Filter::Forwarded, Filter::Failed] {
                ui.selectable_value(&mut app.log.filter, f, f.label());
            }
        });
        let pause = if app.log.paused { "Resume" } else { "Pause" };
        if ui.button(pause).clicked() {
            app.log.paused = !app.log.paused;
        }
        if ui.button("Clear").on_hover_text("Empty the log, here and in the service").clicked() {
            app.log.entries.clear();
            app.backend.send(Cmd::ClearLog);
        }
    });
    ui.add_space(6.0);

    let search = app.log.search.trim().to_ascii_lowercase();
    let rows: Vec<Entry> = app
        .log
        .entries
        .iter()
        .rev()
        .filter(|e| app.log.filter.matches(e.outcome) && (search.is_empty() || e.name.contains(&search)))
        .cloned()
        .collect();
    if rows.is_empty() {
        theme::weak(ui, if app.log.entries.is_empty() { "Nothing yet. Queries appear here as apps look up names." } else { "No queries match." });
        return;
    }

    let mut add: Option<(String, bool)> = None;
    let text_height = ui.text_style_height(&egui::TextStyle::Body).max(22.0);
    TableBuilder::new(ui)
        .striped(true)
        .resizable(true)
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .column(Column::exact(64.0))
        .column(Column::initial(300.0).at_least(140.0).clip(true))
        .column(Column::exact(50.0))
        .column(Column::exact(70.0))
        .column(Column::remainder().at_least(160.0).clip(true))
        .column(Column::exact(56.0))
        .column(Column::exact(60.0))
        .header(22.0, |mut h| {
            for t in ["Time", "Domain", "Type", "Result", "Why", "ms", ""] {
                h.col(|ui| {
                    ui.label(RichText::new(t).strong());
                });
            }
        })
        .body(|body| {
            body.rows(text_height + 4.0, rows.len(), |mut row| {
                let e = &rows[row.index()];
                row.col(|ui| {
                    ui.label(RichText::new(local_time(e.time_ms)).weak());
                });
                row.col(|ui| {
                    if ui.add(egui::Label::new(&e.name).truncate().sense(egui::Sense::click())).on_hover_text("Click to copy").clicked() {
                        ui.ctx().copy_text(e.name.clone());
                    }
                });
                row.col(|ui| {
                    ui.label(RichText::new(&e.qtype).weak());
                });
                row.col(|ui| {
                    ui.label(outcome_text(e.outcome));
                });
                row.col(|ui| {
                    ui.add(egui::Label::new(RichText::new(reason(e)).color(GREY)).truncate());
                });
                row.col(|ui| {
                    ui.label(RichText::new(format!("{:.0}", e.ms)).weak());
                });
                row.col(|ui| {
                    if e.outcome == Outcome::Blocked {
                        if ui.small_button("Allow").on_hover_text(format!("Add @@||{}^ to My rules", e.name)).clicked() {
                            add = Some((e.name.clone(), true));
                        }
                    } else if ui.small_button("Block").on_hover_text(format!("Add ||{}^ to My rules", e.name)).clicked() {
                        add = Some((e.name.clone(), false));
                    }
                });
            });
        });

    if let Some((name, allow)) = add {
        if let Some(d) = app.draft.as_mut() {
            if add_rule(&mut d.custom_rules, &name, allow).is_ok() {
                let what = if allow { "Allowed" } else { "Blocked" };
                app.notify(format!("{what} {name} in My rules. Apply to start using it."));
            }
        }
    }
}

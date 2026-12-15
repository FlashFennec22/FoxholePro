use super::{
    theme::{self, card},
    App,
};
use eframe::egui::{self, RichText, Ui};
use foxhole_core::{config::MAX_QUERY_LOG, paths};

/// Per-user app preferences. They take effect at once and need no administrator rights.
pub struct State {
    #[cfg(windows)]
    autostart: bool,
    #[cfg(all(windows, updates))]
    check_updates: bool,
}

impl State {
    pub fn load() -> Self {
        Self {
            #[cfg(windows)]
            autostart: crate::winapp::autostart_enabled(),
            #[cfg(all(windows, updates))]
            check_updates: crate::winapp::auto_update_enabled(),
        }
    }
}

fn open(path: &std::path::Path) {
    #[cfg(windows)]
    let _ = std::process::Command::new("explorer").arg(path).spawn();
    #[cfg(not(windows))]
    let _ = std::process::Command::new("xdg-open").arg(path).spawn();
}

pub fn page(app: &mut App, ui: &mut Ui) {
    theme::page_title(ui, "Settings", "");
    let Some(d) = app.draft.as_mut() else { return };

    theme::section(ui, "Blocklists");
    card(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label("Check for new versions of the blocklists every");
            ui.add(egui::DragValue::new(&mut d.config.update_interval_hours).range(1..=168).suffix(" h"));
        });
    });

    theme::section(ui, "Query log");
    card(ui, |ui| {
        ui.checkbox(&mut d.config.query_log.enabled, "Keep a log of recent queries");
        ui.add_enabled_ui(d.config.query_log.enabled, |ui| {
            ui.horizontal(|ui| {
                ui.label("Remember the last");
                ui.add(egui::DragValue::new(&mut d.config.query_log.size).range(100..=MAX_QUERY_LOG).speed(50));
                ui.label("queries");
            });
        });
        theme::weak(
            ui,
            "The log is kept in the service's memory only and is lost when it stops. Anyone signed in to this PC can \
             open it, so turn it off on a shared computer if that matters to you.",
        );
    });

    #[cfg(windows)]
    {
        theme::section(ui, "This app");
        card(ui, |ui| {
            if ui.checkbox(&mut app.settings.autostart, "Show the Foxhole Pro icon in the notification area when I sign in").changed() {
                crate::winapp::set_autostart(app.settings.autostart);
            }
            #[cfg(updates)]
            if ui.checkbox(&mut app.settings.check_updates, "Check for Foxhole Pro updates automatically").changed() {
                crate::winapp::set_setting("CheckForUpdates", &(app.settings.check_updates as u32));
            }
            theme::weak(ui, "These apply to your Windows account only and take effect immediately.");
        });
    }

    theme::section(ui, "Files");
    card(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label("Settings, lists and log:");
            ui.label(RichText::new(paths::data_dir().display().to_string()).monospace());
            if ui.button("Open").clicked() {
                open(&paths::data_dir());
            }
        });
        theme::weak(ui, "Only administrators can change files there.");
    });

    theme::section(ui, "About");
    card(ui, |ui| {
        ui.label(RichText::new(format!("Foxhole Pro {}", env!("CARGO_PKG_VERSION"))).strong());
        ui.label("A system-wide DNS ad blocker. MIT License.");
        ui.label("Blocklists are the work of their maintainers: Hagezi, OISD, AdGuard, Steven Black and others.");
    });
}

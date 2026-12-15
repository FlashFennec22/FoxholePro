use super::{
    theme::{self, badge, card, fmt_num, stat, AMBER, GREEN, GREY, RED},
    App, Tab,
};
use crate::backend::{Cmd, Service};
use eframe::egui::{self, RichText, Ui};
use foxhole_core::upstream::ResolverState;

pub fn page(app: &mut App, ui: &mut Ui) {
    let (title, color) = app.protection();
    card(ui, |ui| {
        ui.horizontal(|ui| {
            let logo = app.logo(ui.ctx());
            ui.add(egui::Image::new(&logo).fit_to_exact_size(egui::vec2(56.0, 56.0)).tint(if app.service == Service::Running {
                egui::Color32::WHITE
            } else {
                egui::Color32::from_gray(150)
            }));
            ui.vertical(|ui| {
                ui.label(RichText::new(title).size(24.0).strong().color(color));
                ui.label(match app.service {
                    Service::Running => "Ads, trackers and malware are blocked for every app on this PC.",
                    Service::Stopped => "Windows is using your normal DNS settings. Nothing is blocked.",
                    Service::Retrying => "Foxhole Pro will try to start again in a moment.",
                    Service::NotInstalled => "Run the Foxhole Pro installer to set up protection.",
                    Service::Pending => "Please wait…",
                    Service::Unreachable => "The service doesn't answer. Try turning protection off and on again.",
                });
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let (label, start) = match app.service {
                    Service::Running | Service::Unreachable => ("Turn off", false),
                    Service::Retrying => ("Stop trying", false),
                    _ => ("Turn on", true),
                };
                let enabled = !app.toggling && !matches!(app.service, Service::NotInstalled | Service::Pending);
                let btn = if start {
                    egui::Button::new(RichText::new(label).strong().color(egui::Color32::WHITE)).fill(GREEN)
                } else {
                    egui::Button::new(RichText::new(label).strong())
                };
                if ui.add_enabled(enabled, btn.min_size(egui::vec2(110.0, 34.0))).clicked() {
                    app.toggling = true;
                    app.backend.send(Cmd::SetProtection(start));
                }
                if app.toggling {
                    ui.spinner();
                }
            });
        });
        if app.service == Service::Running {
            ui.add_space(4.0);
            theme::weak(ui, "Turning protection off lasts until you turn it back on or restart the PC.");
        }
    });

    let Some(s) = app.status.clone() else {
        return;
    };
    ui.add_space(10.0);
    card(ui, |ui| {
        ui.columns(4, |c| {
            stat(&mut c[0], &fmt_num(s.queries), "DNS queries");
            let pct = if s.queries > 0 { s.blocked as f64 * 100.0 / s.queries as f64 } else { 0.0 };
            stat(&mut c[1], &fmt_num(s.blocked), &format!("blocked ({pct:.1}%)"));
            let lookups = s.cache_hits + s.cache_misses;
            let hit = if lookups > 0 { s.cache_hits as f64 * 100.0 / lookups as f64 } else { 0.0 };
            stat(&mut c[2], &format!("{hit:.0}%"), "answered from cache");
            stat(&mut c[3], &fmt_num(s.blocked_domains), "domains on your blocklists");
        });
        ui.add_space(4.0);
        theme::weak(ui, &format!("Since the service started, {}.", theme::ago(s.started_at)));
    });

    theme::section(ui, "Resolvers");
    card(ui, |ui| {
        let active = s.resolvers.iter().position(|r| matches!(r.state, ResolverState::Ok | ResolverState::Failing));
        egui::Grid::new("res").num_columns(4).spacing([18.0, 6.0]).show(ui, |ui| {
            for (i, r) in s.resolvers.iter().enumerate() {
                let name = if Some(i) == active { RichText::new(&r.name).strong() } else { RichText::new(&r.name) };
                ui.label(name);
                resolver_badge(ui, r.state);
                ui.label(r.avg_ms.map(|m| format!("{m:.0} ms")).unwrap_or_default());
                ui.label(RichText::new(format!("{} queries", fmt_num(r.queries))).weak());
                ui.end_row();
            }
        });
        if s.fallback_queries > 0 {
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!(
                    "{} queries went over unencrypted DNS because no resolver could be reached.",
                    fmt_num(s.fallback_queries)
                ))
                .color(AMBER),
            );
        }
        if ui.link("Change resolvers…").clicked() {
            app.tab = Tab::Resolvers;
        }
    });

    theme::section(ui, "Blocklists");
    card(ui, |ui| {
        let enabled: Vec<_> = s.lists.iter().filter(|l| l.enabled).collect();
        let failed = enabled.iter().filter(|l| l.error.is_some()).count();
        let newest = enabled.iter().filter_map(|l| l.updated_at).max();
        ui.horizontal(|ui| {
            ui.label(format!("{} active list{}", enabled.len(), if enabled.len() == 1 { "" } else { "s" }));
            if let Some(t) = newest {
                ui.label(RichText::new(format!("· updated {}", theme::ago(t))).weak());
            }
            if s.custom_rules > 0 {
                ui.label(RichText::new(format!("· {} rules of your own", fmt_num(s.custom_rules))).weak());
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if s.refreshing {
                    ui.spinner();
                    ui.label("Updating…");
                } else if ui.button("Update now").clicked() {
                    app.backend.send(Cmd::Refresh);
                }
            });
        });
        if failed > 0 {
            ui.label(RichText::new(format!("{failed} list(s) couldn't be updated; the last good copy is still in use.")).color(AMBER));
        }
        if ui.link("Manage blocklists…").clicked() {
            app.tab = Tab::Lists;
        }
    });
}

pub fn resolver_badge(ui: &mut Ui, state: ResolverState) {
    match state {
        ResolverState::Ok => badge(ui, "OK", GREEN),
        ResolverState::Failing => badge(ui, "Failing", AMBER),
        ResolverState::Down => badge(ui, "Unreachable", RED),
        ResolverState::Idle => badge(ui, "Standby", GREY),
    }
}

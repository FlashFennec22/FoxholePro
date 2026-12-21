//! Choosing DNS-over-HTTPS resolvers: popular presets, custom URLs and DNS stamps.

use super::{
    overview::resolver_badge,
    theme::{self, card, error_text, ACCENT, AMBER, GREEN},
    App,
};
use crate::backend::Cmd;
use eframe::egui::{self, RichText, Ui};
use foxhole_core::{
    config::{parse_doh_url, Resolver},
    presets::{ResolverPreset, RESOLVERS},
    stamp,
    upstream::Probe,
};
use std::{collections::HashMap, net::IpAddr};

#[derive(Default)]
pub struct State {
    preset: Option<usize>,
    name: String,
    url: String,
    ips: String,
    custom_error: Option<String>,
    stamp: String,
    new_bootstrap: String,
    bootstrap_error: Option<String>,
    /// Test results, by resolver URL ("custom" for the form).
    probes: HashMap<String, ProbeView>,
    probe_ids: HashMap<u64, String>,
}

enum ProbeView {
    Running,
    Ok(String),
    Err(String),
}

impl State {
    pub fn probe_done(&mut self, id: u64, r: Result<Probe, String>) {
        if let Some(key) = self.probe_ids.remove(&id) {
            let v = match r {
                Ok(p) => {
                    let addrs: Vec<String> = p.addresses.iter().take(2).map(|a| a.to_string()).collect();
                    ProbeView::Ok(format!("Answers in {:.0} ms; first answer, with connecting: {:.0} ms (example.com → {})", p.ms, p.first_ms, addrs.join(", ")))
                }
                Err(e) => ProbeView::Err(e),
            };
            self.probes.insert(key, v);
        }
    }
}

fn parse_ips(s: &str) -> Result<Vec<IpAddr>, String> {
    s.split([',', ' ', ';'])
        .filter(|p| !p.trim().is_empty())
        .map(|p| p.trim().trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>().map_err(|_| format!("\"{p}\" isn't an IP address")))
        .collect()
}

fn start_probe(app: &mut App, key: String, resolver: Resolver) {
    let id = app.next_id();
    let bootstrap = app.draft.as_ref().map(|d| d.config.upstream.bootstrap.clone()).unwrap_or_default();
    app.res.probe_ids.insert(id, key.clone());
    app.res.probes.insert(key, ProbeView::Running);
    app.backend.send(Cmd::Probe { id, resolver, bootstrap });
}

fn probe_line(ui: &mut Ui, v: Option<&ProbeView>) {
    match v {
        Some(ProbeView::Running) => {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Testing…");
            });
        }
        Some(ProbeView::Ok(t)) => {
            ui.label(RichText::new(format!("✔ {t}")).color(GREEN));
        }
        Some(ProbeView::Err(e)) => error_text(ui, &format!("✖ {e}")),
        None => {}
    }
}

pub fn page(app: &mut App, ui: &mut Ui) {
    theme::page_title(
        ui,
        "Resolvers",
        "Queries that aren't blocked are sent, encrypted with DNS-over-HTTPS, to the first resolver in this list that answers. \
         A resolver that keeps failing is skipped for 30 seconds.",
    );

    let status = app.status.clone();
    let n = app.draft.as_ref().map_or(0, |d| d.config.upstream.resolvers.len());
    let mut action: Option<(usize, i32)> = None; // (index, -1 up / +1 down / 0 remove)
    let mut test: Option<Resolver> = None;
    for i in 0..n {
        let r = app.draft.as_ref().unwrap().config.upstream.resolvers[i].clone();
        let live = status.as_ref().and_then(|s| {
            let url = parse_doh_url(&r.url).ok()?.url.to_string();
            s.resolvers.iter().find(|x| x.url == url)
        });
        card(ui, |ui| {
            ui.horizontal(|ui| {
                let mut enabled = r.enabled;
                if ui.checkbox(&mut enabled, "").on_hover_text("Use this resolver").changed() {
                    app.draft.as_mut().unwrap().config.upstream.resolvers[i].enabled = enabled;
                }
                ui.label(RichText::new(format!("{}.", i + 1)).weak());
                ui.label(RichText::new(&r.name).strong().size(15.0));
                if let Some(p) = ResolverPreset::matching(&r.url) {
                    ui.label(RichText::new(p.filtering.label()).weak().small());
                }
                if let Some(l) = live.filter(|_| r.enabled) {
                    resolver_badge(ui, l.state);
                    if let Some(ms) = l.avg_ms {
                        ui.label(RichText::new(format!("{ms:.0} ms")).weak())
                            .on_hover_text("Typical response time over the last 10 minutes, not counting time spent connecting");
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Remove").clicked() {
                        action = Some((i, 0));
                    }
                    if ui.button("Test").clicked() {
                        test = Some(r.clone());
                    }
                    if ui.add_enabled(i + 1 < n, egui::Button::new("Down")).on_hover_text("Try it later").clicked() {
                        action = Some((i, 1));
                    }
                    if ui.add_enabled(i > 0, egui::Button::new("Up")).on_hover_text("Try it earlier").clicked() {
                        action = Some((i, -1));
                    }
                });
            });
            ui.label(RichText::new(&r.url).monospace().weak());
            if r.ips.is_empty() {
                theme::weak(ui, "Address looked up through the bootstrap servers.");
            } else {
                let ips: Vec<String> = r.ips.iter().map(|i| i.to_string()).collect();
                ui.label(RichText::new(format!("Addresses: {}", ips.join(", "))).weak().small());
            }
            if let Some(err) = live.and_then(|l| l.last_error.as_ref()).filter(|_| live.is_some_and(|l| l.state != foxhole_core::upstream::ResolverState::Ok)) {
                ui.label(RichText::new(format!("Last error: {err}")).color(AMBER).small());
            }
            probe_line(ui, app.res.probes.get(&r.url));
        });
        ui.add_space(6.0);
    }
    if let Some(r) = test {
        start_probe(app, r.url.clone(), r);
    }
    if let Some((i, a)) = action {
        let list = &mut app.draft.as_mut().unwrap().config.upstream.resolvers;
        match a {
            0 => {
                list.remove(i);
            }
            d => list.swap(i, (i as i32 + d) as usize),
        }
    }
    if app.draft.as_ref().is_some_and(|d| !d.config.upstream.resolvers.iter().any(|r| r.enabled)) {
        error_text(ui, "Enable at least one resolver.");
    }

    theme::section(ui, "Add a resolver");
    card(ui, |ui| add_preset(app, ui));
    ui.add_space(6.0);
    card(ui, |ui| add_custom(app, ui));
    ui.add_space(6.0);
    card(ui, |ui| add_stamp(app, ui));

    theme::section(ui, "Advanced");
    card(ui, |ui| advanced(app, ui));
}

fn already_added(app: &App, url: &str) -> bool {
    let norm = |u: &str| parse_doh_url(u).map(|e| e.url.to_string()).unwrap_or_else(|_| u.to_string());
    let target = norm(url);
    app.draft.as_ref().is_some_and(|d| d.config.upstream.resolvers.iter().any(|r| norm(&r.url) == target))
}

fn add(app: &mut App, r: Resolver) {
    if let Some(d) = &mut app.draft {
        d.config.upstream.resolvers.push(r);
    }
}

fn add_preset(app: &mut App, ui: &mut Ui) {
    ui.label(RichText::new("Popular resolvers").strong());
    ui.horizontal(|ui| {
        let selected = app.res.preset.map(|i| RESOLVERS[i].label()).unwrap_or_else(|| "Choose a resolver…".into());
        egui::ComboBox::from_id_salt("preset").width(320.0).selected_text(selected).show_ui(ui, |ui| {
            let mut last_provider = "";
            for (i, p) in RESOLVERS.iter().enumerate() {
                if p.provider != last_provider {
                    if !last_provider.is_empty() {
                        ui.separator();
                    }
                    last_provider = p.provider;
                }
                let text = format!("{}   —   {}", p.label(), p.filtering.label());
                ui.selectable_value(&mut app.res.preset, Some(i), text);
            }
        });
        if let Some(i) = app.res.preset {
            let p = &RESOLVERS[i];
            let dup = already_added(app, p.url);
            if ui.add_enabled(!dup, egui::Button::new("Add")).clicked() {
                add(app, p.to_resolver());
                app.res.preset = None;
            }
            if dup {
                ui.label(RichText::new("Already in your list").weak());
            }
        }
    });
    if let Some(i) = app.res.preset {
        let p = &RESOLVERS[i];
        ui.label(RichText::new(format!("{} · {}", p.filtering.label(), p.url)).weak().small());
    }
}

fn add_custom(app: &mut App, ui: &mut Ui) {
    ui.label(RichText::new("Your own resolver").strong());
    theme::weak(ui, "Any DNS-over-HTTPS server, e.g. https://dns.example.com/dns-query. Addresses are optional: without them the host name is looked up through the bootstrap servers.");
    egui::Grid::new("custom").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
        ui.label("Name");
        ui.add(egui::TextEdit::singleline(&mut app.res.name).hint_text("My resolver").desired_width(420.0));
        ui.end_row();
        ui.label("URL");
        ui.add(egui::TextEdit::singleline(&mut app.res.url).hint_text("https://dns.example.com/dns-query").desired_width(420.0));
        ui.end_row();
        ui.label("Addresses");
        ui.add(egui::TextEdit::singleline(&mut app.res.ips).hint_text("optional, e.g. 192.0.2.53, 2001:db8::53").desired_width(420.0));
        ui.end_row();
    });
    let build = |s: &State| -> Result<Resolver, String> {
        let ep = parse_doh_url(&s.url).map_err(|e| format!("{e:#}"))?;
        let ips = parse_ips(&s.ips)?;
        let name = if s.name.trim().is_empty() { ep.host.clone() } else { s.name.trim().to_string() };
        Ok(Resolver { name, url: ep.url.to_string(), ips, enabled: true })
    };
    ui.horizontal(|ui| {
        let ready = !app.res.url.trim().is_empty();
        if ui.add_enabled(ready, egui::Button::new("Test")).clicked() {
            match build(&app.res) {
                Ok(r) => {
                    app.res.custom_error = None;
                    start_probe(app, "custom".into(), r);
                }
                Err(e) => app.res.custom_error = Some(e),
            }
        }
        if ui.add_enabled(ready, egui::Button::new("Add")).clicked() {
            match build(&app.res) {
                Ok(r) if already_added(app, &r.url) => app.res.custom_error = Some("That resolver is already in your list.".into()),
                Ok(r) => {
                    add(app, r);
                    app.res.name.clear();
                    app.res.url.clear();
                    app.res.ips.clear();
                    app.res.custom_error = None;
                    app.res.probes.remove("custom");
                }
                Err(e) => app.res.custom_error = Some(e),
            }
        }
    });
    if let Some(e) = &app.res.custom_error {
        error_text(ui, e);
    }
    probe_line(ui, app.res.probes.get("custom"));
}

fn add_stamp(app: &mut App, ui: &mut Ui) {
    ui.label(RichText::new("DNS stamp").strong());
    theme::weak(ui, "Paste an sdns:// stamp, as published by AdGuard, the DNSCrypt project and many providers. Only DNS-over-HTTPS stamps can be used.");
    ui.add(egui::TextEdit::singleline(&mut app.res.stamp).hint_text("sdns://…").desired_width(f32::INFINITY));
    let text = app.res.stamp.trim().to_string();
    if text.is_empty() {
        return;
    }
    match stamp::parse(&text) {
        Ok(s) => {
            let r = s.to_resolver(None);
            let mut flags = vec![];
            if s.props.no_logs {
                flags.push("no logs");
            }
            if s.props.dnssec {
                flags.push("DNSSEC");
            }
            flags.push(if s.props.no_filter { "no filtering" } else { "filters some domains" });
            ui.horizontal(|ui| {
                ui.label(RichText::new(&r.name).strong());
                ui.label(RichText::new(flags.join(" · ")).weak().small());
            });
            ui.label(RichText::new(&r.url).monospace().weak());
            if let Some(a) = s.addr {
                ui.label(RichText::new(format!("Address: {a}")).weak().small());
            }
            let dup = already_added(app, &r.url);
            ui.horizontal(|ui| {
                if ui.add_enabled(!dup, egui::Button::new(RichText::new("Add").color(egui::Color32::WHITE)).fill(ACCENT)).clicked() {
                    add(app, r);
                    app.res.stamp.clear();
                }
                if dup {
                    ui.label(RichText::new("Already in your list").weak());
                }
            });
        }
        Err(e) => error_text(ui, &format!("{e:#}")),
    }
}

fn advanced(app: &mut App, ui: &mut Ui) {
    let Some(d) = app.draft.as_mut() else { return };
    let up = &mut d.config.upstream;
    ui.horizontal(|ui| {
        ui.label("Give each resolver");
        ui.add(egui::DragValue::new(&mut up.timeout_ms).range(200..=10_000).speed(50).suffix(" ms"));
        ui.label("to answer before trying the next one.");
    });
    ui.add_space(8.0);
    ui.checkbox(&mut up.plain_fallback, "If no resolver can be reached, fall back to unencrypted DNS");
    theme::weak(
        ui,
        "Asks the same providers (and then the bootstrap servers) without encryption, so a network that blocks \
         DNS-over-HTTPS still works. Anyone on the network path can then see and alter those queries; their answers \
         are never cached. Turn this off to fail instead.",
    );
    ui.add_space(8.0);
    ui.label(RichText::new("Bootstrap servers").strong());
    theme::weak(ui, "Plain DNS servers used only to look up the address of a resolver you added without one.");
    let mut remove = None;
    ui.horizontal_wrapped(|ui| {
        for (i, ip) in up.bootstrap.iter().enumerate() {
            if ui.button(format!("{ip}  ×")).on_hover_text("Remove").clicked() {
                remove = Some(i);
            }
        }
        let r = ui.add(egui::TextEdit::singleline(&mut app.res.new_bootstrap).hint_text("add an IP address").desired_width(160.0));
        let submit = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        if (ui.button("Add").clicked() || submit) && !app.res.new_bootstrap.trim().is_empty() {
            match app.res.new_bootstrap.trim().parse::<IpAddr>() {
                Ok(ip) if !up.bootstrap.contains(&ip) => {
                    up.bootstrap.push(ip);
                    app.res.new_bootstrap.clear();
                    app.res.bootstrap_error = None;
                }
                Ok(_) => app.res.new_bootstrap.clear(),
                Err(_) => app.res.bootstrap_error = Some(format!("\"{}\" isn't an IP address", app.res.new_bootstrap.trim())),
            }
        }
    });
    if let Some(i) = remove {
        up.bootstrap.remove(i);
    }
    if let Some(e) = &app.res.bootstrap_error {
        error_text(ui, e);
    }
}

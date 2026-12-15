//! The Foxhole Pro window.
//!
//! Settings are edited in a draft copy. Nothing changes until Apply, which needs administrator
//! approval (UAC) because it changes DNS for the whole PC. Turning protection on and off, updating
//! lists and reading the query log don't.

mod lists;
mod log;
mod overview;
mod resolvers;
mod rules;
mod settings;
#[cfg(debug_assertions)]
mod shots;
pub mod theme;

use crate::backend::{Backend, Cmd, Event, Service};
use eframe::egui::{self, Color32, RichText, Ui};
use foxhole_core::{ipc::Status, paths, store::ConfigUpdate};
use std::time::{Duration, Instant};
use theme::{ACCENT, AMBER, GREEN, GREY, RED};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tab {
    Overview,
    Resolvers,
    Lists,
    Rules,
    Log,
    Settings,
}

impl Tab {
    const ALL: [Tab; 6] = [Tab::Overview, Tab::Resolvers, Tab::Lists, Tab::Rules, Tab::Log, Tab::Settings];

    fn label(self) -> &'static str {
        match self {
            Tab::Overview => "Overview",
            Tab::Resolvers => "Resolvers",
            Tab::Lists => "Blocklists",
            Tab::Rules => "My rules",
            Tab::Log => "Query log",
            Tab::Settings => "Settings",
        }
    }

    pub fn parse(s: &str) -> Option<Tab> {
        Tab::ALL.into_iter().find(|t| t.label().replace(' ', "").eq_ignore_ascii_case(&s.replace(['-', '_'], "")))
            .or(match s {
                "lists" => Some(Tab::Lists),
                "log" => Some(Tab::Log),
                _ => None,
            })
    }
}

pub struct App {
    backend: Backend,
    tab: Tab,
    service: Service,
    status: Option<Box<Status>>,
    service_error: Option<String>,
    /// The settings as the service (or the data folder) has them.
    saved: Option<ConfigUpdate>,
    /// What the user is editing; differs from `saved` until applied.
    draft: Option<ConfigUpdate>,
    /// `saved` came from the running service rather than from disk.
    live_config: bool,
    config_error: Option<String>,
    applying: bool,
    apply_error: Option<String>,
    toggling: bool,
    notice: Option<(String, Instant)>,
    next_id: u64,
    logo: Option<egui::TextureHandle>,
    res: resolvers::State,
    lists: lists::State,
    rules: rules::State,
    log: log::State,
    #[cfg_attr(not(windows), allow(dead_code))]
    settings: settings::State,
    #[cfg(debug_assertions)]
    shooter: Option<shots::Shooter>,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, tab: Tab) -> Self {
        theme::setup(&cc.egui_ctx);
        Self {
            backend: Backend::new(cc.egui_ctx.clone()),
            tab,
            service: Service::Pending,
            status: None,
            service_error: None,
            saved: None,
            draft: None,
            live_config: false,
            config_error: None,
            applying: false,
            apply_error: None,
            toggling: false,
            notice: None,
            next_id: 1,
            logo: None,
            res: Default::default(),
            lists: Default::default(),
            rules: Default::default(),
            log: Default::default(),
            settings: settings::State::load(),
            #[cfg(debug_assertions)]
            shooter: shots::Shooter::from_env(),
        }
    }

    fn next_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    pub fn dirty(&self) -> bool {
        match (&self.saved, &self.draft) {
            (Some(s), Some(d)) => s.config != d.config || s.custom_rules != d.custom_rules || !d.uploads.is_empty(),
            _ => false,
        }
    }

    fn notify(&mut self, text: impl Into<String>) {
        self.notice = Some((text.into(), Instant::now()));
    }

    fn handle_events(&mut self) {
        while let Ok(ev) = self.backend.rx.try_recv() {
            match ev {
                Event::Service { state, status, error } => {
                    // The service came back: its view of the settings is authoritative.
                    if state == Service::Running && self.service != Service::Running && !self.live_config {
                        self.backend.send(Cmd::GetConfig);
                    }
                    self.service = state;
                    self.status = status;
                    self.service_error = error;
                }
                Event::Log { entries, enabled } => self.log.receive(entries, enabled),
                Event::Config { update, live } => {
                    let dirty = self.dirty();
                    self.live_config = live;
                    self.config_error = None;
                    if !dirty {
                        self.draft = Some((*update).clone());
                    }
                    self.saved = Some(*update);
                }
                Event::ConfigError(e) => self.config_error = Some(e),
                Event::Applied(r) => {
                    self.applying = false;
                    match r {
                        Ok(()) => {
                            self.apply_error = None;
                            if let Some(d) = &mut self.draft {
                                d.uploads.clear();
                                self.saved = Some(d.clone());
                            }
                            self.lists.after_apply();
                            self.notify("Changes applied.");
                            self.backend.send(Cmd::GetConfig);
                            self.backend.send(Cmd::Status);
                        }
                        Err(e) => self.apply_error = Some(e),
                    }
                }
                Event::Protection(r) => {
                    self.toggling = false;
                    if let Err(e) = r {
                        self.notify(e);
                    }
                    self.backend.send(Cmd::Status);
                }
                Event::Probe { id, result } => self.res.probe_done(id, result),
                Event::ListChecked { id, result } => self.lists.check_done(id, result),
                Event::Notice(n) => self.notify(n),
            }
        }
    }

    fn apply(&mut self) {
        let Some(mut d) = self.draft.clone() else { return };
        // Same checks the service makes, so most mistakes show up before the UAC prompt.
        if let Err(e) = d.validate() {
            self.apply_error = Some(format!("{e:#}"));
            return;
        }
        self.apply_error = None;
        self.applying = true;
        self.backend.send(Cmd::Apply(Box::new(d)));
    }

    fn discard(&mut self) {
        self.draft = self.saved.clone();
        self.apply_error = None;
        self.lists.after_apply();
    }

    fn logo(&mut self, ctx: &egui::Context) -> egui::TextureHandle {
        self.logo
            .get_or_insert_with(|| {
                let n = 64;
                let px = crate::fox::fox_rgba(n, crate::fox::ORANGE, crate::fox::tint(crate::fox::ORANGE, 0.75), true);
                let img = egui::ColorImage::from_rgba_unmultiplied([n as usize, n as usize], &px);
                ctx.load_texture("logo", img, egui::TextureOptions::LINEAR)
            })
            .clone()
    }

    /// Status shown in the sidebar and on the overview.
    pub fn protection(&self) -> (&'static str, Color32) {
        match self.service {
            Service::Running => ("Protection on", GREEN),
            Service::Stopped => ("Protection off", GREY),
            Service::Retrying => ("Couldn't start, retrying", AMBER),
            Service::Pending => ("Working…", AMBER),
            Service::NotInstalled => ("Not installed", RED),
            Service::Unreachable => ("Not responding", RED),
        }
    }

    fn sidebar(&mut self, ui: &mut Ui) {
        ui.add_space(14.0);
        let logo = self.logo(ui.ctx());
        ui.horizontal(|ui| {
            ui.add(egui::Image::new(&logo).fit_to_exact_size(egui::vec2(34.0, 34.0)));
            ui.vertical(|ui| {
                ui.label(RichText::new("Foxhole Pro").strong().size(17.0));
                let (text, color) = self.protection();
                ui.horizontal(|ui| {
                    let (r, p) = ui.allocate_painter(egui::vec2(8.0, 8.0), egui::Sense::hover());
                    p.circle_filled(r.rect.center(), 4.0, color);
                    ui.label(RichText::new(text).color(color).small());
                });
            });
        });
        ui.add_space(16.0);
        for tab in Tab::ALL {
            let mut label = RichText::new(tab.label()).size(15.0);
            if tab == self.tab {
                label = label.strong();
            }
            let r = ui.add_sized([ui.available_width(), 32.0], egui::Button::selectable(tab == self.tab, label));
            if r.clicked() {
                self.tab = tab;
            }
        }
        ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
            ui.add_space(10.0);
            ui.label(RichText::new(format!("Version {}", env!("CARGO_PKG_VERSION"))).weak().small());
        });
    }

    fn apply_bar(&mut self, ui: &mut Ui) {
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if self.applying {
                ui.spinner();
                ui.label("Applying… Windows will ask for administrator permission.");
                return;
            }
            if let Some(e) = self.apply_error.clone() {
                ui.label(RichText::new(format!("⚠ {e}")).color(RED));
            } else {
                ui.label(RichText::new("You have unsaved changes.").strong());
                if !self.live_config && self.service != Service::NotInstalled {
                    ui.label(RichText::new("They'll be used when the service next starts.").weak());
                }
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let apply = egui::Button::new(RichText::new("Apply changes").color(Color32::WHITE).strong()).fill(ACCENT);
                if ui.add_enabled(self.dirty(), apply).on_hover_text("Needs administrator permission").clicked() {
                    self.apply();
                }
                if ui.add_enabled(self.dirty(), egui::Button::new("Discard")).clicked() {
                    self.discard();
                }
            });
        });
        ui.add_space(6.0);
    }

    fn banner(&mut self, ui: &mut Ui) {
        let text = match self.service {
            Service::NotInstalled => Some("The Foxhole Pro service isn't installed. Run the Foxhole Pro installer to set it up."),
            Service::Unreachable => Some("The Foxhole Pro service is running but not responding to the app."),
            Service::Retrying => Some("Foxhole Pro couldn't start and will try again shortly. Your internet connection isn't affected."),
            _ => None,
        };
        if let Some(t) = text {
            theme::card(ui, |ui| {
                ui.label(RichText::new(t).color(AMBER));
                if let Some(e) = &self.service_error {
                    ui.label(RichText::new(e).weak().small());
                }
            });
            ui.add_space(8.0);
        }
        if let Some(e) = &self.config_error {
            theme::card(ui, |ui| {
                ui.label(RichText::new("The settings file couldn't be read:").color(RED));
                ui.label(RichText::new(e).small());
            });
            ui.add_space(8.0);
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        self.handle_events();
        let ctx = ui.ctx().clone();
        #[cfg(debug_assertions)]
        if let Some(s) = &mut self.shooter {
            if let Some(tab) = s.step(&ctx) {
                self.tab = tab;
            }
        }
        if self.tab == Tab::Log {
            self.log.poll(&self.backend);
            ctx.request_repaint_after(Duration::from_millis(500));
        }
        if self.notice.as_ref().is_some_and(|(_, t)| t.elapsed() > Duration::from_secs(6)) {
            self.notice = None;
        }

        egui::Panel::left("nav").exact_size(200.0).resizable(false).show(ui, |ui| self.sidebar(ui));
        if self.dirty() || self.applying || self.apply_error.is_some() {
            egui::Panel::bottom("apply").show(ui, |ui| self.apply_bar(ui));
        }
        egui::CentralPanel::default().show(ui, |ui| {
            if let Some((n, _)) = &self.notice {
                ui.label(RichText::new(n).color(ACCENT));
            }
            if self.tab == Tab::Log {
                self.banner(ui);
                log::page(self, ui);
                return;
            }
            egui::ScrollArea::vertical().auto_shrink([false; 2]).show(ui, |ui| {
                // Caps the page width on big screens without widening it past the panel.
                ui.set_max_width(ui.available_width().min(980.0));
                self.banner(ui);
                if self.draft.is_none() && self.tab != Tab::Overview {
                    ui.spinner();
                    return;
                }
                match self.tab {
                    Tab::Overview => overview::page(self, ui),
                    Tab::Resolvers => resolvers::page(self, ui),
                    Tab::Lists => lists::page(self, ui),
                    Tab::Rules => rules::page(self, ui),
                    Tab::Settings => settings::page(self, ui),
                    Tab::Log => {}
                }
                ui.add_space(20.0);
            });
        });
    }
}

pub fn run(tab: Tab) -> anyhow::Result<()> {
    let icon = {
        let n = 64;
        let rgba = crate::fox::fox_rgba(n, crate::fox::ORANGE, crate::fox::tint(crate::fox::ORANGE, 0.75), true);
        egui::IconData { rgba, width: n, height: n }
    };
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(paths::APP_NAME)
            .with_app_id("foxholepro")
            .with_inner_size([1060.0, 720.0])
            .with_min_inner_size([760.0, 480.0])
            .with_icon(std::sync::Arc::new(icon)),
        #[cfg(windows)]
        renderer: eframe::Renderer::Wgpu,
        ..Default::default()
    };
    eframe::run_native(
        paths::APP_NAME,
        options,
        Box::new(move |cc| {
            #[cfg(windows)]
            crate::winapp::watch_exit_signal(cc.egui_ctx.clone());
            Ok(Box::new(App::new(cc, tab)))
        }),
    )
    .map_err(|e| anyhow::anyhow!("{e}"))
}

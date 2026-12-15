//! Talks to the service on worker threads, so the window never waits on it.

use anyhow::Result;
use foxhole_core::{
    config::{Config, Resolver},
    ipc::{Client, Request, Response, Status},
    paths, querylog,
    store::{self, ConfigUpdate},
    upstream::{self, Probe},
};
use std::{
    net::IpAddr,
    sync::mpsc::{self, Receiver, RecvTimeoutError, Sender},
    thread,
    time::{Duration, Instant},
};

pub enum Cmd {
    Status,
    QueryLog { after: u64 },
    ClearLog,
    GetConfig,
    Refresh,
    SetProtection(bool),
    Apply(Box<ConfigUpdate>),
    Probe { id: u64, resolver: Resolver, bootstrap: Vec<IpAddr> },
    CheckList { id: u64, url: String },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(not(windows), allow(dead_code))]
pub enum Service {
    /// Answering on the control channel.
    Running,
    Stopped,
    /// Couldn't start; trying again shortly.
    Retrying,
    Pending,
    NotInstalled,
    /// Should be running, but doesn't answer.
    Unreachable,
}

pub enum Event {
    Service { state: Service, status: Option<Box<Status>>, error: Option<String> },
    Log { entries: Vec<querylog::Entry>, enabled: bool },
    /// The settings, and whether they came from the running service (or were read from disk).
    Config { update: Box<ConfigUpdate>, live: bool },
    ConfigError(String),
    Applied(Result<(), String>),
    Protection(Result<(), String>),
    Probe { id: u64, result: Result<Probe, String> },
    ListChecked { id: u64, result: Result<usize, String> },
    Notice(String),
}

pub struct Backend {
    tx: Sender<Cmd>,
    pub rx: Receiver<Event>,
}

impl Backend {
    pub fn new(ctx: eframe::egui::Context) -> Self {
        let (tx, cmd_rx) = mpsc::channel();
        let (ev_tx, rx) = mpsc::channel();
        thread::spawn(move || worker(cmd_rx, Out { tx: ev_tx, ctx }));
        let b = Backend { tx, rx };
        b.send(Cmd::GetConfig);
        b.send(Cmd::Status);
        b
    }

    pub fn send(&self, c: Cmd) {
        let _ = self.tx.send(c);
    }
}

#[derive(Clone)]
struct Out {
    tx: Sender<Event>,
    ctx: eframe::egui::Context,
}

impl Out {
    fn send(&self, e: Event) {
        let _ = self.tx.send(e);
        self.ctx.request_repaint();
    }
}

/// Keeps one connection open and reconnects when it breaks.
struct Conn(Option<Client>);

impl Conn {
    fn call(&mut self, req: &Request) -> Result<Response> {
        if self.0.is_none() {
            self.0 = Some(Client::connect()?);
        }
        match self.0.as_mut().expect("connected").call(req) {
            Ok(r) => r.ok(),
            Err(e) => {
                self.0 = None;
                Err(e)
            }
        }
    }
}

const STATUS_EVERY: Duration = Duration::from_secs(2);

fn worker(rx: Receiver<Cmd>, out: Out) {
    let mut conn = Conn(None);
    let mut last_status = Instant::now();
    loop {
        let cmd = match rx.recv_timeout(STATUS_EVERY.saturating_sub(last_status.elapsed())) {
            Ok(c) => c,
            Err(RecvTimeoutError::Timeout) => Cmd::Status,
            Err(RecvTimeoutError::Disconnected) => return,
        };
        match cmd {
            Cmd::Status => {
                last_status = Instant::now();
                out.send(service_status(&mut conn));
            }
            Cmd::QueryLog { after } => {
                if let Ok(Response::QueryLog { entries, enabled }) = conn.call(&Request::QueryLog { after, limit: 2000 }) {
                    out.send(Event::Log { entries, enabled });
                }
            }
            Cmd::ClearLog => {
                if let Err(e) = conn.call(&Request::ClearQueryLog) {
                    out.send(Event::Notice(format!("Couldn't clear the log: {e:#}")));
                }
            }
            Cmd::GetConfig => out.send(get_config(&mut conn)),
            Cmd::Refresh => match conn.call(&Request::RefreshLists { force: true }) {
                Ok(_) => out.send(Event::Notice("Downloading the blocklists again…".into())),
                Err(e) => out.send(Event::Notice(format!("Couldn't start the update: {e:#}"))),
            },
            Cmd::SetProtection(on) => {
                let out = out.clone();
                thread::spawn(move || out.send(Event::Protection(set_protection(on).map_err(|e| format!("{e:#}")))));
            }
            Cmd::Apply(update) => {
                let out = out.clone();
                thread::spawn(move || out.send(Event::Applied(crate::apply::apply(*update).map_err(|e| format!("{e:#}")))));
            }
            Cmd::Probe { id, resolver, bootstrap } => {
                let out = out.clone();
                thread::spawn(move || {
                    let result = block_on(upstream::probe(&resolver, &bootstrap)).map_err(|e| format!("{e:#}"));
                    out.send(Event::Probe { id, result });
                });
            }
            Cmd::CheckList { id, url } => {
                let out = out.clone();
                thread::spawn(move || {
                    let result = block_on(check_list(&url)).map_err(|e| format!("{e:#}"));
                    out.send(Event::ListChecked { id, result });
                });
            }
        }
    }
}

fn block_on<T>(f: impl std::future::Future<Output = Result<T>>) -> Result<T> {
    tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(f)
}

/// Downloads a list the way the service would, and counts its rules.
async fn check_list(url: &str) -> Result<usize> {
    let client = reqwest::Client::builder().timeout(Duration::from_secs(60)).build()?;
    let text = foxhole_core::lists::fetch(&client, url).await?;
    Ok(count_rules(&text))
}

pub fn count_rules(text: &str) -> usize {
    let mut n = 0;
    foxhole_core::rules::for_each_rule(text, |_| n += 1);
    n
}

fn service_status(conn: &mut Conn) -> Event {
    #[cfg(windows)]
    {
        use foxhole_core::win::svc::{self, State};
        let state = match svc::state() {
            State::Running => Service::Running,
            State::Stopped => Service::Stopped,
            State::Retrying => Service::Retrying,
            State::Pending => Service::Pending,
            State::NotInstalled => Service::NotInstalled,
        };
        if state != Service::Running {
            conn.0 = None;
            return Event::Service { state, status: None, error: None };
        }
    }
    match conn.call(&Request::Status) {
        Ok(Response::Status { status }) => Event::Service { state: Service::Running, status: Some(status), error: None },
        Ok(_) => Event::Service { state: Service::Unreachable, status: None, error: Some("unexpected reply".into()) },
        Err(e) => {
            #[cfg(not(windows))]
            let state = Service::Stopped;
            #[cfg(windows)]
            let state = Service::Unreachable;
            Event::Service { state, status: None, error: Some(format!("{e:#}")) }
        }
    }
}

/// From the service if it's running; otherwise straight from the data folder, which everyone
/// can read.
fn get_config(conn: &mut Conn) -> Event {
    if let Ok(Response::Config { update }) = conn.call(&Request::GetConfig) {
        return Event::Config { update, live: true };
    }
    let path = paths::config_path();
    let config = if path.exists() {
        match Config::load(&path) {
            Ok(c) => c,
            Err(e) => return Event::ConfigError(format!("{e:#}")),
        }
    } else {
        Config::default()
    };
    Event::Config { update: Box::new(ConfigUpdate { config, custom_rules: store::load_custom_rules(), uploads: vec![] }), live: false }
}

#[cfg(windows)]
fn set_protection(on: bool) -> Result<()> {
    use foxhole_core::win::svc::{self, State};
    svc::control(on)?;
    // Starting reports RUNNING once port 53 is bound; give it time to settle.
    for _ in 0..75 {
        thread::sleep(Duration::from_millis(400));
        match svc::state() {
            State::Pending => continue,
            State::Retrying if on => anyhow::bail!("Foxhole Pro couldn't start; it will try again shortly. See the log for details."),
            _ => break,
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn set_protection(_on: bool) -> Result<()> {
    anyhow::bail!("Turning protection on and off needs the Windows service; run `foxholepro run` to test here.")
}

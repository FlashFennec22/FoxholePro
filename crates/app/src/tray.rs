//! The notification-area icon: shows protection status, toggles it, and opens the window.
//! Runs as the normal (unelevated) user; the installer grants users start/stop rights on the
//! service.

use crate::{fox, winapp};
#[cfg(updates)]
use crate::update::{self, Release, Version};
use foxhole_core::{
    ipc::{self, Request, Response},
    paths,
    win::{exit_event, svc, svc::State, wide},
};
use serde::Deserialize;
use std::{
    fs::OpenOptions,
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    process::Command,
    ptr, thread,
    time::Duration,
};
#[cfg(updates)]
use std::time::{SystemTime, UNIX_EPOCH};
#[cfg(updates)]
use std::sync::atomic::{AtomicBool, Ordering};
use tao::{
    event::Event,
    event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy},
};
use tray_icon::{
    menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem},
    Icon, MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent,
};
use windows_sys::Win32::{
    System::Threading::{WaitForSingleObject, INFINITE, SYNCHRONIZATION_SYNCHRONIZE},
    UI::WindowsAndMessaging::{AllowSetForegroundWindow, MessageBoxW, ASFW_ANY, MB_ICONWARNING, MB_OK, MB_SETFOREGROUND, MB_TOPMOST, MESSAGEBOX_STYLE},
};
#[cfg(updates)]
use windows_sys::Win32::UI::WindowsAndMessaging::{IDYES, MB_ICONINFORMATION, MB_ICONQUESTION, MB_YESNO};

#[cfg(updates)]
const UPDATE_CHECK_EVERY_SECS: u64 = 24 * 60 * 60;
/// The service's reason for not starting is cut to this length in the notice (the log has it all).
const MAX_REASON_CHARS: usize = 300;

#[derive(Clone, PartialEq)]
struct Counts {
    queries: u64,
    blocked: u64,
    domains: u64,
}

/// The note the service leaves in `start-failed.json` when it gives up trying to start.
#[derive(Deserialize, Clone, PartialEq)]
struct StartFailure {
    /// When it gave up (Unix seconds); tells one failure from the next.
    at: u64,
    attempts: u32,
    error: String,
}

#[derive(Clone, PartialEq)]
struct Snapshot {
    state: State,
    counts: Option<Counts>,
    /// Why protection is off, if it is off because the service couldn't start.
    failure: Option<StartFailure>,
}

enum UserEvent {
    Menu(MenuEvent),
    OpenWindow,
    Status(Snapshot),
    Error(String),
    #[cfg(updates)]
    UpdateAvailable(Release),
    #[cfg(updates)]
    UpdateBusy(bool),
    /// The installer asked every copy of the app to exit.
    Quit,
}

fn read_start_failure() -> Option<StartFailure> {
    serde_json::from_str(&std::fs::read_to_string(paths::start_failure_path()).ok()?).ok()
}

fn snapshot(conn: &mut Option<ipc::Client>) -> Snapshot {
    let state = svc::state();
    let mut counts = None;
    if state == State::Running {
        if conn.is_none() {
            *conn = ipc::Client::connect().ok();
        }
        match conn.as_mut().map(|c| c.call(&Request::Status)) {
            Some(Ok(Response::Status { status: s })) => {
                counts = Some(Counts { queries: s.queries, blocked: s.blocked, domains: s.blocked_domains })
            }
            _ => *conn = None,
        }
    } else {
        *conn = None;
    }
    // The service removes the note once it starts; while it is still trying, an old one is stale.
    let failure = if state == State::Stopped { read_start_failure() } else { None };
    Snapshot { state, counts, failure }
}

/// Blocks until dismissed, so call it from a worker thread, never the event loop.
fn message_box(text: &str, style: MESSAGEBOX_STYLE) -> i32 {
    let text = wide(text);
    let title = wide(paths::APP_NAME);
    unsafe { MessageBoxW(ptr::null_mut(), text.as_ptr(), title.as_ptr(), style | MB_SETFOREGROUND | MB_TOPMOST) }
}

/// Tells the user, once per failure, that the service gave up trying to start. The menu keeps
/// saying so afterwards. Per user (HKCU), so everyone who signs in gets to hear about it.
fn notify_start_failure(failure: &StartFailure) {
    let shown = winapp::settings().and_then(|k| k.get_value::<u64, _>("LastStartFailureShown").ok());
    if shown == Some(failure.at) {
        return;
    }
    winapp::set_setting("LastStartFailureShown", &failure.at);
    let reason = match failure.error.char_indices().nth(MAX_REASON_CHARS) {
        Some((cut, _)) => format!("{}…", &failure.error[..cut]),
        None => failure.error.clone(),
    };
    let text = format!(
        "Foxhole Pro couldn't start, so ads and trackers aren't being blocked. Your internet connection isn't affected.\n\n\
         Reason: {reason}\n\n\
         It tried {} times. To try again, click the Foxhole Pro icon and choose \"Turn protection on\". \
         Details are in {}.",
        failure.attempts,
        paths::log_path().display()
    );
    thread::spawn(move || {
        message_box(&text, MB_OK | MB_ICONWARNING);
    });
}

/// Start/stop on a worker thread (stopping can take a few seconds), then publish the new state.
fn spawn_action(proxy: EventLoopProxy<UserEvent>, start: bool) {
    thread::spawn(move || {
        if let Err(e) = svc::control(start) {
            let _ = proxy.send_event(UserEvent::Error(e.to_string()));
        }
        for _ in 0..30 {
            thread::sleep(Duration::from_millis(400));
            if svc::state() != State::Pending {
                break;
            }
        }
        let _ = proxy.send_event(UserEvent::Status(snapshot(&mut None)));
    });
}

fn open_window() {
    let Ok(exe) = std::env::current_exe() else { return };
    // Lets the window (or the copy already open) come to the front.
    unsafe { AllowSetForegroundWindow(ASFW_ANY) };
    let _ = Command::new(exe).arg("--window").spawn();
}

fn fmt_num(n: u64) -> String {
    crate::window::theme::fmt_num(n)
}

#[cfg(updates)]
fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// The fox in `rgb` with a lighter muzzle. `on`: eyes open; otherwise shut, so the state shows
/// by more than colour alone (green and red are easy to confuse).
fn make_icon(rgb: [u8; 3], on: bool) -> Icon {
    const N: u32 = 32;
    Icon::from_rgba(fox::fox_rgba(N, rgb, fox::tint(rgb, 0.6), on), N, N).expect("valid icon buffer")
}

// ---------- update checks (settings in HKCU\Software\FoxholePro) ----------

#[cfg(updates)]
mod updates {
    use super::*;

    fn update_check_due() -> bool {
        let last = winapp::settings().and_then(|k| k.get_value::<u64, _>("LastUpdateCheck").ok()).unwrap_or(0);
        let now = now_secs();
        now < last || now - last >= UPDATE_CHECK_EVERY_SECS // `now < last`: the clock was set back
    }

    /// One update check or install at a time (an automatic prompt can be open while the menu is clicked).
    static UPDATE_BUSY: AtomicBool = AtomicBool::new(false);

    pub struct UpdateGuard;

    impl UpdateGuard {
        pub fn take() -> Option<Self> {
            (!UPDATE_BUSY.swap(true, Ordering::AcqRel)).then_some(UpdateGuard)
        }
    }

    impl Drop for UpdateGuard {
        fn drop(&mut self) {
            UPDATE_BUSY.store(false, Ordering::Release);
        }
    }

    /// Worker thread. `manual`: the user asked, so always answer, even "up to date" or an error.
    pub fn check_for_updates(proxy: &EventLoopProxy<UserEvent>, manual: bool) {
        let current = Version::current();
        let release = match update::latest() {
            Ok(r) => r,
            Err(e) => {
                if manual {
                    message_box(&format!("Couldn't check for updates.\n\n{e:#}"), MB_OK | MB_ICONWARNING);
                }
                return;
            }
        };
        winapp::set_setting("LastUpdateCheck", &now_secs());
        if release.version <= current {
            if manual {
                message_box(&format!("Foxhole Pro is up to date (version {current})."), MB_OK | MB_ICONINFORMATION);
            }
            return;
        }
        let _ = proxy.send_event(UserEvent::UpdateAvailable(release.clone()));
        // Pop up once per version on our own; after that the menu item is the reminder.
        let seen = release.version.to_string();
        let prompted = winapp::settings().and_then(|k| k.get_value::<String, _>("LastPromptedVersion").ok());
        if manual || prompted.as_deref() != Some(seen.as_str()) {
            winapp::set_setting("LastPromptedVersion", &seen);
            if ask_to_install(&release) {
                install(proxy, &release);
            }
        }
    }

    fn ask_to_install(release: &Release) -> bool {
        let notes = if release.notes.is_empty() { String::new() } else { format!("What's new:\n{}\n\n", release.notes) };
        let action = "Download and install it now? Windows will ask for permission to make changes.";
        let text = format!("Foxhole Pro {} is available. You have {}.\n\n{notes}{action}", release.version, Version::current());
        message_box(&text, MB_YESNO | MB_ICONQUESTION) == IDYES
    }

    /// Worker thread. Downloads, verifies and starts the installer, which then closes this app.
    pub fn install(proxy: &EventLoopProxy<UserEvent>, release: &Release) {
        let _ = proxy.send_event(UserEvent::UpdateBusy(true));
        // `run` returns false if the UAC prompt was declined; nothing to report then.
        if let Err(e) = update::download(release, &paths::local_dir().join("updates")).and_then(|i| i.run()) {
            message_box(&format!("Couldn't install the update.\n\n{e:#}"), MB_OK | MB_ICONWARNING);
        }
        let _ = proxy.send_event(UserEvent::UpdateBusy(false));
    }

    pub fn spawn_daily_check(proxy: EventLoopProxy<UserEvent>) {
        thread::spawn(move || {
            // Give the network a minute after sign-in before the first check.
            thread::sleep(Duration::from_secs(60));
            loop {
                if winapp::auto_update_enabled() && update_check_due() {
                    if let Some(_busy) = UpdateGuard::take() {
                        check_for_updates(&proxy, false);
                    }
                }
                thread::sleep(Duration::from_secs(60 * 60));
            }
        });
    }
}

pub fn run() {
    // Single instance: hold an exclusive lock file for the life of the process.
    let Ok(_lock) = OpenOptions::new().write(true).create(true).truncate(false).share_mode(0).open(paths::local_dir().join("tray.lock")) else {
        // Already running: the user probably wants the window.
        open_window();
        return;
    };

    // First launch ever: start with Windows by default (it can be turned off in the window).
    let marker = paths::local_dir().join("tray-initialized");
    if !marker.exists() {
        winapp::set_autostart(true);
        let _ = std::fs::write(&marker, b"1");
    }

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();
    {
        let p = proxy.clone();
        MenuEvent::set_event_handler(Some(move |e| {
            let _ = p.send_event(UserEvent::Menu(e));
        }));
        let p = proxy.clone();
        TrayIconEvent::set_event_handler(Some(move |e| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = e {
                let _ = p.send_event(UserEvent::OpenWindow);
            }
        }));
    }

    let status_item = MenuItem::new("Checking…", false, None);
    let counts_item = MenuItem::new("", false, None);
    let open_item = MenuItem::new("Open Foxhole Pro", true, None);
    let toggle_item = MenuItem::new("Please wait…", false, None);
    let log_item = MenuItem::new("Query log", true, None);
    let autostart_item = CheckMenuItem::new("Start with Windows", true, winapp::autostart_enabled(), None);
    #[cfg(updates)]
    let update_item = MenuItem::new("Check for updates", true, None);
    let quit_item = MenuItem::new("Quit tray icon", true, None);

    let menu = Menu::new();
    menu.append_items(&[&status_item, &counts_item, &PredefinedMenuItem::separator(), &open_item, &toggle_item, &log_item, &PredefinedMenuItem::separator(), &autostart_item])
        .expect("building menu");
    #[cfg(updates)]
    menu.append(&update_item).expect("building menu");
    menu.append_items(&[&PredefinedMenuItem::separator(), &quit_item]).expect("building menu");

    let open_id = open_item.id().clone();
    let toggle_id = toggle_item.id().clone();
    let log_id = log_item.id().clone();
    let autostart_id = autostart_item.id().clone();
    #[cfg(updates)]
    let update_id = update_item.id().clone();
    let quit_id = quit_item.id().clone();

    // Drawn once up front; cloning an Icon shares the same handle.
    let icon_on = make_icon(fox::GREEN, true);
    let icon_off = make_icon(fox::GREY, false);
    let icon_working = make_icon(fox::AMBER, false);
    let icon_missing = make_icon(fox::RED, false);

    let mut tray = Some(
        TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_menu_on_left_click(false)
            .with_tooltip(paths::APP_NAME)
            .with_icon(icon_off.clone())
            .build()
            .expect("creating tray icon"),
    );

    // Exit when the installer/uninstaller asks (it needs to replace or delete this exe).
    if let Ok(ev) = exit_event::open(SYNCHRONIZATION_SYNCHRONIZE) {
        let p = proxy.clone();
        thread::spawn(move || {
            unsafe { WaitForSingleObject(ev.as_raw_handle(), INFINITE) };
            let _ = p.send_event(UserEvent::Quit);
        });
    }

    // Poll the service every 3 s; only notify the UI when something changed.
    {
        let p = proxy.clone();
        thread::spawn(move || {
            let mut conn = None;
            let mut last: Option<Snapshot> = None;
            loop {
                let snap = snapshot(&mut conn);
                if last.as_ref() != Some(&snap) {
                    let _ = p.send_event(UserEvent::Status(snap.clone()));
                    last = Some(snap);
                }
                thread::sleep(Duration::from_secs(3));
            }
        });
    }

    #[cfg(updates)]
    updates::spawn_daily_check(proxy.clone());

    let mut current = State::Pending;
    // The state whose icon is showing; the counts change every few seconds, the icon rarely.
    let mut shown: Option<State> = None;
    #[cfg(updates)]
    let mut available: Option<Release> = None;
    #[cfg(updates)]
    let update_text = |available: &Option<Release>| match available {
        Some(r) => format!("Install Foxhole Pro {}…", r.version),
        None => "Check for updates".to_string(),
    };

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        let Event::UserEvent(ev) = event else { return };
        // Dropping the TrayIcon removes it from the notification area right away.
        let Some(icon) = tray.as_ref() else { return };

        match ev {
            UserEvent::Status(snap) => {
                current = snap.state;
                let (img, tip, status, toggle, enabled) = match snap.state {
                    State::Running => (&icon_on, "Foxhole Pro — protection on", "Protection on".to_string(), "Turn protection off", true),
                    State::Stopped => (
                        &icon_off,
                        "Foxhole Pro — protection off",
                        if snap.failure.is_some() { "Protection off — Foxhole Pro couldn't start" } else { "Protection off" }.to_string(),
                        "Turn protection on",
                        true,
                    ),
                    State::Retrying => (&icon_working, "Foxhole Pro — couldn't start, trying again", "Couldn't start — trying again shortly".to_string(), "Stop trying", true),
                    State::Pending => (&icon_working, "Foxhole Pro — working…", "Working…".to_string(), "Please wait…", false),
                    State::NotInstalled => (&icon_missing, "Foxhole Pro — not installed", "Not installed — run the Foxhole Pro installer".to_string(), "Turn protection on", false),
                };
                if shown != Some(snap.state) {
                    let _ = icon.set_icon(Some(img.clone()));
                    shown = Some(snap.state);
                }
                let _ = icon.set_tooltip(Some(tip));
                status_item.set_text(status);
                counts_item.set_text(match &snap.counts {
                    Some(c) if c.queries > 0 => format!("Blocked {} of {} queries ({}%)", fmt_num(c.blocked), fmt_num(c.queries), c.blocked * 100 / c.queries),
                    Some(c) => format!("{} domains on your blocklists", fmt_num(c.domains)),
                    None => String::new(),
                });
                toggle_item.set_text(toggle);
                toggle_item.set_enabled(enabled);
                if let Some(failure) = &snap.failure {
                    notify_start_failure(failure);
                }
            }
            UserEvent::OpenWindow => open_window(),
            UserEvent::Quit => {
                tray = None;
                *control_flow = ControlFlow::Exit;
            }
            UserEvent::Error(msg) => status_item.set_text(format!("Couldn't change protection: {msg}")),
            #[cfg(updates)]
            UserEvent::UpdateAvailable(release) => {
                available = Some(release);
                if update_item.is_enabled() {
                    update_item.set_text(update_text(&available));
                }
            }
            #[cfg(updates)]
            UserEvent::UpdateBusy(busy) => {
                update_item.set_enabled(!busy);
                update_item.set_text(if busy { "Downloading update…".to_string() } else { update_text(&available) });
            }
            UserEvent::Menu(me) => {
                if me.id == open_id {
                    open_window();
                } else if me.id == log_id {
                    let Ok(exe) = std::env::current_exe() else { return };
                    unsafe { AllowSetForegroundWindow(ASFW_ANY) };
                    let _ = Command::new(exe).args(["--window", "--tab", "log"]).spawn();
                } else if me.id == toggle_id {
                    let start = match current {
                        State::Stopped => true,
                        // Stopping it while it waits to try again calls the retries off.
                        State::Running | State::Retrying => false,
                        _ => return,
                    };
                    toggle_item.set_enabled(false);
                    status_item.set_text("Working…");
                    spawn_action(proxy.clone(), start);
                } else if me.id == autostart_id {
                    winapp::set_autostart(autostart_item.is_checked());
                } else if me.id == quit_id {
                    tray = None;
                    *control_flow = ControlFlow::Exit;
                }
                #[cfg(updates)]
                if me.id == update_id {
                    // Clicking "Install Foxhole Pro x.y.z…" is the user's yes; otherwise check now.
                    let p = proxy.clone();
                    let release = available.clone();
                    thread::spawn(move || {
                        let Some(_busy) = updates::UpdateGuard::take() else { return };
                        match release {
                            Some(r) => updates::install(&p, &r),
                            None => updates::check_for_updates(&p, true),
                        }
                    });
                }
            }
        }
    });
}

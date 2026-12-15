//! `foxholepro-app.exe`: the notification-area icon, and (with `--window`) the Foxhole Pro window.
//! Runs as the signed-in user, never elevated. The tray icon is what starts at sign-in; it opens
//! the window as a separate process, so the window's memory is given back when it closes.
#![cfg_attr(windows, windows_subsystem = "windows")]

mod apply;
mod backend;
mod fox;
#[cfg(windows)]
mod tray;
#[cfg(all(windows, updates))]
mod update;
#[cfg(windows)]
mod winapp;
mod window;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let tab = args
        .iter()
        .position(|a| a == "--tab")
        .and_then(|i| args.get(i + 1))
        .and_then(|t| window::Tab::parse(t))
        .unwrap_or(window::Tab::Overview);

    #[cfg(windows)]
    {
        if !args.iter().any(|a| a == "--window") {
            tray::run();
            return;
        }
        if !winapp::claim_window() {
            return;
        }
    }
    if let Err(e) = window::run(tab) {
        eprintln!("Foxhole Pro: {e:#}");
        std::process::exit(1);
    }
}

//! Windows integration shared by the tray icon and the window: per-user settings in the
//! registry, the installer's exit signal, and keeping to one window.

use foxhole_core::win::{exit_event, wide};
use std::{os::windows::io::AsRawHandle, ptr, thread};
use windows_sys::Win32::{
    Foundation::{GetLastError, ERROR_ALREADY_EXISTS},
    System::Threading::{CreateMutexW, WaitForSingleObject, INFINITE, SYNCHRONIZATION_SYNCHRONIZE},
    UI::WindowsAndMessaging::{FindWindowW, IsIconic, SetForegroundWindow, ShowWindow, SW_RESTORE},
};
use winreg::{enums::HKEY_CURRENT_USER, RegKey};

const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
/// Must match the service's `winctl::RUN_VALUE`, which the uninstaller removes.
const RUN_VALUE: &str = "FoxholePro";
/// Per-user app settings.
const SETTINGS_KEY: &str = r"Software\FoxholePro";

pub fn autostart_enabled() -> bool {
    RegKey::predef(HKEY_CURRENT_USER).open_subkey(RUN_KEY).and_then(|k| k.get_value::<String, _>(RUN_VALUE)).is_ok()
}

pub fn set_autostart(on: bool) {
    let Ok((key, _)) = RegKey::predef(HKEY_CURRENT_USER).create_subkey(RUN_KEY) else { return };
    if on {
        let Ok(exe) = std::env::current_exe() else { return };
        let _ = key.set_value(RUN_VALUE, &format!("\"{}\"", exe.display()));
    } else {
        let _ = key.delete_value(RUN_VALUE);
    }
}

pub fn settings() -> Option<RegKey> {
    RegKey::predef(HKEY_CURRENT_USER).create_subkey(SETTINGS_KEY).ok().map(|(k, _)| k)
}

pub fn set_setting(name: &str, value: &impl winreg::types::ToRegValue) {
    if let Some(k) = settings() {
        let _ = k.set_value(name, value);
    }
}

#[cfg_attr(not(updates), allow(dead_code))]
pub fn auto_update_enabled() -> bool {
    settings().and_then(|k| k.get_value::<u32, _>("CheckForUpdates").ok()) != Some(0)
}

/// Closes the window when the installer asks every copy of the app to exit.
pub fn watch_exit_signal(ctx: eframe::egui::Context) {
    if let Ok(ev) = exit_event::open(SYNCHRONIZATION_SYNCHRONIZE) {
        thread::spawn(move || {
            unsafe { WaitForSingleObject(ev.as_raw_handle(), INFINITE) };
            ctx.send_viewport_cmd(eframe::egui::ViewportCommand::Close);
            ctx.request_repaint();
        });
    }
}

/// True if this process should open the window; false if one is already open, in which case it
/// is brought to the front. The mutex is held for the life of the process.
pub fn claim_window() -> bool {
    let name = wide(r"Local\FoxholeProWindow");
    let h = unsafe { CreateMutexW(ptr::null(), 0, name.as_ptr()) };
    if h.is_null() || unsafe { GetLastError() } != ERROR_ALREADY_EXISTS {
        return true; // first window (or no mutex at all: open one anyway)
    }
    let title = wide(foxhole_core::paths::APP_NAME);
    let w = unsafe { FindWindowW(ptr::null(), title.as_ptr()) };
    if !w.is_null() {
        unsafe {
            if IsIconic(w) != 0 {
                ShowWindow(w, SW_RESTORE);
            }
            SetForegroundWindow(w);
        }
    }
    false
}

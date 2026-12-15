//! Where Foxhole Pro keeps things, and the names it is known by.

use std::path::PathBuf;

pub const APP_NAME: &str = "Foxhole Pro";
/// Folder name under %ProgramData% (and %LOCALAPPDATA% for per-user state).
pub const DIR_NAME: &str = "FoxholePro";
/// Windows service name. Never change it: the installer and upgrades find the service by it.
pub const SERVICE_NAME: &str = "FoxholePro";
/// The service exe and the user-facing app exe, both installed in the same folder.
pub const SERVICE_EXE: &str = "foxholepro.exe";
pub const APP_EXE: &str = "foxholepro-app.exe";
/// Windows named pipe the service answers control requests on.
#[cfg(windows)]
pub const PIPE_NAME: &str = r"\\.\pipe\FoxholePro";

/// %ProgramData%\FoxholePro: the service runs as LocalSystem, so it uses a machine-wide location.
/// Only SYSTEM and Administrators can write there (see the service's `datadir` module).
///
/// Off Windows (development only) it is `$FOXHOLEPRO_DATA`, or `./foxholepro-data`.
pub fn data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
            .join(DIR_NAME)
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("FOXHOLEPRO_DATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("./foxholepro-data"))
    }
}

pub fn config_path() -> PathBuf {
    data_dir().join("config.toml")
}

/// The user's own rules, in AdGuard syntax. Kept out of config.toml because it can be long.
pub fn custom_rules_path() -> PathBuf {
    data_dir().join("custom-rules.txt")
}

pub fn lists_dir() -> PathBuf {
    data_dir().join("lists")
}

/// Cached copy of a downloaded list, or the content of an imported one. `id` is validated by
/// `config::valid_list_id`, so it is always a plain file name.
pub fn list_path(id: &str) -> PathBuf {
    lists_dir().join(format!("{id}.txt"))
}

pub fn log_path() -> PathBuf {
    data_dir().join("foxholepro.log")
}

/// Left by the service when it gives up trying to start; the tray icon shows it once.
pub fn start_failure_path() -> PathBuf {
    data_dir().join("start-failed.json")
}

/// Per-user state of the app (tray lock, pending UAC requests, downloaded updates).
pub fn local_dir() -> PathBuf {
    #[cfg(windows)]
    let base = std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    #[cfg(not(windows))]
    let base = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))
        .unwrap_or_else(std::env::temp_dir);
    let d = base.join(DIR_NAME);
    let _ = std::fs::create_dir_all(&d);
    d
}

/// The control socket off Windows (development only).
#[cfg(not(windows))]
pub fn socket_path() -> PathBuf {
    data_dir().join("control.sock")
}

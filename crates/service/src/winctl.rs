//! Service registration and control through the Service Control Manager. Copying files, the
//! Installed-apps entry and removal are the installer's job (installer/foxholepro.iss); it calls
//! the hidden `install-service`, `prepare-upgrade` and `uninstall-service` commands below.

use crate::{migrate, service};
use anyhow::{bail, Context, Result};
use foxhole_core::{
    config::Config,
    paths::{APP_EXE, SERVICE_NAME},
    sysdns,
    win::{exit_event, shell, svc, svc::State, with_descriptor},
};
use std::{
    ffi::OsString,
    io,
    mem::size_of,
    os::windows::io::AsRawHandle,
    path::PathBuf,
    ptr,
    time::{Duration, Instant},
};
use windows_service::{
    service::{
        Service, ServiceAccess, ServiceAction, ServiceActionType, ServiceErrorControl, ServiceFailureActions,
        ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceType,
    },
    service_manager::{ServiceManager, ServiceManagerAccess},
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, INVALID_HANDLE_VALUE},
    Security::DACL_SECURITY_INFORMATION,
    System::{
        Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS},
        Services::{ChangeServiceConfigW, SetServiceObjectSecurity, SERVICE_AUTO_START, SERVICE_DEMAND_START, SERVICE_NO_CHANGE},
        Threading::{ResetEvent, SetEvent, EVENT_MODIFY_STATE, SYNCHRONIZATION_SYNCHRONIZE},
    },
};
use winreg::{enums::{HKEY_CURRENT_USER, KEY_SET_VALUE}, RegKey};

const DISPLAY_NAME: &str = "Foxhole Pro DNS Ad Blocker";
/// Inno Setup's uninstaller, next to the installed exes.
const UNINSTALLER_EXE: &str = "unins000.exe";
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
/// The app's autostart value under RUN_KEY (the app writes it).
pub const RUN_VALUE: &str = "FoxholePro";

/// Service ACL: SYSTEM + Administrators keep full control; interactive users may query,
/// START and STOP the service (so the app can toggle it without UAC) but NOT change its config.
const SERVICE_SDDL: &str = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWRPWPLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";

fn open(access: ServiceAccess) -> Option<Service> {
    svc::open(access)
}

pub fn status() -> State {
    svc::state()
}

fn wait_for(target: State, secs: u64) -> bool {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < deadline {
        if status() == target {
            return true;
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    status() == target
}

/// Waits (up to `secs`) for a start or stop in progress to finish, and returns the outcome.
fn wait_settled(secs: u64) -> State {
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        let s = status();
        if s != State::Pending || Instant::now() >= deadline {
            return s;
        }
        std::thread::sleep(Duration::from_millis(300));
    }
}

/// Stops the service if it is running. Returns false if it is still running afterwards.
fn stop() -> bool {
    if let Some(svc) = open(ServiceAccess::STOP | ServiceAccess::QUERY_STATUS) {
        if wait_settled(15) != State::Stopped {
            let _ = svc.stop();
            return wait_for(State::Stopped, 15);
        }
    }
    true
}

/// Switches between automatic start (protection on at boot) and manual start (stays off).
fn set_auto_start(svc: &Service, auto: bool) -> Result<()> {
    let start = if auto { SERVICE_AUTO_START } else { SERVICE_DEMAND_START };
    let ok = unsafe {
        ChangeServiceConfigW(
            svc.raw_handle() as _, SERVICE_NO_CHANGE, start, SERVICE_NO_CHANGE,
            ptr::null(), ptr::null(), ptr::null_mut(), ptr::null(), ptr::null(), ptr::null(), ptr::null(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error()).context("changing the service start type");
    }
    Ok(())
}

fn set_security(svc: &Service, sddl: &str) -> io::Result<()> {
    with_descriptor(sddl, |sd| {
        if unsafe { SetServiceObjectSecurity(svc.raw_handle() as _, DACL_SECURITY_INFORMATION, sd) } == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    })
}

fn app_running() -> bool {
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE {
        return false;
    }
    let mut e: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    e.dwSize = size_of::<PROCESSENTRY32W>() as u32;
    let mut found = false;
    let mut more = unsafe { Process32FirstW(snap, &mut e) } != 0;
    while more && !found {
        let len = e.szExeFile.iter().position(|&c| c == 0).unwrap_or(e.szExeFile.len());
        found = String::from_utf16_lossy(&e.szExeFile[..len]).eq_ignore_ascii_case(APP_EXE);
        more = unsafe { Process32NextW(snap, &mut e) } != 0;
    }
    unsafe { CloseHandle(snap) };
    found
}

/// Asks every running copy of the app (tray icons and windows, any user, any session) to exit,
/// and waits up to 5 s for them. Returns false if one is still running.
pub fn close_apps() -> bool {
    if !app_running() {
        return true;
    }
    let ev = match exit_event::open(EVENT_MODIFY_STATE | SYNCHRONIZATION_SYNCHRONIZE) {
        Ok(ev) => ev,
        Err(e) => {
            tracing::warn!(error = %e, "cannot signal the app to exit");
            return false;
        }
    };
    unsafe { SetEvent(ev.as_raw_handle()) };
    let deadline = Instant::now() + Duration::from_secs(5);
    while app_running() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(200));
    }
    // Reset so an app started later (e.g. right after an upgrade) doesn't exit immediately.
    unsafe { ResetEvent(ev.as_raw_handle()) };
    !app_running()
}

/// The folder holding the installed exes (wherever the installer put them).
pub fn exe_dir() -> Result<PathBuf> {
    Ok(std::env::current_exe()?.parent().context("exe has no parent folder")?.to_path_buf())
}

/// Start the app's tray icon (best effort). Call from a NON-elevated process so it runs as the user.
pub fn launch_app() {
    if let Ok(p) = exe_dir().map(|d| d.join(APP_EXE)) {
        if p.exists() {
            let _ = shell::shell_execute("open", &p, "", true);
        }
    }
}

/// Opens the uninstaller (it asks for administrator rights itself).
pub fn run_uninstaller() -> Result<()> {
    let p = exe_dir()?.join(UNINSTALLER_EXE);
    if !p.exists() {
        bail!("uninstaller not found; remove Foxhole Pro from Settings > Apps > Installed apps instead");
    }
    shell::shell_execute("open", &p, "", true).context("starting the uninstaller")?;
    Ok(())
}

/// Installer, after copying files: (re)register the service for this exe and start it, unless
/// `off` (an upgrade of an install whose protection was turned off).
pub fn install_service(off: bool) -> Result<()> {
    // A fresh install takes over an old Foxhole's settings (its uninstaller has already run).
    if !foxhole_core::paths::config_path().exists() {
        if let Err(e) = migrate::import_foxhole() {
            tracing::warn!(error = %format!("{e:#}"), "couldn't import settings from Foxhole; starting with the defaults");
        }
    }
    Config::load_or_create()?; // validates / creates config before we start
    let info = ServiceInfo {
        name: SERVICE_NAME.into(),
        display_name: DISPLAY_NAME.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: if off { ServiceStartType::OnDemand } else { ServiceStartType::AutoStart },
        error_control: ServiceErrorControl::Normal,
        executable_path: std::env::current_exe()?,
        launch_arguments: vec!["service".into()],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };
    // ALL_ACCESS because setting the service's DACL needs WRITE_DAC, which ServiceAccess doesn't name.
    let access = ServiceAccess::ALL_ACCESS;
    let svc = match open(access) {
        Some(svc) => {
            svc.change_config(&info).context("updating the service")?;
            svc
        }
        None => ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)
            .and_then(|m| m.create_service(&info, access))
            .context("creating the service")?,
    };
    if let Err(e) = set_security(&svc, SERVICE_SDDL) {
        tracing::warn!(error = %e, "could not set service permissions; the app may need admin rights to toggle protection");
    }
    let _ = svc.set_description("Local DNS resolver that blocks ads and trackers and forwards everything else over DNS-over-HTTPS.");
    // If the process ever dies, restart it quickly so DNS never stays pointed at a dead resolver.
    let restart = |secs| ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(secs) };
    let _ = svc.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86400)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![restart(2), restart(5), restart(30)]),
    });
    drop(svc);
    tracing::info!(off, "service registered");
    if off {
        Ok(())
    } else {
        turn_on()
    }
}

/// Installer, before replacing files on an upgrade: close the app and stop the service.
pub fn prepare_upgrade() -> Result<()> {
    // The app first, so it can't restart the service in between.
    if !close_apps() {
        tracing::warn!("the app is still running");
    }
    if !stop() {
        bail!("the Foxhole Pro service didn't stop"); // the service restores DNS as it stops
    }
    Ok(())
}

/// Uninstaller, before deleting files: stop, restore DNS, remove the service and autostart entry.
pub fn uninstall_service() -> Result<()> {
    close_apps();
    if let Err(e) = turn_off() {
        tracing::warn!(error = %format!("{e:#}"), "problem turning protection off; removing the service anyway");
    }
    if let Ok(run) = RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(RUN_KEY, KEY_SET_VALUE) {
        let _ = run.delete_value(RUN_VALUE);
    }
    if let Some(svc) = open(ServiceAccess::DELETE) {
        svc.delete().context("deleting the service")?;
        drop(svc); // the service disappears once the last handle is closed
        let deadline = Instant::now() + Duration::from_secs(5);
        while status() != State::NotInstalled && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(300));
        }
    }
    tracing::info!("service removed");
    Ok(())
}

/// Enables autostart and (re)starts the service, so edits to config.toml take effect.
pub fn turn_on() -> Result<()> {
    let Some(svc) = open(ServiceAccess::CHANGE_CONFIG | ServiceAccess::START) else {
        bail!("Foxhole Pro isn't installed. Run the installer (FoxholePro-Setup-*.exe) first.");
    };
    set_auto_start(&svc, true)?;
    if !stop() {
        bail!("the Foxhole Pro service didn't stop; try again in a moment");
    }
    let started = svc.start::<OsString>(&[]);
    // The service reports RUNNING only once it is listening on port 53, and stops if it can't.
    let outcome = wait_settled(30);
    if outcome == State::Retrying {
        bail!("Foxhole Pro couldn't start. It will try again a few times over the next few minutes; \
               `foxholepro off` stops that. See %ProgramData%\\FoxholePro\\foxholepro.log");
    }
    if outcome != State::Running {
        let why = started.err().map(|e| format!("\n{e}")).unwrap_or_default();
        bail!("the service did not start. See %ProgramData%\\FoxholePro\\foxholepro.log{why}");
    }
    Ok(())
}

/// Best effort: even if one step fails, the others (above all restoring DNS) still run.
pub fn turn_off() -> Result<()> {
    let mut result = Ok(());
    if let Some(svc) = open(ServiceAccess::CHANGE_CONFIG) {
        result = set_auto_start(&svc, false); // stay off across reboots
        if !stop() {
            result = result.and(Err(anyhow::anyhow!("the Foxhole Pro service didn't stop")));
        }
    }
    let restored = sysdns::restore(); // idempotent safety net in case the service died uncleanly
    // Off on purpose now, so an earlier "couldn't start" is no longer news.
    service::clear_start_failure();
    result.and(restored)
}

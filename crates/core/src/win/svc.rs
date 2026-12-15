//! Querying, starting and stopping the service as a normal user. The installer grants
//! interactive users start/stop (not reconfigure) rights on it.

use crate::paths::SERVICE_NAME;
use std::ffi::OsString;
use windows_service::{
    service::{Service, ServiceAccess, ServiceState},
    service_manager::{ServiceManager, ServiceManagerAccess},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    NotInstalled,
    Running,
    Stopped,
    /// It couldn't start and is waiting to try again (the service reports this as PAUSED).
    Retrying,
    /// Starting or stopping.
    Pending,
}

pub fn open(access: ServiceAccess) -> Option<Service> {
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).ok()?;
    mgr.open_service(SERVICE_NAME, access).ok()
}

pub fn state() -> State {
    let Some(svc) = open(ServiceAccess::QUERY_STATUS) else { return State::NotInstalled };
    match svc.query_status().map(|s| s.current_state) {
        Ok(ServiceState::Running) => State::Running,
        Ok(ServiceState::Stopped) => State::Stopped,
        Ok(ServiceState::Paused) => State::Retrying,
        Ok(_) => State::Pending,
        Err(_) => State::NotInstalled,
    }
}

/// The service's process id, while it has one.
pub fn pid() -> Option<u32> {
    open(ServiceAccess::QUERY_STATUS)?.query_status().ok()?.process_id.filter(|&p| p != 0)
}

/// Starts (true) or stops (false) the service without waiting for it to get there.
pub fn control(start: bool) -> windows_service::Result<()> {
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let svc = mgr.open_service(SERVICE_NAME, ServiceAccess::START | ServiceAccess::STOP | ServiceAccess::QUERY_STATUS)?;
    if start {
        svc.start::<OsString>(&[])
    } else {
        svc.stop().map(|_| ())
    }
}

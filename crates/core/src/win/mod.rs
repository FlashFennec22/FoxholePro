//! Windows helpers shared by the service, the CLI and the app.

pub mod pipe;
pub mod shell;
pub mod svc;

use std::{io, ptr};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::{
        Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
        PSECURITY_DESCRIPTOR,
    },
};

/// NUL-terminated UTF-16, for Win32 calls.
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// Runs `f` with a security descriptor built from `sddl`, freeing it afterwards.
pub fn with_descriptor<T>(sddl: &str, f: impl FnOnce(PSECURITY_DESCRIPTOR) -> io::Result<T>) -> io::Result<T> {
    let sddl = wide(sddl);
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, ptr::null_mut()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let r = f(sd);
    unsafe { LocalFree(sd) };
    r
}

pub mod exit_event {
    //! The app's exit signal. Before foxholepro-app.exe can be replaced or deleted, every running
    //! copy (tray icon or window, in any session) has to exit. Each waits on a manual-reset event
    //! in the Global namespace; the elevated installer sets it, waits for them to go, then resets
    //! it. Exiting this way lets the tray remove its notification-area icon, unlike killing it.

    use super::{wide, with_descriptor};
    use std::{io, mem::size_of, os::windows::io::{FromRawHandle, OwnedHandle}};
    use windows_sys::Win32::{Security::SECURITY_ATTRIBUTES, System::Threading::{CreateEventExW, CREATE_EVENT_MANUAL_RESET}};

    const NAME: &str = r"Global\FoxholeProAppExit";
    /// SYSTEM and Administrators may signal the event; interactive users (the app) may only wait on it.
    const SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00100000;;;IU)";

    /// Creates (or opens, if it already exists) the exit event, requesting `access` rights.
    pub fn open(access: u32) -> io::Result<OwnedHandle> {
        with_descriptor(SDDL, |sd| {
            let sa = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd, bInheritHandle: 0 };
            let name = wide(NAME);
            let h = unsafe { CreateEventExW(&sa, name.as_ptr(), CREATE_EVENT_MANUAL_RESET, access) };
            if h.is_null() {
                Err(io::Error::last_os_error())
            } else {
                Ok(unsafe { OwnedHandle::from_raw_handle(h) })
            }
        })
    }
}

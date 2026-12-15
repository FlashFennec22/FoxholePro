//! Starting programs the way Explorer does, including through UAC.

use super::wide;
use anyhow::{bail, Context, Result};
use std::{
    io,
    mem::size_of,
    os::windows::{ffi::OsStrExt, io::{AsRawHandle, FromRawHandle, OwnedHandle}},
    path::Path,
};
use windows_sys::Win32::{
    Foundation::ERROR_CANCELLED,
    System::Threading::{GetExitCodeProcess, WaitForSingleObject, INFINITE},
    UI::{
        Shell::{IsUserAnAdmin, ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW},
        WindowsAndMessaging::{SW_HIDE, SW_SHOWNORMAL},
    },
};

pub fn is_admin() -> bool {
    unsafe { IsUserAnAdmin() != 0 }
}

/// ShellExecuteEx. Unlike `std::process::Command`, the child doesn't inherit our handles, so a
/// caller reading our output through a pipe isn't kept waiting by a long-running child.
pub fn shell_execute(verb: &str, file: &Path, params: &str, show: bool) -> io::Result<Option<OwnedHandle>> {
    let file: Vec<u16> = file.as_os_str().encode_wide().chain(Some(0)).collect();
    let params = wide(params);
    let verb = wide(verb);
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.lpParameters = params.as_ptr();
    info.nShow = if show { SW_SHOWNORMAL } else { SW_HIDE };
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((!info.hProcess.is_null()).then(|| unsafe { OwnedHandle::from_raw_handle(info.hProcess) }))
}

/// Runs `exe` through UAC, waits for it, and returns its exit code. Err if the user said no.
pub fn run_elevated(exe: &Path, params: &str, show: bool) -> Result<u32> {
    let process = match shell_execute("runas", exe, params, show) {
        Ok(Some(p)) => p,
        Ok(None) => bail!("couldn't start {} as administrator", exe.display()),
        Err(e) if e.raw_os_error() == Some(ERROR_CANCELLED as i32) => bail!("administrator permission was not granted"),
        Err(e) => return Err(e).with_context(|| format!("couldn't start {} as administrator", exe.display())),
    };
    let mut code = 1;
    unsafe {
        WaitForSingleObject(process.as_raw_handle(), INFINITE);
        GetExitCodeProcess(process.as_raw_handle(), &mut code);
    }
    Ok(code)
}

/// Quotes one command-line argument the way the C runtime parses it back.
pub fn quote_arg(s: &str) -> String {
    if !s.is_empty() && !s.contains([' ', '\t', '"']) {
        return s.to_string();
    }
    let mut out = String::from('"');
    let mut backslashes = 0;
    for c in s.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', backslashes));
                out.push(c);
                backslashes = 0;
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
    out
}

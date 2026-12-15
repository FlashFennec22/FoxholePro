//! The control pipe's security.
//!
//! - Only SYSTEM and Administrators may create instances of the pipe. Interactive users may read
//!   and write, but are denied FILE_CREATE_PIPE_INSTANCE (the same bit as FILE_APPEND_DATA, hence
//!   the explicit access mask instead of generic write), so they can't serve the pipe themselves.
//! - Remote clients are rejected.
//! - The service checks the caller's token on each settings change (`client_is_admin`).
//! - Clients connect at identification level (the service can check who they are, not act as
//!   them) and check that the server end is the Foxhole Pro service's process (`connect`).

use super::{svc, wide, with_descriptor};
use crate::paths::PIPE_NAME;
use anyhow::{bail, Context, Result};
use std::{
    ffi::c_void,
    fs::{File, OpenOptions},
    io,
    mem::size_of,
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    ptr,
};
use tokio::net::windows::named_pipe::{NamedPipeServer, PipeMode, ServerOptions};
use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY, HANDLE},
    Security::{
        CheckTokenMembership, CreateWellKnownSid, RevertToSelf, WinBuiltinAdministratorsSid, SECURITY_ATTRIBUTES,
        SECURITY_MAX_SID_SIZE, TOKEN_QUERY,
    },
    Storage::FileSystem::{FILE_GENERIC_READ, FILE_WRITE_DATA, SECURITY_IDENTIFICATION},
    System::{
        Pipes::{GetNamedPipeServerProcessId, ImpersonateNamedPipeClient, WaitNamedPipeW},
        Threading::{GetCurrentThread, OpenThreadToken},
    },
};

/// What a client may do: read, and write data. 0x12008B = FILE_GENERIC_READ | FILE_WRITE_DATA.
const CLIENT_ACCESS: u32 = FILE_GENERIC_READ | FILE_WRITE_DATA;
const PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12008b;;;IU)";

/// One server instance. `first`: fail if the pipe already exists (someone else took the name).
pub fn create_server(first: bool) -> io::Result<NamedPipeServer> {
    with_descriptor(PIPE_SDDL, |sd| {
        let mut sa = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd, bInheritHandle: 0 };
        unsafe {
            ServerOptions::new()
                .first_pipe_instance(first)
                .reject_remote_clients(true)
                .pipe_mode(PipeMode::Byte)
                .create_with_security_attributes_raw(PIPE_NAME, ptr::from_mut(&mut sa).cast::<c_void>())
        }
    })
}

/// True if the client on `server` is an elevated administrator. Must be called after reading
/// from the pipe: Windows only allows impersonation once the client has written something.
pub fn client_is_admin(server: &NamedPipeServer) -> bool {
    unsafe {
        let h = server.as_raw_handle() as HANDLE;
        if ImpersonateNamedPipeClient(h) == 0 {
            return false;
        }
        let mut token: HANDLE = ptr::null_mut();
        let opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token);
        // Never carry on as the client.
        if RevertToSelf() == 0 {
            std::process::abort();
        }
        if opened == 0 {
            return false;
        }
        let mut sid = [0u8; SECURITY_MAX_SID_SIZE as usize];
        let mut size = sid.len() as u32;
        let mut member = 0;
        let ok = CreateWellKnownSid(WinBuiltinAdministratorsSid, ptr::null_mut(), sid.as_mut_ptr().cast(), &mut size) != 0
            // Counts only an enabled Administrators group, i.e. an elevated token.
            && CheckTokenMembership(token, sid.as_mut_ptr().cast(), &mut member) != 0;
        CloseHandle(token);
        ok && member != 0
    }
}

/// Opens the pipe and checks who serves it.
pub fn connect() -> Result<File> {
    let name = wide(PIPE_NAME);
    let mut tries = 0;
    let file = loop {
        let r = OpenOptions::new()
            .access_mode(CLIENT_ACCESS)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(PIPE_NAME);
        match r {
            Ok(f) => break f,
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) && tries < 5 => {
                tries += 1;
                unsafe { WaitNamedPipeW(name.as_ptr(), 2000) };
            }
            Err(e) if e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32) => bail!("the Foxhole Pro service isn't running"),
            Err(e) => return Err(e).context("couldn't reach the Foxhole Pro service"),
        }
    };
    let mut server_pid = 0;
    if unsafe { GetNamedPipeServerProcessId(file.as_raw_handle() as HANDLE, &mut server_pid) } == 0 {
        return Err(io::Error::last_os_error()).context("couldn't check who answers on the control pipe");
    }
    match svc::pid() {
        Some(pid) if pid == server_pid => Ok(file),
        _ => bail!("the control pipe isn't served by the Foxhole Pro service (process {server_pid}); not using it"),
    }
}

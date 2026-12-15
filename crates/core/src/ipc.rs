//! The control channel between the service and the app: a named pipe on Windows, a Unix socket
//! elsewhere (development only).
//!
//! Each message is a little-endian u32 length followed by that many bytes of JSON. A connection
//! carries any number of request/response pairs.
//!
//! Anyone signed in to the PC may read status and the query log, and ask for a list refresh.
//! Changing settings needs an elevated administrator: the service checks the caller's token on
//! every such request, so the app sends them through a helper started via UAC.
//!
//! The service runs as SYSTEM and any signed-in user can connect, so what one caller can make it
//! hold is bounded: requests over `MAX_UNPRIVILEGED_MESSAGE` are read only from an elevated
//! administrator, a body is buffered only as fast as it actually arrives and must arrive within
//! `BODY_TIMEOUT`, and at most `MAX_CONNECTIONS` connections are served at once.

use crate::{engine::Shared, querylog, store::ConfigUpdate, upstream::ResolverStatus};
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{io, sync::Arc, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tracing::{debug, warn};

/// Big enough for a settings change carrying an imported list.
pub const MAX_MESSAGE: usize = 96 * 1024 * 1024;
/// The largest request anyone may send. Only settings changes are bigger, and only an elevated
/// administrator may make those, so a larger one is read only after checking the caller.
pub const MAX_UNPRIVILEGED_MESSAGE: usize = 64 * 1024;
pub const MAX_LOG_BATCH: usize = 5000;
/// Connections served at once. Further clients wait (the pipe reports busy) until one closes.
const MAX_CONNECTIONS: usize = 128;
/// How long a request's body may take to arrive once its length has been read.
const BODY_TIMEOUT: Duration = Duration::from_secs(30);
/// Initial buffer for a body; it grows as data arrives, never ahead of it.
const INITIAL_BODY_CAPACITY: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    Status,
    /// Query log entries with an id greater than `after`, oldest first.
    QueryLog { after: u64, limit: usize },
    ClearQueryLog,
    GetConfig,
    /// Administrators only.
    SetConfig { update: Box<ConfigUpdate> },
    /// Check the lists now; with `force`, re-download even fresh ones.
    RefreshLists { force: bool },
    ClearCache,
}

impl Request {
    fn needs_admin(&self) -> bool {
        matches!(self, Request::SetConfig { .. })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Response {
    Status { status: Box<Status> },
    QueryLog { entries: Vec<querylog::Entry>, enabled: bool },
    Config { update: Box<ConfigUpdate> },
    Ok,
    Error { message: String },
}

impl Response {
    /// Turns `Error` into an `Err`.
    pub fn ok(self) -> Result<Self> {
        match self {
            Response::Error { message } => bail!(message),
            r => Ok(r),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Status {
    pub version: String,
    /// Unix seconds.
    pub started_at: u64,
    pub queries: u64,
    pub blocked: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub cache_entries: u64,
    /// Queries answered over plain DNS because no DoH resolver answered.
    pub fallback_queries: u64,
    /// Distinct domains with a block rule, across all lists and the user's rules.
    pub blocked_domains: u64,
    pub custom_rules: u64,
    pub matcher_bytes: u64,
    pub resolvers: Vec<ResolverStatus>,
    pub lists: Vec<ListStatus>,
    /// A list download is in progress.
    pub refreshing: bool,
    pub query_log: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ListStatus {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub imported: bool,
    /// Rules loaded from it; None until it has been downloaded.
    pub rules: Option<u64>,
    /// When the cached copy was written (Unix seconds).
    pub updated_at: Option<u64>,
    pub error: Option<String>,
}

// ---------- framing ----------

pub async fn read_msg<T: for<'de> Deserialize<'de>>(r: &mut (impl AsyncRead + Unpin)) -> io::Result<Option<T>> {
    match read_len(r).await? {
        Some(n) => read_body(r, n).await.map(Some),
        None => Ok(None),
    }
}

/// A message's length prefix, or None if the peer closed the connection between messages.
async fn read_len(r: &mut (impl AsyncRead + Unpin)) -> io::Result<Option<usize>> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let n = u32::from_le_bytes(len) as usize;
    if n > MAX_MESSAGE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "message too large"));
    }
    Ok(Some(n))
}

/// Reads and parses an `n`-byte body. The buffer grows as bytes arrive, so a peer that announces
/// a large message without sending it costs nothing.
async fn read_body<T: for<'de> Deserialize<'de>>(r: &mut (impl AsyncRead + Unpin), n: usize) -> io::Result<T> {
    let mut buf = Vec::with_capacity(n.min(INITIAL_BODY_CAPACITY));
    r.take(n as u64).read_to_end(&mut buf).await?;
    if buf.len() < n {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "message cut short"));
    }
    serde_json::from_slice(&buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

pub async fn write_msg<T: Serialize>(w: &mut (impl AsyncWrite + Unpin), msg: &T) -> io::Result<()> {
    let body = serde_json::to_vec(msg).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut out = Vec::with_capacity(body.len() + 4);
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    w.write_all(&out).await?;
    w.flush().await
}

fn read_msg_sync<T: for<'de> Deserialize<'de>>(r: &mut impl io::Read) -> Result<T> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len).context("the service closed the connection")?;
    let n = u32::from_le_bytes(len) as usize;
    ensure!(n <= MAX_MESSAGE, "reply too large");
    let mut buf = vec![0u8; n];
    r.read_exact(&mut buf)?;
    Ok(serde_json::from_slice(&buf)?)
}

fn write_msg_sync<T: Serialize>(w: &mut impl io::Write, msg: &T) -> Result<()> {
    let body = serde_json::to_vec(msg)?;
    ensure!(body.len() <= MAX_MESSAGE, "request too large");
    let mut out = Vec::with_capacity(body.len() + 4);
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    w.write_all(&out)?;
    w.flush()?;
    Ok(())
}

// ---------- server ----------

const NEEDS_ADMIN: &str = "Changing settings needs administrator rights.";

async fn handle(req: Request, admin: bool, state: &Shared) -> Response {
    if req.needs_admin() && !admin {
        return Response::Error { message: NEEDS_ADMIN.into() };
    }
    match req {
        Request::Status => Response::Status { status: Box::new(state.status()) },
        Request::QueryLog { after, limit } => Response::QueryLog {
            entries: state.querylog.since(after, limit.min(MAX_LOG_BATCH)),
            enabled: state.querylog.enabled(),
        },
        Request::ClearQueryLog => {
            state.querylog.clear();
            Response::Ok
        }
        Request::GetConfig => Response::Config {
            update: Box::new(ConfigUpdate {
                config: (*state.config()).clone(),
                custom_rules: crate::store::load_custom_rules(),
                uploads: vec![],
            }),
        },
        Request::SetConfig { update } => match state.apply_update(*update).await {
            Ok(()) => Response::Ok,
            Err(e) => {
                warn!(error = %format!("{e:#}"), "settings change refused");
                Response::Error { message: format!("{e:#}") }
            }
        },
        Request::RefreshLists { force } => {
            state.request_refresh(force);
            Response::Ok
        }
        Request::ClearCache => {
            state.cache.clear();
            Response::Ok
        }
    }
}

/// Serves one connection. `is_admin` is asked once a request's length has been read, because on
/// Windows the caller's identity can only be checked once it has sent something.
async fn serve_conn<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, state: Arc<Shared>, is_admin: impl Fn(&S) -> bool) {
    loop {
        let n = match read_len(&mut s).await {
            Ok(Some(n)) => n,
            Ok(None) => return,
            Err(e) => {
                debug!(error = %e, "control connection closed");
                return;
            }
        };
        // Before reading the body, so a large one is only ever buffered for an administrator.
        let mut admin = None;
        if n > MAX_UNPRIVILEGED_MESSAGE {
            if !is_admin(&s) {
                warn!(bytes = n, "refused an oversized request from a caller who isn't an administrator");
                // The unread body leaves the connection out of step, so it ends here.
                let _ = write_msg(&mut s, &Response::Error { message: NEEDS_ADMIN.into() }).await;
                return;
            }
            admin = Some(true);
        }
        let req: Request = match tokio::time::timeout(BODY_TIMEOUT, read_body(&mut s, n)).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                debug!(error = %e, "control connection closed");
                return;
            }
            Err(_) => {
                debug!("control request took too long to arrive; closing the connection");
                return;
            }
        };
        let admin = req.needs_admin() && admin.unwrap_or_else(|| is_admin(&s));
        let resp = handle(req, admin, &state).await;
        if write_msg(&mut s, &resp).await.is_err() {
            return;
        }
    }
}

/// Waits until fewer than `MAX_CONNECTIONS` connections are being served. The permit is held by
/// the connection's task and released when it ends.
async fn connection_slot(slots: &Arc<tokio::sync::Semaphore>) -> tokio::sync::OwnedSemaphorePermit {
    slots.clone().acquire_owned().await.expect("the semaphore is never closed")
}

#[cfg(windows)]
pub async fn serve(state: Arc<Shared>) {
    use crate::win::pipe;
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    let mut first = true;
    loop {
        // No pipe instance is offered while every slot is taken, so new clients see "busy" and wait.
        let slot = connection_slot(&slots).await;
        let server = match pipe::create_server(first) {
            Ok(s) => s,
            Err(e) => {
                warn!(error = %e, "cannot open the control pipe; the app can't reach the service. Retrying in 30 s");
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                continue;
            }
        };
        first = false;
        if let Err(e) = server.connect().await {
            debug!(error = %e, "control pipe connect failed");
            continue;
        }
        let state = state.clone();
        tokio::spawn(async move {
            serve_conn(server, state, pipe::client_is_admin).await;
            drop(slot);
        });
    }
}

#[cfg(not(windows))]
pub async fn serve(state: Arc<Shared>) {
    let path = crate::paths::socket_path();
    let _ = std::fs::remove_file(&path);
    let listener = match tokio::net::UnixListener::bind(&path) {
        Ok(l) => l,
        Err(e) => {
            warn!(error = %e, path = %path.display(), "cannot open the control socket");
            return;
        }
    };
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    loop {
        let slot = connection_slot(&slots).await;
        match listener.accept().await {
            // Development builds trust whoever can reach the socket.
            Ok((s, _)) => {
                let state = state.clone();
                tokio::spawn(async move {
                    serve_conn(s, state, |_| true).await;
                    drop(slot);
                });
            }
            Err(e) => {
                warn!(error = %e, "control socket accept failed");
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
        }
    }
}

// ---------- client (blocking, for the app and the CLI) ----------

pub struct Client {
    #[cfg(windows)]
    stream: std::fs::File,
    #[cfg(not(windows))]
    stream: std::os::unix::net::UnixStream,
}

impl Client {
    /// Connects to the running service. On Windows, also checks that the pipe really belongs to
    /// the Foxhole Pro service, not to a program that took its name while the service was stopped.
    pub fn connect() -> Result<Self> {
        #[cfg(windows)]
        {
            Ok(Self { stream: crate::win::pipe::connect()? })
        }
        #[cfg(not(windows))]
        {
            let stream = std::os::unix::net::UnixStream::connect(crate::paths::socket_path())
                .context("the Foxhole Pro service isn't running")?;
            Ok(Self { stream })
        }
    }

    pub fn call(&mut self, req: &Request) -> Result<Response> {
        write_msg_sync(&mut self.stream, req)?;
        read_msg_sync(&mut self.stream)
    }
}

/// Connects, sends one request, and returns the reply (with `Error` turned into `Err`).
pub fn call(req: &Request) -> Result<Response> {
    Client::connect()?.call(req)?.ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn framing_round_trip() {
        let (mut a, mut b) = tokio::io::duplex(1024);
        write_msg(&mut a, &Request::QueryLog { after: 7, limit: 10 }).await.unwrap();
        let got: Request = read_msg(&mut b).await.unwrap().unwrap();
        assert!(matches!(got, Request::QueryLog { after: 7, limit: 10 }));
        drop(a);
        assert!(read_msg::<Request>(&mut b).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn oversized_messages_are_refused() {
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&((MAX_MESSAGE as u32) + 1).to_le_bytes()).await.unwrap();
        assert!(read_msg::<Request>(&mut b).await.is_err());
    }

    fn test_state() -> Arc<Shared> {
        let mut cfg = crate::config::Config::default();
        cfg.lists.clear();
        Shared::new(cfg, "").unwrap()
    }

    #[tokio::test]
    async fn settings_need_admin() {
        let state = test_state();
        let update = ConfigUpdate { config: (*state.config()).clone(), custom_rules: String::new(), uploads: vec![] };
        let r = handle(Request::SetConfig { update: Box::new(update) }, false, &state).await;
        assert!(matches!(r, Response::Error { .. }));
        assert!(matches!(handle(Request::Status, false, &state).await, Response::Status { .. }));
    }

    /// A `status` request padded with whitespace (still valid JSON) to `len` bytes, with its prefix.
    fn padded_status(len: usize) -> Vec<u8> {
        let mut body = br#"{"op":"status"}"#.to_vec();
        body.resize(len, b' ');
        let mut out = (len as u32).to_le_bytes().to_vec();
        out.extend_from_slice(&body);
        out
    }

    /// Serves one connection; returns the client end and how often the caller's rights were checked.
    fn serve_test_conn(admin: bool) -> (tokio::io::DuplexStream, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (client, server) = tokio::io::duplex(1024 * 1024);
        let checks = Arc::new(AtomicUsize::new(0));
        let c = checks.clone();
        tokio::spawn(serve_conn(server, test_state(), move |_| {
            c.fetch_add(1, Ordering::Relaxed);
            admin
        }));
        (client, checks)
    }

    #[tokio::test]
    async fn small_requests_need_no_rights_check() {
        let (mut c, checks) = serve_test_conn(false);
        c.write_all(&padded_status(200)).await.unwrap();
        assert!(matches!(read_msg::<Response>(&mut c).await.unwrap(), Some(Response::Status { .. })));
        assert_eq!(checks.load(std::sync::atomic::Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn large_requests_are_refused_unread_from_non_admins() {
        let (mut c, checks) = serve_test_conn(false);
        // Only the length: the service must answer without waiting for (or buffering) the body.
        c.write_all(&(MAX_MESSAGE as u32).to_le_bytes()).await.unwrap();
        let r = read_msg::<Response>(&mut c).await.unwrap();
        assert!(matches!(r, Some(Response::Error { ref message }) if message == NEEDS_ADMIN), "{r:?}");
        assert!(read_msg::<Response>(&mut c).await.unwrap().is_none(), "connection should be closed");
        assert_eq!(checks.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn large_requests_are_read_from_admins() {
        let (mut c, checks) = serve_test_conn(true);
        c.write_all(&padded_status(MAX_UNPRIVILEGED_MESSAGE + 1)).await.unwrap();
        assert!(matches!(read_msg::<Response>(&mut c).await.unwrap(), Some(Response::Status { .. })));
        assert_eq!(checks.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn a_body_cut_short_is_an_error() {
        let (mut a, mut b) = tokio::io::duplex(1024);
        a.write_all(&1000u32.to_le_bytes()).await.unwrap();
        a.write_all(br#"{"op":"#).await.unwrap();
        drop(a);
        let e = read_msg::<Request>(&mut b).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof);
    }
}

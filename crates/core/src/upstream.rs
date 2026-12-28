//! Forwards queries upstream: DoH resolvers in the configured order (skipping one that keeps
//! failing), then plain DNS as a last resort if the user allows it.

use crate::{
    bootstrap::{self, Bootstrap},
    config::{parse_doh_url, Resolver, UpstreamConfig},
    wire,
};
use anyhow::{anyhow, bail, ensure, Context, Result};
use hyper_util::client::legacy::connect::HttpInfo;
use reqwest::header::{ACCEPT, CONTENT_TYPE};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicU32, AtomicU64, Ordering::Relaxed},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tracing::{debug, info, warn};

/// How long a DoH server that keeps failing is skipped before being tried again.
const DOWN_FOR_MS: u64 = 30_000;
/// Consecutive failed queries before a DoH server is skipped. A single dropped packet or slow
/// reply shouldn't push all traffic off the preferred server.
const FAILS_BEFORE_DOWN: u32 = 3;
/// Each plain-DNS attempt costs a full timeout when the network is down; don't stack many.
const MAX_FALLBACK_SERVERS: usize = 4;
/// The largest a DNS message can be (RFC 1035 gives it a 16-bit length over TCP). A resolver that
/// sends more is broken or hostile, so the rest isn't read.
const MAX_DNS_MESSAGE: usize = u16::MAX as usize;
/// Shown in the query log for answers from the plain-DNS fallback.
pub const FALLBACK_NAME: &str = "Unencrypted fallback";

/// Response times kept per server; the median of these is shown.
const MAX_SAMPLES: usize = 15;
/// Older response times say little about now, so they're dropped rather than shown.
const SAMPLE_MAX_AGE: Duration = Duration::from_secs(600);
/// Connections remembered per server. HTTP/2 needs one; HTTP/1.1 servers may get a few.
const MAX_CONNS: usize = 8;
/// Queries timed when testing a resolver, after one that opens the connection.
const PROBE_QUERIES: usize = 5;

/// Recent response times of one server, only counting queries sent on a connection that was
/// already open: setting one up takes several more round trips and isn't the resolver's speed.
#[derive(Default)]
struct Timings {
    samples: VecDeque<(Instant, f32)>,
    /// Local address of each connection, and when its first reply arrived.
    conns: VecDeque<(SocketAddr, Instant)>,
}

impl Timings {
    /// Records a reply that arrived at `now` on connection `conn` to a query sent at `sent`.
    fn record(&mut self, conn: SocketAddr, sent: Instant, now: Instant) {
        match self.conns.iter().find(|(c, _)| *c == conn) {
            Some((_, ready)) if *ready <= sent => {
                if self.samples.len() == MAX_SAMPLES {
                    self.samples.pop_front();
                }
                self.samples.push_back((now, now.duration_since(sent).as_secs_f32() * 1000.0));
            }
            // Sent while the connection was still being set up, so it waited for that too.
            Some(_) => {}
            None => {
                if self.conns.len() == MAX_CONNS {
                    self.conns.pop_front();
                }
                self.conns.push_back((conn, now));
            }
        }
    }

    fn typical_ms(&self, now: Instant) -> Option<f32> {
        median(self.samples.iter().filter(|(t, _)| now.saturating_duration_since(*t) < SAMPLE_MAX_AGE).map(|(_, ms)| *ms).collect())
    }
}

fn median(mut v: Vec<f32>) -> Option<f32> {
    v.sort_by(f32::total_cmp);
    let mid = v.len() / 2;
    match v.len() {
        0 => None,
        n if n % 2 == 1 => Some(v[mid]),
        _ => Some((v[mid - 1] + v[mid]) / 2.0),
    }
}

struct Server {
    name: Arc<str>,
    url: reqwest::Url,
    /// Milliseconds since `Upstream::start` until which this server is considered down.
    down_until: AtomicU64,
    /// Failed queries since this server last answered. Only a success resets it, so a server
    /// that fails again after its skip window is skipped again straight away.
    fails: AtomicU32,
    queries: AtomicU64,
    errors: AtomicU64,
    timings: Mutex<Timings>,
    last_error: Mutex<Option<String>>,
}

/// An upstream reply, and whether it came over DoH (encrypted, from a server we authenticated) or
/// over the plain-DNS fallback, which anyone on the network path can read and forge.
pub struct Answer {
    pub wire: Vec<u8>,
    pub encrypted: bool,
    /// Which resolver answered, for the query log.
    pub via: Arc<str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolverState {
    /// Not asked anything yet.
    Idle,
    Ok,
    /// Recent queries failed, but it is still being tried.
    Failing,
    /// Skipped for now after failing repeatedly.
    Down,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResolverStatus {
    pub name: String,
    pub url: String,
    pub state: ResolverState,
    pub queries: u64,
    pub errors: u64,
    /// Typical (median) recent response time, without connection setup. `None` if there is no
    /// recent measurement. The name predates the median; it is part of the control protocol.
    pub avg_ms: Option<f32>,
    pub last_error: Option<String>,
}

pub struct Upstream {
    client: reqwest::Client,
    servers: Vec<Server>,
    fallback: Vec<SocketAddr>,
    fallback_name: Arc<str>,
    pub fallback_queries: AtomicU64,
    timeout: Duration,
    start: Instant,
}

impl Upstream {
    pub fn new(cfg: &UpstreamConfig) -> Result<Self> {
        let enabled: Vec<&Resolver> = cfg.resolvers.iter().filter(|r| r.enabled).collect();
        ensure!(!enabled.is_empty(), "no resolver is enabled");
        let timeout = Duration::from_millis(cfg.timeout_ms.max(200));

        let mut pinned: HashMap<String, Vec<IpAddr>> = HashMap::new();
        let mut servers = Vec::new();
        for r in &enabled {
            let ep = parse_doh_url(&r.url)?;
            if !ep.host_is_ip && !r.ips.is_empty() {
                let ips = pinned.entry(ep.host.clone()).or_default();
                for ip in &r.ips {
                    if !ips.contains(ip) {
                        ips.push(*ip);
                    }
                }
            }
            servers.push(Server {
                name: r.name.as_str().into(),
                url: ep.url,
                down_until: AtomicU64::new(0),
                fails: AtomicU32::new(0),
                queries: AtomicU64::new(0),
                errors: AtomicU64::new(0),
                timings: Mutex::default(),
                last_error: Mutex::new(None),
            });
        }
        // IPv4 first, as for looked-up addresses.
        for ips in pinned.values_mut() {
            ips.sort_by_key(|ip| ip.is_ipv6());
        }

        let mut fallback = Vec::new();
        if cfg.plain_fallback {
            let candidates = enabled.iter().flat_map(|r| r.ips.iter()).chain(&cfg.bootstrap);
            for ip in candidates {
                let a = SocketAddr::new(*ip, 53);
                if !fallback.contains(&a) && fallback.len() < MAX_FALLBACK_SERVERS {
                    fallback.push(a);
                }
            }
        }

        let resolver = bootstrap::Resolver(Bootstrap::new(pinned, &cfg.bootstrap, timeout));
        let client = reqwest::Client::builder()
            .dns_resolver(Arc::new(resolver))
            .pool_idle_timeout(Duration::from_secs(60))
            .connect_timeout(timeout * 2)
            .user_agent(concat!("foxholepro/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self {
            client,
            servers,
            fallback,
            fallback_name: FALLBACK_NAME.into(),
            fallback_queries: AtomicU64::new(0),
            timeout,
            start: Instant::now(),
        })
    }

    /// Replaces the plain-DNS fallback servers, which normally always listen on port 53.
    #[cfg(test)]
    pub(crate) fn with_fallback(mut self, fallback: Vec<SocketAddr>) -> Self {
        self.fallback = fallback;
        self
    }

    fn now_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    pub async fn resolve(&self, packet: &[u8]) -> Result<Answer> {
        let mut tried = false;
        for s in &self.servers {
            if s.down_until.load(Relaxed) > self.now_ms() {
                continue; // recently failed: don't make every query wait on it again
            }
            tried = true;
            if let Some(a) = self.try_server(s, packet).await {
                return Ok(a);
            }
        }
        if !self.fallback.is_empty() {
            debug!("no DoH server available, using the plain-DNS fallback");
            let wire = self.udp(packet).await?;
            self.fallback_queries.fetch_add(1, Relaxed);
            return Ok(Answer { wire, encrypted: false, via: self.fallback_name.clone() });
        }
        // Every server is in its skip window and there is no fallback: rather than fail every
        // query until a window ends, try them anyway, in case the network is back.
        if !tried {
            for s in &self.servers {
                if let Some(a) = self.try_server(s, packet).await {
                    return Ok(a);
                }
            }
        }
        bail!("no resolver answered")
    }

    async fn try_server(&self, s: &Server, packet: &[u8]) -> Option<Answer> {
        s.queries.fetch_add(1, Relaxed);
        let t0 = Instant::now();
        match self.doh(&s.url, packet).await {
            Ok((wire, conn)) => {
                if let Some(conn) = conn {
                    s.timings.lock().unwrap().record(conn, t0, Instant::now());
                }
                s.fails.store(0, Relaxed);
                if s.down_until.swap(0, Relaxed) != 0 {
                    info!(server = %s.name, "DoH server recovered");
                }
                Some(Answer { wire, encrypted: true, via: s.name.clone() })
            }
            Err(e) => {
                s.errors.fetch_add(1, Relaxed);
                *s.last_error.lock().unwrap() = Some(format!("{e:#}"));
                // This query still moves on to the next server; the server itself is only
                // skipped for later queries once it has failed several times in a row.
                let fails = s.fails.fetch_add(1, Relaxed) + 1;
                if fails < FAILS_BEFORE_DOWN {
                    debug!(server = %s.name, error = %e, fails, "DoH query failed");
                    return None;
                }
                let now = self.now_ms();
                let prev = s.down_until.swap(now + DOWN_FOR_MS, Relaxed);
                if prev <= now {
                    warn!(server = %s.name, error = %format!("{e:#}"), fails, "DoH server failed repeatedly; skipping it for 30s");
                }
                None
            }
        }
    }

    /// The answer, and the local address of the connection it came over.
    async fn doh(&self, url: &reqwest::Url, packet: &[u8]) -> Result<(Vec<u8>, Option<SocketAddr>)> {
        let mut resp = self
            .client
            .post(url.clone())
            .timeout(self.timeout)
            .header(CONTENT_TYPE, "application/dns-message")
            .header(ACCEPT, "application/dns-message")
            .body(packet.to_vec())
            .send()
            .await?
            .error_for_status()?;
        let conn = resp.extensions().get::<HttpInfo>().map(HttpInfo::local_addr);
        // Checked before reading and again as data arrives: the declared length may be missing.
        ensure!(resp.content_length().is_none_or(|n| n <= MAX_DNS_MESSAGE as u64), "the DoH response is too large");
        let mut bytes = Vec::new();
        while let Some(chunk) = resp.chunk().await? {
            ensure!(bytes.len() + chunk.len() <= MAX_DNS_MESSAGE, "the DoH response is too large");
            bytes.extend_from_slice(&chunk);
        }
        ensure!(bytes.len() >= 12, "short DoH response");
        ensure!(bytes[..2] == packet[..2], "DoH response doesn't match the query");
        Ok((bytes, conn))
    }

    async fn udp(&self, packet: &[u8]) -> Result<Vec<u8>> {
        for &server in &self.fallback {
            match wire::udp_exchange(server, packet, self.timeout).await {
                Ok(r) => return Ok(r),
                Err(e) => debug!(%server, error = %e, "plain-DNS fallback failed"),
            }
        }
        Err(anyhow!("no resolver answered"))
    }

    pub fn status(&self) -> Vec<ResolverStatus> {
        let now = self.now_ms();
        self.servers
            .iter()
            .map(|s| {
                let queries = s.queries.load(Relaxed);
                let state = if s.down_until.load(Relaxed) > now {
                    ResolverState::Down
                } else if s.fails.load(Relaxed) > 0 {
                    ResolverState::Failing
                } else if queries == 0 {
                    ResolverState::Idle
                } else {
                    ResolverState::Ok
                };
                ResolverStatus {
                    name: s.name.to_string(),
                    url: s.url.to_string(),
                    state,
                    queries,
                    errors: s.errors.load(Relaxed),
                    avg_ms: s.timings.lock().unwrap().typical_ms(Instant::now()),
                    last_error: s.last_error.lock().unwrap().clone(),
                }
            })
            .collect()
    }
}

/// Result of testing one resolver from the app.
#[derive(Debug, Clone)]
pub struct Probe {
    /// Typical (median) response time once connected.
    pub ms: f32,
    /// How long the first answer took, including connecting (and looking up the server's address).
    pub first_ms: f32,
    /// What it answered for the test name.
    pub addresses: Vec<IpAddr>,
}

/// Queries `resolver` alone, the way the service would, and reports how it went. The first query
/// opens the connection; the response time is measured on the ones after it.
pub async fn probe(resolver: &Resolver, bootstrap: &[IpAddr]) -> Result<Probe> {
    let mut r = resolver.clone();
    r.enabled = true;
    let cfg = UpstreamConfig { resolvers: vec![r], timeout_ms: 5000, bootstrap: bootstrap.to_vec(), plain_fallback: false };
    let up = Upstream::new(&cfg)?;
    let q = wire::build_query("example.com", hickory_proto::rr::RecordType::A)?;
    let t0 = Instant::now();
    let server = &up.servers[0];
    let (wire, _) = up.doh(&server.url, &q).await?;
    let first_ms = t0.elapsed().as_secs_f32() * 1000.0;
    let (addresses, _) = wire::addresses(&wire)?;
    ensure!(!addresses.is_empty(), "the resolver answered, but without any address for example.com");
    let mut times = Vec::new();
    for _ in 0..PROBE_QUERIES {
        let t = Instant::now();
        up.doh(&server.url, &q).await.context("the resolver answered once, then failed")?;
        times.push(t.elapsed().as_secs_f32() * 1000.0);
    }
    let ms = median(times).unwrap_or(first_ms);
    Ok(Probe { ms, first_ms, addresses })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, UdpSocket},
    };

    const QUERY: [u8; 12] = [0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];

    /// Minimal DoH stand-in: echoes the query back, or answers HTTP 500 while `fail` is set.
    pub(crate) async fn doh_server(fail: Arc<AtomicBool>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                let fail = fail.clone();
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    let mut buf = [0u8; 1024];
                    let body_len = loop {
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        req.extend_from_slice(&buf[..n]);
                        if let Some(i) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&req[..i]).to_ascii_lowercase();
                            let len: usize = head
                                .lines()
                                .find_map(|l| l.strip_prefix("content-length:"))
                                .and_then(|v| v.trim().parse().ok())
                                .unwrap_or(0);
                            if req.len() >= i + 4 + len {
                                break req[i + 4..i + 4 + len].to_vec();
                            }
                        }
                    };
                    let resp = if fail.load(Relaxed) {
                        b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
                    } else {
                        let mut r = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body_len.len()
                        )
                        .into_bytes();
                        r.extend_from_slice(&body_len);
                        r
                    };
                    let _ = sock.write_all(&resp).await;
                });
            }
        });
        format!("http://{addr}/dns-query")
    }

    /// DoH stand-in answering with the 12-byte query padded with zeros to `size` bytes, or, if
    /// `size` is None, with zeros until the client hangs up. `declared` sends a Content-Length.
    async fn sized_server(size: Option<usize>, declared: bool) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    let mut buf = [0u8; 1024];
                    while !req.windows(4).position(|w| w == b"\r\n\r\n").is_some_and(|i| req.len() >= i + 4 + QUERY.len()) {
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        req.extend_from_slice(&buf[..n]);
                    }
                    let length = size.filter(|_| declared).map(|n| format!("Content-Length: {n}\r\n")).unwrap_or_default();
                    let mut out = format!("HTTP/1.1 200 OK\r\n{length}Connection: close\r\n\r\n").into_bytes();
                    let head = out.len();
                    out.extend_from_slice(&QUERY);
                    out.resize(head + size.unwrap_or(QUERY.len()), 0);
                    let mut open = sock.write_all(&out).await.is_ok();
                    while open && size.is_none() {
                        open = sock.write_all(&[0; 16 * 1024]).await.is_ok();
                    }
                });
            }
        });
        format!("http://{addr}/dns-query")
    }

    #[tokio::test]
    async fn the_largest_dns_message_is_accepted() {
        for declared in [true, false] {
            let up = upstream(&[sized_server(Some(MAX_DNS_MESSAGE), declared).await]);
            assert_eq!(up.resolve(&QUERY).await.unwrap().wire.len(), MAX_DNS_MESSAGE, "declared: {declared}");
        }
    }

    #[tokio::test]
    async fn oversized_replies_are_refused_and_the_next_server_is_asked() {
        for (size, declared) in [(Some(MAX_DNS_MESSAGE + 1), true), (Some(MAX_DNS_MESSAGE + 1), false), (None, false)] {
            let backup = doh_server(Arc::new(AtomicBool::new(false))).await;
            let up = upstream(&[sized_server(size, declared).await, backup]);
            let a = up.resolve(&QUERY).await.unwrap();
            assert_eq!((&*a.via, a.wire.as_slice()), ("r1", &QUERY[..]), "{size:?}, declared: {declared}");
            let error = up.status()[0].last_error.clone().unwrap();
            assert!(error.contains("too large"), "{size:?}, declared: {declared}: {error}");
        }
    }

    fn upstream_with_fallback(urls: &[String], fallback: &[SocketAddr]) -> Upstream {
        let cfg = UpstreamConfig {
            timeout_ms: 1000,
            plain_fallback: false,
            bootstrap: vec![],
            resolvers: urls
                .iter()
                .enumerate()
                .map(|(i, u)| Resolver { name: format!("r{i}"), url: u.clone(), ips: vec![], enabled: true })
                .collect(),
        };
        Upstream::new(&cfg).unwrap().with_fallback(fallback.to_vec())
    }

    fn upstream(urls: &[String]) -> Upstream {
        upstream_with_fallback(urls, &[])
    }

    #[tokio::test]
    async fn server_is_skipped_only_after_three_failures() {
        let primary = doh_server(Arc::new(AtomicBool::new(true))).await;
        let backup = doh_server(Arc::new(AtomicBool::new(false))).await;
        let up = upstream(&[primary, backup]);

        for _ in 1..FAILS_BEFORE_DOWN {
            let a = up.resolve(&QUERY).await.unwrap();
            assert_eq!(a.wire, QUERY);
            assert_eq!(&*a.via, "r1");
            assert_eq!(up.servers[0].down_until.load(Relaxed), 0);
        }
        assert_eq!(up.resolve(&QUERY).await.unwrap().wire, QUERY);
        assert!(up.servers[0].down_until.load(Relaxed) > up.now_ms(), "third failure marks it down");
        assert_eq!(up.servers[1].fails.load(Relaxed), 0);
        let st = up.status();
        assert_eq!(st[0].state, ResolverState::Down);
        assert_eq!(st[1].state, ResolverState::Ok);
        assert!(st[0].last_error.is_some());
    }

    #[tokio::test]
    async fn success_resets_the_failure_count() {
        let fail = Arc::new(AtomicBool::new(true));
        let primary = doh_server(fail.clone()).await;
        let backup = doh_server(Arc::new(AtomicBool::new(false))).await;
        let up = upstream(&[primary, backup]);

        for _ in 1..FAILS_BEFORE_DOWN {
            up.resolve(&QUERY).await.unwrap();
        }
        fail.store(false, Relaxed);
        up.resolve(&QUERY).await.unwrap();
        assert_eq!(up.servers[0].fails.load(Relaxed), 0);

        fail.store(true, Relaxed);
        up.resolve(&QUERY).await.unwrap();
        assert_eq!(up.servers[0].down_until.load(Relaxed), 0);
    }

    /// Keep-alive DoH stand-in whose connections are slow to set up: 300 ms before the first
    /// reply on each, none after. Answers with one A record.
    async fn slow_connect_server() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    let mut buf = [0u8; 1024];
                    let mut first = true;
                    loop {
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        req.extend_from_slice(&buf[..n]);
                        let Some(i) = req.windows(4).position(|w| w == b"\r\n\r\n") else { continue };
                        let head = String::from_utf8_lossy(&req[..i]).to_ascii_lowercase();
                        let len: usize = head.lines().find_map(|l| l.strip_prefix("content-length:")).unwrap().trim().parse().unwrap();
                        if req.len() < i + 4 + len {
                            continue;
                        }
                        let mut body = req[i + 4..i + 4 + len].to_vec();
                        req.clear();
                        body[2] |= 0x80; // response
                        body[7] = 1; // one answer
                        body.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
                        if std::mem::take(&mut first) {
                            tokio::time::sleep(Duration::from_millis(300)).await;
                        }
                        let mut r = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
                        r.extend_from_slice(&body);
                        let _ = sock.write_all(&r).await;
                    }
                });
            }
        });
        format!("http://{addr}/dns-query")
    }

    #[tokio::test]
    async fn response_time_leaves_out_connection_setup() {
        let up = upstream(&[slow_connect_server().await]);
        up.resolve(&QUERY).await.unwrap();
        assert_eq!(up.status()[0].avg_ms, None, "only the connecting query so far");
        up.resolve(&QUERY).await.unwrap();
        let ms = up.status()[0].avg_ms.expect("measured on the open connection");
        assert!(ms < 200.0, "{ms} ms");
    }

    #[tokio::test]
    async fn probe_leaves_out_connection_setup() {
        let r = Resolver { name: "r".into(), url: slow_connect_server().await, ips: vec![], enabled: true };
        let p = probe(&r, &[]).await.unwrap();
        assert!(p.first_ms >= 290.0, "{} ms", p.first_ms);
        assert!(p.ms < 200.0, "{} ms", p.ms);
        assert_eq!(p.addresses, ["192.0.2.1".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn timings_skip_queries_that_waited_for_a_connection_and_expire() {
        let (a, b): (SocketAddr, SocketAddr) = ("127.0.0.1:1000".parse().unwrap(), "127.0.0.1:1001".parse().unwrap());
        let t0 = Instant::now();
        let at = |ms| t0 + Duration::from_millis(ms);
        let mut t = Timings::default();
        t.record(a, at(0), at(500));
        t.record(a, at(100), at(510)); // queued behind the same connection attempt
        assert_eq!(t.typical_ms(at(510)), None);
        for (sent, took) in [(1000, 20), (2000, 900), (3000, 30)] {
            t.record(a, at(sent), at(sent + took));
        }
        assert_eq!(t.typical_ms(at(4000)).map(f32::round), Some(30.0), "one outlier doesn't move it");
        t.record(b, at(5000), at(5800)); // reconnected
        assert_eq!(t.typical_ms(at(6000)).map(f32::round), Some(30.0));
        assert_eq!(t.typical_ms(at(4000) + SAMPLE_MAX_AGE), None, "too old to show");
    }

    /// Plain-DNS stand-in: echoes each query back.
    async fn udp_server() -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                let _ = sock.send_to(&buf[..n], peer).await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn answers_say_whether_they_came_over_doh() {
        let fail = Arc::new(AtomicBool::new(false));
        let doh = doh_server(fail.clone()).await;
        let up = upstream_with_fallback(&[doh], &[udp_server().await]);

        assert!(up.resolve(&QUERY).await.unwrap().encrypted);
        fail.store(true, Relaxed);
        let a = up.resolve(&QUERY).await.unwrap();
        assert_eq!(a.wire, QUERY);
        assert!(!a.encrypted, "came from the plain-DNS fallback");
        assert_eq!(&*a.via, FALLBACK_NAME);
    }

    #[tokio::test]
    async fn without_fallback_down_servers_are_retried() {
        let fail = Arc::new(AtomicBool::new(true));
        let doh = doh_server(fail.clone()).await;
        let up = upstream(&[doh]);
        for _ in 0..FAILS_BEFORE_DOWN {
            assert!(up.resolve(&QUERY).await.is_err());
        }
        assert!(up.servers[0].down_until.load(Relaxed) > up.now_ms());
        fail.store(false, Relaxed);
        assert!(up.resolve(&QUERY).await.is_ok(), "network back: answered despite the skip window");
    }

    #[test]
    fn fallback_uses_resolver_addresses_then_bootstrap() {
        let mut cfg = UpstreamConfig { plain_fallback: true, ..Default::default() };
        cfg.resolvers.truncate(1);
        cfg.resolvers[0].ips = vec!["1.1.1.2".parse().unwrap(), "1.0.0.2".parse().unwrap()];
        let up = Upstream::new(&cfg).unwrap();
        let want: Vec<SocketAddr> = ["1.1.1.2:53", "1.0.0.2:53", "9.9.9.9:53", "1.1.1.1:53"].iter().map(|s| s.parse().unwrap()).collect();
        assert_eq!(up.fallback, want);
        cfg.plain_fallback = false;
        assert!(Upstream::new(&cfg).unwrap().fallback.is_empty());
    }
}

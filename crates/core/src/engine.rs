//! Ties the resolver together: shared state, settings changes while running, the list updater,
//! the control channel, and keeping Windows pointed at us.

use crate::{
    cache::{self, Cache},
    config::Config,
    dns,
    ipc::{ListStatus, Status},
    lists::{self, Fetched},
    querylog::QueryLog,
    rules::Matcher,
    store::{self, ConfigUpdate},
    sysdns,
    upstream::Upstream,
    wire,
};
use anyhow::{Context, Result};
use hickory_proto::rr::RecordType;
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
        Arc, Mutex, RwLock,
    },
    time::Duration,
};
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::Notify,
};
use tracing::{debug, info, warn};

#[derive(Default)]
struct ListState {
    /// Rules per list id, from the last matcher build.
    counts: HashMap<String, usize>,
    custom_rules: usize,
    /// Last download error per list id; cleared by a successful download.
    errors: HashMap<String, String>,
}

/// State shared by the DNS listeners, the updater and the control channel.
pub struct Shared {
    cfg: RwLock<Arc<Config>>,
    matcher: RwLock<Arc<Matcher>>,
    upstream: RwLock<Arc<Upstream>>,
    pub cache: Cache,
    pub querylog: QueryLog,
    pub total: AtomicU64,
    pub blocked: AtomicU64,
    lists: Mutex<ListState>,
    refreshing: AtomicBool,
    /// Wakes the updater early; `force_refresh` says whether to re-download fresh lists too.
    refresh_now: Notify,
    force_refresh: AtomicBool,
    /// Serializes settings changes.
    applying: tokio::sync::Mutex<()>,
    started_at: u64,
}

impl Shared {
    /// Builds everything from cached lists. Slow with big lists: call off the async runtime.
    pub fn new(cfg: Config, custom_rules: &str) -> Result<Arc<Self>> {
        let upstream = Upstream::new(&cfg.upstream).context("setting up the resolvers")?;
        let built = lists::build_matcher(&cfg, custom_rules);
        info!(rules = built.matcher.len(), "loaded cached blocklists");
        let log_size = if cfg.query_log.enabled { cfg.query_log.size } else { 0 };
        Ok(Arc::new(Self {
            matcher: RwLock::new(Arc::new(built.matcher)),
            upstream: RwLock::new(Arc::new(upstream)),
            cache: Cache::new(cache::DEFAULT_CAPACITY),
            querylog: QueryLog::new(log_size),
            total: AtomicU64::new(0),
            blocked: AtomicU64::new(0),
            lists: Mutex::new(ListState { counts: built.counts, custom_rules: built.custom_rules, errors: HashMap::new() }),
            refreshing: AtomicBool::new(false),
            refresh_now: Notify::new(),
            force_refresh: AtomicBool::new(false),
            applying: tokio::sync::Mutex::new(()),
            started_at: crate::querylog::now_ms() / 1000,
            cfg: RwLock::new(Arc::new(cfg)),
        }))
    }

    pub fn config(&self) -> Arc<Config> {
        self.cfg.read().unwrap().clone()
    }

    pub fn matcher(&self) -> Arc<Matcher> {
        self.matcher.read().unwrap().clone()
    }

    pub fn upstream(&self) -> Arc<Upstream> {
        self.upstream.read().unwrap().clone()
    }

    pub(crate) fn set_upstream(&self, up: Upstream) {
        *self.upstream.write().unwrap() = Arc::new(up);
    }

    fn set_matcher(&self, built: lists::Built) {
        let mut st = self.lists.lock().unwrap();
        st.counts = built.counts;
        st.custom_rules = built.custom_rules;
        drop(st);
        *self.matcher.write().unwrap() = Arc::new(built.matcher);
    }

    async fn rebuild_matcher(&self) -> Result<()> {
        let cfg = self.config();
        let built = tokio::task::spawn_blocking(move || lists::build_matcher(&cfg, &store::load_custom_rules())).await?;
        info!(rules = built.matcher.len(), "blocklists reloaded");
        self.set_matcher(built);
        Ok(())
    }

    /// Asks the updater to check the lists now; with `force`, also re-download fresh ones.
    pub fn request_refresh(&self, force: bool) {
        if force {
            self.force_refresh.store(true, Relaxed);
        }
        self.refresh_now.notify_one();
    }

    /// Validates and saves a settings change, then switches to it without dropping a query.
    pub async fn apply_update(&self, mut update: ConfigUpdate) -> Result<()> {
        let _guard = self.applying.lock().await;
        let old = self.config();
        let old_rules = store::load_custom_rules();
        update = tokio::task::spawn_blocking(move || -> Result<ConfigUpdate> {
            update.validate()?;
            store::apply(&update)?;
            Ok(update)
        })
        .await??;
        let cfg = update.config.clone();

        let new_upstream = (cfg.upstream != old.upstream).then(|| Upstream::new(&cfg.upstream)).transpose()?;
        let lists_changed = cfg.lists != old.lists || update.custom_rules != old_rules || !update.uploads.is_empty();
        *self.cfg.write().unwrap() = Arc::new(cfg.clone());

        if let Some(up) = new_upstream {
            self.set_upstream(up);
            // Answers came from servers the user no longer wants.
            self.cache.clear();
            info!("resolvers changed");
        }
        self.querylog.set_capacity(if cfg.query_log.enabled { cfg.query_log.size } else { 0 });
        if lists_changed {
            self.rebuild_matcher().await?;
            let ids: Vec<&str> = cfg.lists.iter().map(|l| l.id.as_str()).collect();
            self.lists.lock().unwrap().errors.retain(|id, _| ids.contains(&id.as_str()));
        }
        // Downloads lists that were just added; a no-op for the rest.
        self.request_refresh(false);
        info!("settings applied");
        Ok(())
    }

    pub fn status(&self) -> Status {
        let cfg = self.config();
        let matcher = self.matcher();
        let up = self.upstream();
        let st = self.lists.lock().unwrap();
        let lists = cfg
            .lists
            .iter()
            .map(|l| ListStatus {
                id: l.id.clone(),
                name: l.name.clone(),
                enabled: l.enabled,
                imported: l.is_imported(),
                rules: st.counts.get(&l.id).map(|&n| n as u64),
                updated_at: lists::updated_at(&l.id),
                error: st.errors.get(&l.id).cloned(),
            })
            .collect();
        Status {
            version: env!("CARGO_PKG_VERSION").to_string(),
            started_at: self.started_at,
            queries: self.total.load(Relaxed),
            blocked: self.blocked.load(Relaxed),
            cache_hits: self.cache.hits.load(Relaxed),
            cache_misses: self.cache.misses.load(Relaxed),
            cache_entries: self.cache.len() as u64,
            fallback_queries: up.fallback_queries.load(Relaxed),
            blocked_domains: matcher.len() as u64,
            custom_rules: st.custom_rules as u64,
            matcher_bytes: matcher.memory_bytes() as u64,
            resolvers: up.status(),
            lists,
            refreshing: self.refreshing.load(Relaxed),
            query_log: self.querylog.enabled(),
        }
    }
}

/// Resolves list-download hosts through our own upstream: encrypted, and never through the
/// blocklist, so a list can't block its own updates.
struct UpstreamLookup(Arc<Shared>);

impl reqwest::dns::Resolve for UpstreamLookup {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let shared = self.0.clone();
        let host = name.as_str().to_string();
        Box::pin(async move {
            let up = shared.upstream();
            let mut ips: Vec<IpAddr> = Vec::new();
            let mut last: Option<anyhow::Error> = None;
            for t in [RecordType::A, RecordType::AAAA] {
                let r = async {
                    let answer = up.resolve(&wire::build_query(&host, t)?).await?;
                    wire::addresses(&answer.wire)
                }
                .await;
                match r {
                    Ok((found, _)) => ips.extend(found),
                    Err(e) => last = Some(e),
                }
            }
            if ips.is_empty() {
                let e = last.unwrap_or_else(|| anyhow::anyhow!("{host} has no addresses"));
                return Err(e.into());
            }
            let addrs: reqwest::dns::Addrs = Box::new(ips.into_iter().map(|ip| SocketAddr::new(ip, 0)));
            Ok(addrs)
        })
    }
}

async fn updater(state: Arc<Shared>) {
    let client = match reqwest::Client::builder()
        .dns_resolver(Arc::new(UpstreamLookup(state.clone())))
        .timeout(Duration::from_secs(120))
        .user_agent(concat!("foxholepro/", env!("CARGO_PKG_VERSION")))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            warn!(error = %e, "cannot build HTTP client; list updates disabled");
            return;
        }
    };
    loop {
        let force = state.force_refresh.swap(false, Relaxed);
        let cfg = state.config();
        state.refreshing.store(true, Relaxed);
        let results = lists::refresh(&cfg, &client, force).await;
        state.refreshing.store(false, Relaxed);

        let mut changed = false;
        let mut failed = false;
        {
            let mut st = state.lists.lock().unwrap();
            for (id, r) in results {
                match r {
                    Fetched::Updated => {
                        changed = true;
                        st.errors.remove(&id);
                    }
                    Fetched::Skipped => {}
                    Fetched::Failed(e) => {
                        failed = true;
                        st.errors.insert(id, e);
                    }
                }
            }
        }
        if changed {
            if let Err(e) = state.rebuild_matcher().await {
                warn!(error = %e, "couldn't rebuild the blocklists");
            }
        }
        // Retry sooner after a failure (e.g. no network at boot).
        let wait = if failed { Duration::from_secs(600) } else { Duration::from_secs(cfg.update_interval_hours.max(1) * 3600) };
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = state.refresh_now.notified() => {}
        }
    }
}

/// Where to listen. The service always uses port 53 on loopback; other ports are for development.
#[derive(Clone, Copy, Debug)]
pub struct Listen {
    pub port: u16,
}

impl Default for Listen {
    fn default() -> Self {
        Self { port: 53 }
    }
}

/// Starts the DNS listeners on [::1]. Fails if the port can't be had there right now, typically
/// because another program holds it; nothing is left bound then.
async fn listen_v6(port: u16, state: &Arc<Shared>) -> std::io::Result<()> {
    let udp = UdpSocket::bind((Ipv6Addr::LOCALHOST, port)).await?;
    let tcp = TcpListener::bind((Ipv6Addr::LOCALHOST, port)).await?;
    tokio::spawn(dns::serve_udp(udp, state.clone()));
    tokio::spawn(dns::serve_tcp(tcp, state.clone()));
    Ok(())
}

/// Runs the resolver until `shutdown` is notified. If `manage_dns`, points Windows at us while
/// running and restores the original settings on exit. `on_ready` is called once the DNS
/// listeners are bound, i.e. once the resolver can actually answer.
pub async fn run(cfg: Config, shutdown: Arc<Notify>, manage_dns: bool, listen: Listen, on_ready: impl FnOnce()) -> Result<()> {
    // Start protecting immediately from the cached lists; fresh downloads swap in later.
    let rules = store::load_custom_rules();
    let state = tokio::task::spawn_blocking(move || Shared::new(cfg, &rules)).await??;

    // Bind first: if the port is taken we fail *before* touching the system's DNS settings.
    let v4 = Ipv4Addr::LOCALHOST;
    let udp = UdpSocket::bind((v4, listen.port))
        .await
        .with_context(|| format!("cannot listen on 127.0.0.1:{}/UDP (another DNS service, ICS or Docker may be using it)", listen.port))?;
    let tcp = TcpListener::bind((v4, listen.port)).await.with_context(|| format!("cannot listen on 127.0.0.1:{}/TCP", listen.port))?;
    tokio::spawn(dns::serve_udp(udp, state.clone()));
    tokio::spawn(dns::serve_tcp(tcp, state.clone()));

    let mut ipv6 = match listen_v6(listen.port, &state).await {
        Ok(()) => true,
        Err(e) => {
            warn!(error = %e, "could not listen on [::1]; IPv6 DNS settings are left alone until it can, which is tried again on every check");
            false
        }
    };
    info!(ipv6, port = listen.port, "DNS listener ready on loopback");
    on_ready();

    tokio::spawn(updater(state.clone()));
    tokio::spawn(crate::ipc::serve(state.clone()));

    // Make sure all active adapters point at us: immediately, whenever Windows reports an
    // interface/address change (Wi-Fi switch, VPN, new adapter, DHCP), and every few minutes as a
    // safety net in case something rewrites the settings without a network change.
    let watcher = if manage_dns {
        sysdns::Watcher::new().map_err(|e| warn!(error = %e, "cannot watch network changes; polling only")).ok()
    } else {
        None
    };
    let mut tick = tokio::time::interval(Duration::from_secs(if watcher.is_some() { 300 } else { 60 }));
    loop {
        tokio::select! {
            _ = shutdown.notified() => break,
            _ = tick.tick() => {}
            _ = async { match &watcher { Some(w) => w.changed().await, None => std::future::pending().await } } => {
                // CDN answers depend on where we are; after a network change, ask again.
                state.cache.clear();
                // Changes arrive in bursts (link up, DHCP, IPv6 autoconfiguration): let them settle,
                // without delaying a shutdown that arrives meanwhile.
                tokio::select! {
                    _ = shutdown.notified() => break,
                    _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                }
            }
        }
        // Whatever kept us off [::1] (another program on the port, a slow start at boot) may be
        // gone. Until then Windows may send some lookups to the adapters' own IPv6 DNS servers.
        if !ipv6 {
            match listen_v6(listen.port, &state).await {
                Ok(()) => {
                    ipv6 = true;
                    info!("now listening on [::1]; IPv6 DNS settings will point at Foxhole Pro too");
                }
                Err(e) => debug!(error = %e, "still can't listen on [::1]"),
            }
        }
        if manage_dns {
            match tokio::task::spawn_blocking(move || sysdns::apply(ipv6)).await {
                Ok(Err(e)) => warn!(error = %e, "failed to apply system DNS settings"),
                Err(e) => warn!(error = %e, "DNS task panicked"),
                _ => {}
            }
        }
    }
    // Stop watching before restoring, so our own changes don't wake anything. (Off Windows the
    // watcher is a stub with nothing to cancel.)
    #[allow(clippy::drop_non_drop)]
    drop(watcher);

    info!(
        total = state.total.load(Relaxed),
        blocked = state.blocked.load(Relaxed),
        cache_hits = state.cache.hits.load(Relaxed),
        cache_misses = state.cache.misses.load(Relaxed),
        "shutting down"
    );
    if manage_dns {
        if let Ok(Err(e)) = tokio::task::spawn_blocking(sysdns::restore).await {
            warn!(error = %e, "failed to restore DNS settings; run `foxholepro off`");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::Message;
    use hickory_proto::rr::{rdata::A, RData};

    #[tokio::test]
    async fn the_ipv6_listener_starts_once_the_port_is_free() {
        let mut cfg = Config::default();
        cfg.lists.clear();
        let state = Shared::new(cfg, "||ads.example^\n").unwrap();

        // Another program holds the port on [::1].
        let squatter = std::net::UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
        let port = squatter.local_addr().unwrap().port();
        assert!(listen_v6(port, &state).await.is_err());

        // It lets go; the next try takes the port and answers there.
        drop(squatter);
        listen_v6(port, &state).await.unwrap();
        let client = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).await.unwrap();
        let query = wire::build_query("x.ads.example", RecordType::A).unwrap();
        client.send_to(&query, (Ipv6Addr::LOCALHOST, port)).await.unwrap();
        let mut buf = [0u8; 512];
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut buf)).await.unwrap().unwrap();
        let r = Message::from_vec(&buf[..n]).unwrap();
        assert_eq!(r.answers[0].data, RData::A(A(Ipv4Addr::UNSPECIFIED)), "blocked by the user's rule");
    }
}

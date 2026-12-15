//! Finds the addresses of DoH servers without using the system resolver, which is us.
//!
//! Hosts with configured addresses (every preset) are answered from those. Any other host (a
//! custom resolver given only by URL) is looked up over plain DNS through the bootstrap servers
//! and remembered for as long as the answer's TTL allows. This leaks only the resolver's own host
//! name, once in a while, to the bootstrap server.

use crate::wire;
use anyhow::{anyhow, Result};
use hickory_proto::rr::RecordType;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tracing::{debug, warn};

const MIN_TTL: u64 = 300;
const MAX_TTL: u64 = 86_400;

pub struct Bootstrap {
    pinned: HashMap<String, Vec<IpAddr>>,
    servers: Vec<SocketAddr>,
    timeout: Duration,
    cache: Mutex<HashMap<String, (Vec<IpAddr>, Instant)>>,
}

impl Bootstrap {
    pub fn new(pinned: HashMap<String, Vec<IpAddr>>, servers: &[IpAddr], timeout: Duration) -> Arc<Self> {
        Arc::new(Self {
            pinned,
            servers: servers.iter().map(|ip| SocketAddr::new(*ip, 53)).collect(),
            timeout,
            cache: Mutex::default(),
        })
    }

    /// IPv4 addresses first: IPv6 connectivity is more often broken than absent.
    pub async fn lookup(&self, host: &str) -> Result<Vec<IpAddr>> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if let Some(ips) = self.pinned.get(&host) {
            return Ok(ips.clone());
        }
        let stale = {
            let cache = self.cache.lock().unwrap();
            match cache.get(&host) {
                Some((ips, expires)) if *expires > Instant::now() => return Ok(ips.clone()),
                Some((ips, _)) => Some(ips.clone()),
                None => None,
            }
        };
        match self.query(&host).await {
            Ok((ips, ttl)) => {
                let ttl = Duration::from_secs(u64::from(ttl).clamp(MIN_TTL, MAX_TTL));
                debug!(%host, ?ips, "looked up resolver address");
                self.cache.lock().unwrap().insert(host, (ips.clone(), Instant::now() + ttl));
                Ok(ips)
            }
            // An old answer beats none: resolvers rarely move.
            Err(e) => match stale {
                Some(ips) => {
                    warn!(%host, error = %e, "couldn't refresh resolver address; using the last one");
                    Ok(ips)
                }
                None => Err(e),
            },
        }
    }

    async fn query(&self, host: &str) -> Result<(Vec<IpAddr>, u32)> {
        let mut last = anyhow!("no bootstrap servers configured");
        for &server in &self.servers {
            let (a, aaaa) = tokio::join!(self.ask(server, host, RecordType::A), self.ask(server, host, RecordType::AAAA));
            let mut ips = Vec::new();
            let mut ttl = u32::MAX;
            for r in [a, aaaa] {
                match r {
                    Ok((found, t)) if !found.is_empty() => {
                        ips.extend(found);
                        ttl = ttl.min(t);
                    }
                    Ok(_) => {}
                    Err(e) => last = e,
                }
            }
            if !ips.is_empty() {
                return Ok((ips, ttl));
            }
        }
        Err(last.context(format!("couldn't look up {host}")))
    }

    async fn ask(&self, server: SocketAddr, host: &str, t: RecordType) -> Result<(Vec<IpAddr>, u32)> {
        let q = wire::build_query(host, t)?;
        let answer = wire::udp_exchange(server, &q, self.timeout).await?;
        wire::addresses(&answer)
    }
}

/// Plugs `Bootstrap` into reqwest, so the DoH client never touches the system resolver.
pub struct Resolver(pub Arc<Bootstrap>);

impl reqwest::dns::Resolve for Resolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let b = self.0.clone();
        let host = name.as_str().to_string();
        Box::pin(async move {
            let ips = b.lookup(&host).await.map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
            // The port is replaced by the URL's.
            let addrs: reqwest::dns::Addrs = Box::new(ips.into_iter().map(|ip| SocketAddr::new(ip, 0)));
            Ok(addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{Message, MessageType};
    use hickory_proto::rr::{rdata::A, RData, Record};
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::UdpSocket;

    /// Answers A queries with 192.0.2.7 (TTL 600) and AAAA queries with nothing; counts queries.
    async fn dns_server(count: Arc<AtomicUsize>) -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                count.fetch_add(1, Ordering::SeqCst);
                let q = Message::from_vec(&buf[..n]).unwrap();
                let mut r = Message::new(q.id, MessageType::Response, q.op_code);
                r.add_queries(q.queries.clone());
                if q.queries[0].query_type() == RecordType::A {
                    r.add_answer(Record::from_rdata(q.queries[0].name().clone(), 600, RData::A(A(Ipv4Addr::new(192, 0, 2, 7)))));
                }
                let _ = sock.send_to(&r.to_vec().unwrap(), peer).await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn pinned_hosts_need_no_lookup() {
        let mut pinned = HashMap::new();
        pinned.insert("dns.example".to_string(), vec!["192.0.2.1".parse().unwrap()]);
        let b = Bootstrap::new(pinned, &[], Duration::from_millis(200));
        assert_eq!(b.lookup("DNS.example.").await.unwrap(), vec!["192.0.2.1".parse::<IpAddr>().unwrap()]);
        assert!(b.lookup("other.example").await.is_err());
    }

    #[tokio::test]
    async fn looks_up_and_caches() {
        let count = Arc::new(AtomicUsize::new(0));
        // `new` always uses port 53, so build it by hand to reach the test server.
        let b = Bootstrap {
            pinned: HashMap::new(),
            servers: vec![dns_server(count.clone()).await],
            timeout: Duration::from_secs(1),
            cache: Mutex::default(),
        };
        assert_eq!(b.lookup("doh.example").await.unwrap(), vec!["192.0.2.7".parse::<IpAddr>().unwrap()]);
        assert_eq!(count.load(Ordering::SeqCst), 2, "one A and one AAAA query");
        b.lookup("doh.example").await.unwrap();
        assert_eq!(count.load(Ordering::SeqCst), 2, "second lookup served from cache");
    }
}

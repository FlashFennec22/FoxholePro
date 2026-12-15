//! Small DNS message helpers shared by the bootstrap lookups and the plain-DNS fallback.

use anyhow::{bail, ensure, Result};
use hickory_proto::op::{Message, MessageType, Query};
use hickory_proto::rr::{Name, RData, RecordType};
use std::{
    net::{IpAddr, SocketAddr},
    str::FromStr,
    time::Duration,
};
use tokio::{net::UdpSocket, time::timeout};

/// A recursive query for `name`, with a random ID.
pub fn build_query(name: &str, rtype: RecordType) -> Result<Vec<u8>> {
    let mut m = Message::query();
    m.metadata.id = random_id();
    m.metadata.recursion_desired = true;
    m.add_query(Query::query(Name::from_str(&format!("{}.", name.trim_end_matches('.')))?, rtype));
    Ok(m.to_vec()?)
}

/// Not cryptographic; it only has to differ between queries. Answers are also checked against
/// the question and only accepted from the server asked.
pub fn random_id() -> u16 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos()));
    h.finish() as u16
}

/// The addresses in an answer and the smallest TTL among them.
pub fn addresses(wire: &[u8]) -> Result<(Vec<IpAddr>, u32)> {
    let m = Message::from_vec(wire)?;
    ensure!(m.message_type == MessageType::Response, "not a DNS response");
    let mut ips = Vec::new();
    let mut ttl = u32::MAX;
    for r in &m.answers {
        let ip = match &r.data {
            RData::A(a) => IpAddr::V4(a.0),
            RData::AAAA(a) => IpAddr::V6(a.0),
            _ => continue,
        };
        ips.push(ip);
        ttl = ttl.min(r.ttl);
    }
    let ttl = if ips.is_empty() { 0 } else { ttl };
    Ok((ips, ttl))
}

/// Sends `packet` over plain UDP and waits for the matching reply.
pub async fn udp_exchange(server: SocketAddr, packet: &[u8], wait: Duration) -> Result<Vec<u8>> {
    ensure!(packet.len() >= 12, "short DNS query");
    let bind: SocketAddr = if server.is_ipv6() { "[::]:0".parse()? } else { "0.0.0.0:0".parse()? };
    let sock = UdpSocket::bind(bind).await?;
    // Connected: the OS drops datagrams from any other address.
    sock.connect(server).await?;
    sock.send(packet).await?;
    let mut buf = vec![0u8; 4096];
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        let n = match timeout(deadline.saturating_duration_since(tokio::time::Instant::now()), sock.recv(&mut buf)).await {
            Ok(r) => r?,
            Err(_) => bail!("no answer from {server}"),
        };
        // Ignore stray replies (e.g. late answers to an earlier query) rather than fail.
        if n >= 12 && buf[..2] == packet[..2] {
            buf.truncate(n);
            return Ok(buf);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::{rdata::A, Record};
    use std::net::Ipv4Addr;

    #[test]
    fn query_and_addresses() {
        let q = build_query("Example.COM", RecordType::A).unwrap();
        let req = Message::from_vec(&q).unwrap();
        assert_eq!(req.queries[0].name().to_ascii(), "example.com.");
        let mut resp = Message::new(req.id, MessageType::Response, req.op_code);
        resp.add_queries(req.queries.clone());
        resp.add_answer(Record::from_rdata(req.queries[0].name().clone(), 300, RData::A(A(Ipv4Addr::new(192, 0, 2, 1)))));
        resp.add_answer(Record::from_rdata(req.queries[0].name().clone(), 60, RData::A(A(Ipv4Addr::new(192, 0, 2, 2)))));
        let (ips, ttl) = addresses(&resp.to_vec().unwrap()).unwrap();
        assert_eq!(ips.len(), 2);
        assert_eq!(ttl, 60);
    }

    #[tokio::test]
    async fn udp_exchange_ignores_mismatched_ids() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, peer) = server.recv_from(&mut buf).await.unwrap();
            let mut wrong = buf[..n].to_vec();
            wrong[0] ^= 0xff;
            server.send_to(&wrong, peer).await.unwrap();
            server.send_to(&buf[..n], peer).await.unwrap();
        });
        let q = build_query("example.com", RecordType::A).unwrap();
        let r = udp_exchange(addr, &q, Duration::from_secs(2)).await.unwrap();
        assert_eq!(r, q);
    }
}

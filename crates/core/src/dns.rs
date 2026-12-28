//! The local DNS server: blocks, answers from the cache, or forwards upstream.

use crate::{
    cache,
    engine::Shared,
    querylog::{self, Outcome},
    rules::Verdict,
};
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{rdata::{A, AAAA}, RData, Record, RecordType};
use std::{
    net::{Ipv4Addr, Ipv6Addr},
    sync::{atomic::Ordering::Relaxed, Arc},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};
use tracing::{debug, warn};

const BLOCK_TTL: u32 = 300;
/// Firefox checks this name before enabling its built-in DoH; NXDOMAIN keeps it on system DNS.
const FIREFOX_CANARY: &str = "use-application-dns.net";

pub(crate) fn base_response(req: &Message, rcode: ResponseCode) -> Message {
    let mut resp = Message::error_msg(req.id, req.op_code, rcode);
    resp.metadata.recursion_desired = req.recursion_desired;
    resp.metadata.recursion_available = true;
    resp.add_queries(req.queries.iter().cloned());
    resp
}

fn blocked_response(req: &Message, q: &Query) -> Option<Vec<u8>> {
    let mut resp = base_response(req, ResponseCode::NoError);
    match q.query_type() {
        RecordType::A => {
            resp.add_answer(Record::from_rdata(q.name().clone(), BLOCK_TTL, RData::A(A(Ipv4Addr::UNSPECIFIED))));
        }
        RecordType::AAAA => {
            resp.add_answer(Record::from_rdata(q.name().clone(), BLOCK_TTL, RData::AAAA(AAAA(Ipv6Addr::UNSPECIFIED))));
        }
        // HTTPS/SVCB and everything else: NOERROR with an empty answer (NODATA)
        _ => {}
    }
    resp.to_vec().ok()
}

/// What to write in the query log once the query is answered.
struct LogDraft {
    name: String,
    qtype: String,
    outcome: Outcome,
    rule: Option<String>,
    list: Option<String>,
}

/// Core logic shared by UDP and TCP: block locally, answer from the cache, or forward upstream.
pub(crate) async fn handle(packet: &[u8], state: &Shared) -> Option<Vec<u8>> {
    let t0 = Instant::now();
    let req = Message::from_vec(packet).ok()?;
    state.total.fetch_add(1, Relaxed);
    let logging = state.querylog.enabled();

    let mut cache_key = None;
    let mut draft = None;
    if req.message_type == MessageType::Query && req.op_code == OpCode::Query && req.queries.len() == 1 {
        let q = &req.queries[0];
        let name = q.name().to_ascii().trim_end_matches('.').to_ascii_lowercase();

        if name == FIREFOX_CANARY {
            return base_response(&req, ResponseCode::NXDomain).to_vec().ok();
        }
        let mut d = logging.then(|| LogDraft {
            name: name.clone(),
            qtype: q.query_type().to_string(),
            outcome: Outcome::Resolved,
            rule: None,
            list: None,
        });
        let matcher = state.matcher();
        match matcher.check(&name) {
            Verdict::Blocked(hit) => {
                state.blocked.fetch_add(1, Relaxed);
                debug!(%name, rule = hit.rule, "blocked");
                if let Some(mut d) = d {
                    d.outcome = Outcome::Blocked;
                    d.rule = Some(hit.rule.to_string());
                    d.list = hit.list.map(str::to_string);
                    log(state, d, None, t0);
                }
                return blocked_response(&req, q);
            }
            Verdict::Allowed(hit) => {
                if let Some(d) = &mut d {
                    d.outcome = Outcome::Allowed;
                    d.rule = Some(hit.rule.to_string());
                    d.list = hit.list.map(str::to_string);
                }
            }
            Verdict::Pass => {}
        }
        drop(matcher);
        // Checked after the blocklist, so a list update applies to cached names straight away.
        let key = cache::Key::new(&req, &name);
        if let Some(resp) = state.cache.get(&key, &req) {
            if let Some(mut d) = d {
                if d.outcome == Outcome::Resolved {
                    d.outcome = Outcome::Cached;
                }
                log(state, d, None, t0);
            }
            return Some(resp);
        }
        cache_key = Some(key);
        draft = d;
    }

    let upstream = state.upstream();
    match upstream.resolve(packet).await {
        Ok(answer) => {
            // Plain-DNS fallback answers can be forged by anyone on the network path. Kept out of
            // the cache, a forged one affects only this lookup and can't outlive the outage.
            if let Some(key) = cache_key.filter(|_| answer.encrypted) {
                state.cache.insert(key, &req, &answer.wire);
            }
            if let Some(d) = draft {
                log(state, d, Some(answer.via.to_string()), t0);
            }
            Some(answer.wire)
        }
        Err(e) => {
            debug!(error = %e, "upstream failure");
            if let Some(mut d) = draft {
                d.outcome = Outcome::Failed;
                log(state, d, None, t0);
            }
            base_response(&req, ResponseCode::ServFail).to_vec().ok()
        }
    }
}

fn log(state: &Shared, d: LogDraft, upstream: Option<String>, t0: Instant) {
    state.querylog.push(querylog::Entry {
        id: 0,
        time_ms: querylog::now_ms(),
        name: d.name,
        qtype: d.qtype,
        outcome: d.outcome,
        rule: d.rule,
        list: d.list,
        upstream,
        ms: t0.elapsed().as_secs_f32() * 1000.0,
    });
}

/// Large DoH answers can exceed what a UDP client accepts; set TC so it retries over TCP.
fn fit_udp(req: &[u8], resp: Vec<u8>) -> Vec<u8> {
    if resp.len() <= 512 {
        return resp;
    }
    let limit = Message::from_vec(req)
        .ok()
        .and_then(|m| m.edns.as_ref().map(|e| e.max_payload()))
        .map(|p| p.max(512) as usize)
        .unwrap_or(512);
    if resp.len() <= limit {
        return resp;
    }
    match Message::from_vec(&resp) {
        Ok(m) => m.truncate().to_vec().unwrap_or(resp),
        Err(_) => resp,
    }
}

pub async fn serve_udp(sock: UdpSocket, state: Arc<Shared>) {
    let sock = Arc::new(sock);
    let mut buf = vec![0u8; 4096];
    loop {
        let (n, peer) = match sock.recv_from(&mut buf).await {
            Ok(v) => v,
            // Windows reports ICMP "port unreachable" from earlier replies as a recv error; harmless.
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
            Err(e) => {
                warn!(error = %e, "UDP receive error");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let pkt = buf[..n].to_vec();
        let sock = sock.clone();
        let state = state.clone();
        tokio::spawn(async move {
            if let Some(resp) = handle(&pkt, &state).await {
                let resp = fit_udp(&pkt, resp);
                let _ = sock.send_to(&resp, peer).await;
            }
        });
    }
}

pub async fn serve_tcp(listener: TcpListener, state: Arc<Shared>) {
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                tokio::spawn(tcp_conn(stream, state.clone()));
            }
            Err(e) => {
                warn!(error = %e, "TCP accept error");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn tcp_conn(mut s: TcpStream, state: Arc<Shared>) {
    loop {
        let mut len = [0u8; 2];
        match timeout(Duration::from_secs(10), s.read_exact(&mut len)).await {
            Ok(Ok(_)) => {}
            _ => return,
        }
        let n = u16::from_be_bytes(len) as usize;
        if n == 0 {
            return;
        }
        let mut buf = vec![0u8; n];
        match timeout(Duration::from_secs(5), s.read_exact(&mut buf)).await {
            Ok(Ok(_)) => {}
            _ => return,
        }
        let Some(resp) = handle(&buf, &state).await else { return };
        let Some(out) = frame_tcp(&resp) else { return };
        if s.write_all(&out).await.is_err() {
            return;
        }
    }
}

/// `resp` with the length prefix DNS uses over TCP. None if it is too long for one: a wrapped
/// length would make the client misread everything that follows on the connection.
fn frame_tcp(resp: &[u8]) -> Option<Vec<u8>> {
    let len = u16::try_from(resp.len()).ok()?;
    let mut out = Vec::with_capacity(resp.len() + 2);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(resp);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config::{Config, Resolver}, querylog::Outcome};
    use hickory_proto::rr::Name;
    use std::str::FromStr;

    fn query(name: &str, t: RecordType) -> Message {
        let mut m = Message::query();
        m.metadata.id = 0x1234;
        m.metadata.recursion_desired = true;
        m.add_query(Query::query(Name::from_str(name).unwrap(), t));
        m
    }

    #[test]
    fn blocked_a_roundtrip() {
        let req = query("ads.example.com.", RecordType::A);
        let bytes = blocked_response(&req, &req.queries[0]).unwrap();
        let r = Message::from_vec(&bytes).unwrap();
        assert_eq!(r.id, 0x1234);
        assert_eq!(r.message_type, MessageType::Response);
        assert!(r.recursion_desired && r.recursion_available);
        assert_eq!(r.response_code, ResponseCode::NoError);
        assert_eq!(r.queries.len(), 1);
        assert_eq!(r.answers.len(), 1);
        assert_eq!(r.answers[0].data, RData::A(A(Ipv4Addr::UNSPECIFIED)));
    }

    #[test]
    fn blocked_aaaa_and_https() {
        let req = query("ads.example.com.", RecordType::AAAA);
        let r = Message::from_vec(&blocked_response(&req, &req.queries[0]).unwrap()).unwrap();
        assert_eq!(r.answers[0].data, RData::AAAA(AAAA(Ipv6Addr::UNSPECIFIED)));
        let req = query("ads.example.com.", RecordType::HTTPS);
        let r = Message::from_vec(&blocked_response(&req, &req.queries[0]).unwrap()).unwrap();
        assert!(r.answers.is_empty());
        assert_eq!(r.response_code, ResponseCode::NoError);
    }

    #[test]
    fn fit_udp_truncates_oversized() {
        let req = query("big.example.com.", RecordType::A);
        let mut resp = base_response(&req, ResponseCode::NoError);
        for i in 0..100u8 {
            resp.add_answer(Record::from_rdata(req.queries[0].name().clone(), 60, RData::A(A(Ipv4Addr::new(10, 0, 0, i)))));
        }
        let wire = resp.to_vec().unwrap();
        assert!(wire.len() > 512);
        let out = fit_udp(&req.to_vec().unwrap(), wire);
        assert!(out.len() <= 512);
        let r = Message::from_vec(&out).unwrap();
        assert!(r.truncation);
        assert_eq!(r.id, 0x1234);
        assert!(r.answers.is_empty());
    }

    #[test]
    fn tcp_length_prefix_never_wraps() {
        assert_eq!(frame_tcp(&[7, 8, 9]).unwrap(), [0, 3, 7, 8, 9]);
        let largest = frame_tcp(&vec![0; 65_535]).unwrap();
        assert_eq!((&largest[..2], largest.len()), (&[0xff, 0xff][..], 65_537));
        assert!(frame_tcp(&vec![0; 65_536]).is_none());
    }

    /// A plain-DNS server answering every query with a long-lived A record.
    async fn plain_server() -> std::net::SocketAddr {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok((n, peer)) = server.recv_from(&mut buf).await {
                let q = Message::from_vec(&buf[..n]).unwrap();
                let mut r = base_response(&q, ResponseCode::NoError);
                r.add_answer(Record::from_rdata(q.queries[0].name().clone(), 3600, RData::A(A(Ipv4Addr::new(192, 0, 2, 1)))));
                let _ = server.send_to(&r.to_vec().unwrap(), peer).await;
            }
        });
        addr
    }

    /// No working DoH at all, so every answer comes from the fallback.
    async fn state_with_fallback(user_rules: &str) -> Arc<Shared> {
        let mut cfg = Config::default();
        cfg.lists.clear();
        cfg.upstream.resolvers = vec![Resolver {
            name: "dead".into(),
            url: "http://127.0.0.1:9/dns-query".into(),
            ips: vec![],
            enabled: true,
        }];
        cfg.upstream.timeout_ms = 300;
        let state = Shared::new(cfg.clone(), user_rules).unwrap();
        let up = crate::upstream::Upstream::new(&cfg.upstream).unwrap().with_fallback(vec![plain_server().await]);
        state.set_upstream(up);
        state
    }

    #[tokio::test]
    async fn plain_dns_fallback_answers_are_not_cached() {
        let state = state_with_fallback("").await;
        let wire = handle(&query("www.example.com.", RecordType::A).to_vec().unwrap(), &state).await.unwrap();
        let r = Message::from_vec(&wire).unwrap();
        assert_eq!(r.answers[0].data, RData::A(A(Ipv4Addr::new(192, 0, 2, 1))));
        assert_eq!(state.cache.len(), 0);
    }

    #[tokio::test]
    async fn query_log_records_why() {
        let state = state_with_fallback("||ads.example^\n@@||ok.ads.example^\n").await;
        for name in ["x.ads.example.", "ok.ads.example.", "www.example.com."] {
            handle(&query(name, RecordType::A).to_vec().unwrap(), &state).await.unwrap();
        }
        let log = state.querylog.since(0, 10);
        assert_eq!(log.len(), 3);
        assert_eq!((log[0].outcome, log[0].rule.as_deref(), log[0].list.as_deref()), (Outcome::Blocked, Some("ads.example"), None));
        assert_eq!(log[1].outcome, Outcome::Allowed);
        assert_eq!(log[2].outcome, Outcome::Resolved);
        assert_eq!(log[2].upstream.as_deref(), Some(crate::upstream::FALLBACK_NAME));
        assert_eq!(state.blocked.load(Relaxed), 1);
    }
}

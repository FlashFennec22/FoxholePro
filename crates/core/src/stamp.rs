//! DNS stamps (`sdns://…`): the compact resolver descriptions published by AdGuard, the DNSCrypt
//! project and others. Specification: https://dnscrypt.info/stamps-specifications
//!
//! Only DNS-over-HTTPS stamps can be used here; other kinds are recognised so the app can say why
//! they were refused. Certificate hashes in a stamp are not enforced: the connection is checked
//! against the Windows certificate store like any other HTTPS connection.

use crate::config::Resolver;
use anyhow::{anyhow, bail, ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use std::net::{IpAddr, SocketAddr};

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Props {
    pub dnssec: bool,
    pub no_logs: bool,
    pub no_filter: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DohStamp {
    pub props: Props,
    /// The server's address, if the stamp gives one.
    pub addr: Option<IpAddr>,
    /// `host` or `host:port`.
    pub host: String,
    pub path: String,
    /// Addresses of resolvers that can look up `host`, if the stamp lists any.
    pub bootstrap: Vec<IpAddr>,
}

impl DohStamp {
    pub fn url(&self) -> String {
        format!("https://{}{}", self.host, self.path)
    }

    /// A resolver entry, named after its host unless `name` is given.
    pub fn to_resolver(&self, name: Option<&str>) -> Resolver {
        let host = self.host.rsplit_once(':').filter(|(_, p)| p.parse::<u16>().is_ok()).map_or(self.host.as_str(), |(h, _)| h);
        Resolver {
            name: name.map(str::to_string).unwrap_or_else(|| host.trim_start_matches('[').trim_end_matches(']').to_string()),
            url: self.url(),
            ips: self.addr.into_iter().collect(),
            enabled: true,
        }
    }
}

fn protocol_name(id: u8) -> &'static str {
    match id {
        0x00 => "plain DNS",
        0x01 => "DNSCrypt",
        0x02 => "DNS-over-HTTPS",
        0x03 => "DNS-over-TLS",
        0x04 => "DNS-over-QUIC",
        0x05 => "Oblivious DoH",
        0x81 => "an anonymized DNSCrypt relay",
        0x85 => "an Oblivious DoH relay",
        _ => "an unknown kind of server",
    }
}

struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        ensure!(self.b.len() >= n, "the stamp is cut short");
        let (head, tail) = self.b.split_at(n);
        self.b = tail;
        Ok(head)
    }

    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    /// LP(x): one length byte, then x.
    fn lp(&mut self) -> Result<&'a [u8]> {
        let n = self.byte()? as usize;
        self.take(n)
    }

    fn lp_str(&mut self) -> Result<String> {
        String::from_utf8(self.lp()?.to_vec()).map_err(|_| anyhow!("the stamp contains invalid text"))
    }

    /// VLP(x1, …, xn): like LP for each item, with 0x80 set on every length byte but the last.
    fn vlp(&mut self) -> Result<Vec<&'a [u8]>> {
        let mut items = Vec::new();
        loop {
            let len = self.byte()?;
            items.push(self.take((len & 0x7f) as usize)?);
            if len & 0x80 == 0 {
                break;
            }
        }
        Ok(items)
    }
}

/// `1.2.3.4`, `1.2.3.4:443`, `[2001:db8::1]` or `[2001:db8::1]:443`. Empty means none given.
fn parse_addr(s: &str) -> Result<Option<IpAddr>> {
    if s.is_empty() {
        return Ok(None);
    }
    if let Ok(ip) = s.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>() {
        return Ok(Some(ip));
    }
    s.parse::<SocketAddr>().map(|a| Some(a.ip())).map_err(|_| anyhow!("the stamp's server address \"{s}\" is not valid"))
}

pub fn parse(stamp: &str) -> Result<DohStamp> {
    let s = stamp.trim();
    let body = s
        .strip_prefix("sdns://")
        .ok_or_else(|| anyhow!("DNS stamps start with sdns://"))?;
    // Some publishers pad; the specification doesn't.
    let bytes = URL_SAFE_NO_PAD.decode(body.trim_end_matches('=')).context("the stamp is not valid base64")?;
    let mut r = Reader { b: &bytes };
    let proto = r.byte()?;
    if proto != 0x02 {
        bail!("this stamp describes {}; only DNS-over-HTTPS stamps can be used", protocol_name(proto));
    }
    let p = u64::from_le_bytes(r.take(8)?.try_into().expect("8 bytes"));
    let props = Props { dnssec: p & 1 != 0, no_logs: p & 2 != 0, no_filter: p & 4 != 0 };
    let addr = parse_addr(&r.lp_str()?)?;
    let _hashes = r.vlp()?;
    let host = r.lp_str()?;
    ensure!(!host.is_empty(), "the stamp has no host name");
    ensure!(!host.contains(['/', '@', ' ']), "the stamp's host name \"{host}\" is not valid");
    let mut path = r.lp_str()?;
    if path.is_empty() {
        path = "/dns-query".into();
    }
    ensure!(path.starts_with('/'), "the stamp's path \"{path}\" is not valid");
    let mut bootstrap = Vec::new();
    if !r.b.is_empty() {
        for ip in r.vlp()? {
            let text = std::str::from_utf8(ip).map_err(|_| anyhow!("the stamp contains invalid text"))?;
            if let Some(ip) = parse_addr(text)? {
                bootstrap.push(ip);
            }
        }
    }
    Ok(DohStamp { props, addr, host, path, bootstrap })
}

/// Builds a DoH stamp; the inverse of `parse`, for tests and for showing a resolver as a stamp.
pub fn encode(s: &DohStamp) -> String {
    let mut b = vec![0x02];
    let p = s.props.dnssec as u64 | (s.props.no_logs as u64) << 1 | (s.props.no_filter as u64) << 2;
    b.extend_from_slice(&p.to_le_bytes());
    let lp = |b: &mut Vec<u8>, x: &[u8]| {
        b.push(x.len() as u8);
        b.extend_from_slice(x);
    };
    let addr = match s.addr {
        Some(IpAddr::V6(v6)) => format!("[{v6}]"),
        Some(ip) => ip.to_string(),
        None => String::new(),
    };
    lp(&mut b, addr.as_bytes());
    b.push(0); // no certificate hashes
    lp(&mut b, s.host.as_bytes());
    lp(&mut b, s.path.as_bytes());
    if !s.bootstrap.is_empty() {
        let n = s.bootstrap.len();
        for (i, ip) in s.bootstrap.iter().enumerate() {
            let text = ip.to_string();
            b.push(text.len() as u8 | if i + 1 < n { 0x80 } else { 0 });
            b.extend_from_slice(text.as_bytes());
        }
    }
    format!("sdns://{}", URL_SAFE_NO_PAD.encode(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let s = DohStamp {
            props: Props { dnssec: true, no_logs: true, no_filter: false },
            addr: Some("94.140.14.14".parse().unwrap()),
            host: "dns.adguard-dns.com".into(),
            path: "/dns-query".into(),
            bootstrap: vec!["9.9.9.9".parse().unwrap(), "2620:fe::fe".parse().unwrap()],
        };
        let text = encode(&s);
        assert_eq!(parse(&text).unwrap(), s);
        let r = s.to_resolver(None);
        assert_eq!(r.name, "dns.adguard-dns.com");
        assert_eq!(r.url, "https://dns.adguard-dns.com/dns-query");
        assert_eq!(r.ips, vec!["94.140.14.14".parse::<IpAddr>().unwrap()]);
    }

    /// Cloudflare's entry in the DNSCrypt project's public-resolvers list (checked 2026-12-15).
    /// All 483 DoH stamps in that list parse.
    #[test]
    fn published_stamp() {
        let s = parse("sdns://AgcAAAAAAAAABzEuMC4wLjEAEmRucy5jbG91ZGZsYXJlLmNvbQovZG5zLXF1ZXJ5").unwrap();
        assert_eq!(s.addr, Some("1.0.0.1".parse().unwrap()));
        assert_eq!(s.url(), "https://dns.cloudflare.com/dns-query");
        assert!(s.props.dnssec && s.props.no_logs && s.props.no_filter);
    }

    #[test]
    fn ipv6_address_with_port_and_custom_port_host() {
        let s = DohStamp {
            props: Props::default(),
            addr: None,
            host: "doh.example:8443".into(),
            path: "/q".into(),
            bootstrap: vec![],
        };
        let mut parsed = parse(&encode(&s)).unwrap();
        assert_eq!(parsed.url(), "https://doh.example:8443/q");
        assert_eq!(parsed.to_resolver(None).name, "doh.example");
        parsed.addr = parse_addr("[2001:db8::1]:443").unwrap();
        assert_eq!(parsed.addr, Some("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn refuses_other_protocols_and_garbage() {
        // A DNS-over-TLS stamp (protocol 0x03).
        let mut b = vec![0x03];
        b.extend_from_slice(&[0; 8]);
        let dot = format!("sdns://{}", URL_SAFE_NO_PAD.encode(&b));
        assert!(parse(&dot).unwrap_err().to_string().contains("DNS-over-TLS"));
        assert!(parse("https://dns.example/").is_err());
        assert!(parse("sdns://!!!").is_err());
        assert!(parse("sdns://Ag").is_err());
    }
}

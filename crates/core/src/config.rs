//! Settings, as stored in %ProgramData%\FoxholePro\config.toml and edited through the app.
//!
//! Everything that arrives from outside (the file, or the app over the control channel) goes
//! through `validate` before the service acts on it.

use crate::{paths, presets};
use anyhow::{bail, ensure, Context, Result};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, net::IpAddr, path::Path};

pub const MAX_RESOLVERS: usize = 32;
/// Lists are numbered with a byte in the matcher, which reserves a few values.
pub const MAX_LISTS: usize = 200;
pub const MAX_LIST_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_CUSTOM_RULES_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_QUERY_LOG: usize = 10_000;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// How often to re-download blocklists, in hours.
    pub update_interval_hours: u64,
    pub upstream: UpstreamConfig,
    pub lists: Vec<ListConfig>,
    pub query_log: QueryLogConfig,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct UpstreamConfig {
    /// DNS-over-HTTPS resolvers, tried in order. One that fails 3 queries in a row is skipped for 30 s.
    pub resolvers: Vec<Resolver>,
    /// Per-attempt timeout for each upstream, in milliseconds.
    pub timeout_ms: u64,
    /// Plain-DNS servers used only to look up the address of a resolver configured without `ips`.
    pub bootstrap: Vec<IpAddr>,
    /// If no DoH resolver answers, ask over plain (unencrypted) DNS instead: the resolvers' own
    /// addresses first, then the bootstrap servers. Off means such queries fail instead.
    pub plain_fallback: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Resolver {
    pub name: String,
    /// e.g. `https://dns.example/dns-query`. An RFC 8484 `{?dns}` template suffix is accepted.
    pub url: String,
    /// Addresses of the URL's host, so reaching it never needs DNS. Empty: looked up through the
    /// bootstrap servers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ips: Vec<IpAddr>,
    #[serde(default = "yes")]
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ListConfig {
    /// Stable, file-name-safe identifier: `[a-z0-9_-]`, at most 48 characters.
    pub id: String,
    pub name: String,
    /// Where to download it from. None: imported from a file, stored in lists\<id>.txt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Tried in order if `url` fails.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mirrors: Vec<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
}

impl ListConfig {
    pub fn is_imported(&self) -> bool {
        self.url.is_none()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct QueryLogConfig {
    /// Keep recent queries in memory for the app's query log. Never written to disk.
    pub enabled: bool,
    /// How many recent queries to keep.
    pub size: usize,
}

fn yes() -> bool {
    true
}

impl Default for Config {
    fn default() -> Self {
        Self {
            update_interval_hours: 24,
            upstream: UpstreamConfig::default(),
            lists: vec![presets::list_preset("hagezi-pro-plus").expect("default list preset").to_list()],
            query_log: QueryLogConfig::default(),
        }
    }
}

impl Default for UpstreamConfig {
    fn default() -> Self {
        let preset = |url: &str| presets::ResolverPreset::matching(url).expect("default resolver preset").to_resolver();
        Self {
            resolvers: vec![
                preset("https://security.cloudflare-dns.com/dns-query"),
                preset("https://dns.quad9.net/dns-query"),
            ],
            timeout_ms: 1500,
            bootstrap: vec!["9.9.9.9".parse().unwrap(), "1.1.1.1".parse().unwrap()],
            plain_fallback: false,
        }
    }
}

impl Default for QueryLogConfig {
    fn default() -> Self {
        Self { enabled: true, size: 2000 }
    }
}

/// A validated DoH endpoint: the URL to POST to, and the host the TLS certificate must match.
#[derive(Debug, Clone, PartialEq)]
pub struct Endpoint {
    pub url: Url,
    pub host: String,
    /// The host is an IP literal, so no lookup is ever needed.
    pub host_is_ip: bool,
}

/// Parses a resolver URL as the user typed it. Accepts RFC 8484 templates (`…/dns-query{?dns}`).
pub fn parse_doh_url(s: &str) -> Result<Endpoint> {
    let s = s.trim();
    let s = s.strip_suffix("{?dns}").unwrap_or(s);
    let url = Url::parse(s).with_context(|| format!("\"{s}\" is not a valid URL"))?;
    let host = match url.host() {
        Some(url::Host::Domain(d)) => d.to_ascii_lowercase(),
        Some(url::Host::Ipv4(ip)) => ip.to_string(),
        Some(url::Host::Ipv6(ip)) => ip.to_string(),
        None => bail!("\"{s}\" has no host name"),
    };
    let host_is_ip = host.parse::<IpAddr>().is_ok();
    match url.scheme() {
        "https" => {}
        // Plain HTTP only to this machine, for tests and local DoH proxies.
        "http" if host_is_ip && host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()) => {}
        _ => bail!("resolver URLs must start with https://"),
    }
    ensure!(url.username().is_empty() && url.password().is_none(), "resolver URLs can't contain a user name or password");
    ensure!(url.fragment().is_none(), "resolver URLs can't contain a #fragment");
    Ok(Endpoint { url, host, host_is_ip })
}

/// Lowercase letters, digits, `-` and `_`; it becomes a file name.
pub fn valid_list_id(id: &str) -> bool {
    (1..=48).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// A list id derived from a name, unique among `taken`.
pub fn new_list_id(name: &str, taken: &[&str]) -> String {
    let mut base: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' })
        .collect::<String>()
        .split('-')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    base.truncate(40);
    if base.is_empty() {
        base = "list".into();
    }
    let mut id = base.clone();
    let mut n = 2;
    while taken.contains(&id.as_str()) {
        id = format!("{base}-{n}");
        n += 1;
    }
    id
}

fn check_list_url(s: &str) -> Result<()> {
    let url = Url::parse(s.trim()).with_context(|| format!("\"{s}\" is not a valid URL"))?;
    // Over plain HTTP anyone on the network path could add allow rules, or block everything.
    ensure!(url.scheme() == "https", "blocklist URLs must start with https:// (\"{s}\")");
    ensure!(url.host_str().is_some(), "\"{s}\" has no host name");
    Ok(())
}

fn check_name(what: &str, name: &str) -> Result<()> {
    ensure!(!name.trim().is_empty(), "every {what} needs a name");
    ensure!(name.chars().count() <= 80, "{what} name \"{name}\" is too long");
    ensure!(!name.chars().any(char::is_control), "{what} name \"{name}\" contains control characters");
    Ok(())
}

impl Config {
    /// Tidies what a person may have typed: surrounding spaces, `{?dns}` templates, duplicate IPs.
    pub fn normalize(&mut self) {
        for r in &mut self.upstream.resolvers {
            r.name = r.name.trim().to_string();
            r.url = r.url.trim().trim_end_matches("{?dns}").to_string();
            let mut seen = HashSet::new();
            r.ips.retain(|ip| seen.insert(*ip));
        }
        for l in &mut self.lists {
            l.name = l.name.trim().to_string();
            if let Some(u) = &mut l.url {
                *u = u.trim().to_string();
            }
            for m in &mut l.mirrors {
                *m = m.trim().to_string();
            }
            l.mirrors.retain(|m| !m.is_empty());
        }
    }

    pub fn validate(&self) -> Result<()> {
        ensure!((1..=24 * 7).contains(&self.update_interval_hours), "the list update interval must be between 1 and 168 hours");

        let up = &self.upstream;
        ensure!((200..=10_000).contains(&up.timeout_ms), "the resolver timeout must be between 200 and 10000 ms");
        ensure!(up.resolvers.len() <= MAX_RESOLVERS, "at most {MAX_RESOLVERS} resolvers");
        ensure!(up.resolvers.iter().any(|r| r.enabled), "at least one resolver must be enabled");
        ensure!(up.bootstrap.len() <= 8, "at most 8 bootstrap servers");
        for ip in &up.bootstrap {
            ensure!(usable_ip(*ip), "{ip} can't be used as a bootstrap server");
        }
        for r in &up.resolvers {
            check_name("resolver", &r.name)?;
            let ep = parse_doh_url(&r.url).with_context(|| format!("resolver \"{}\"", r.name))?;
            ensure!(r.ips.len() <= 16, "resolver \"{}\" has too many addresses", r.name);
            for ip in &r.ips {
                ensure!(usable_ip(*ip), "resolver \"{}\": {ip} isn't a usable address", r.name);
            }
            if r.enabled && r.ips.is_empty() && !ep.host_is_ip {
                ensure!(
                    !up.bootstrap.is_empty(),
                    "resolver \"{}\" has no addresses, so a bootstrap server is needed to look it up",
                    r.name
                );
            }
        }

        ensure!(self.lists.len() <= MAX_LISTS, "at most {MAX_LISTS} blocklists");
        let mut ids = HashSet::new();
        for l in &self.lists {
            check_name("blocklist", &l.name)?;
            ensure!(valid_list_id(&l.id), "blocklist \"{}\" has an invalid id \"{}\"", l.name, l.id);
            ensure!(ids.insert(l.id.as_str()), "two blocklists share the id \"{}\"", l.id);
            ensure!(l.mirrors.len() <= 8, "blocklist \"{}\" has too many mirrors", l.name);
            match &l.url {
                Some(u) => check_list_url(u).with_context(|| format!("blocklist \"{}\"", l.name))?,
                None => ensure!(l.mirrors.is_empty(), "imported blocklist \"{}\" can't have mirrors", l.name),
            }
            for m in &l.mirrors {
                check_list_url(m).with_context(|| format!("blocklist \"{}\"", l.name))?;
            }
        }

        ensure!(self.query_log.size <= MAX_QUERY_LOG, "the query log can keep at most {MAX_QUERY_LOG} entries");
        Ok(())
    }

    pub fn parse(text: &str) -> Result<Self> {
        let mut cfg: Config = toml::from_str(text)?;
        cfg.normalize();
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("in {}", path.display()))
    }

    /// Loads config.toml, writing the defaults first if there is none.
    pub fn load_or_create() -> Result<Self> {
        let path = paths::config_path();
        if path.exists() {
            return Self::load(&path);
        }
        let cfg = Config::default();
        cfg.save()?;
        Ok(cfg)
    }

    pub fn to_toml(&self) -> Result<String> {
        let header = "# Foxhole Pro settings. The Foxhole Pro app is the easiest way to change them.\n\
                      # After editing this file by hand, run `foxholepro on` to apply it.\n\n";
        Ok(format!("{header}{}", toml::to_string_pretty(self)?))
    }

    pub fn save(&self) -> Result<()> {
        write_atomic(&paths::config_path(), self.to_toml()?.as_bytes())
    }
}

/// An address it makes sense to send DNS queries to.
fn usable_ip(ip: IpAddr) -> bool {
    !(ip.is_unspecified() || ip.is_multicast() || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast()))
}

/// Write-then-rename, so a crash mid-write never leaves a truncated file behind.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes).with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_round_trips_through_toml() {
        let cfg = Config::default();
        cfg.validate().unwrap();
        let text = cfg.to_toml().unwrap();
        assert_eq!(Config::parse(&text).unwrap(), cfg);
    }

    #[test]
    fn partial_file_gets_defaults() {
        let cfg = Config::parse("update_interval_hours = 12\n").unwrap();
        assert_eq!(cfg.update_interval_hours, 12);
        assert_eq!(cfg.upstream, UpstreamConfig::default());
    }

    #[test]
    fn doh_urls() {
        let ep = parse_doh_url(" https://Dns.Example/dns-query{?dns} ").unwrap();
        assert_eq!(ep.host, "dns.example");
        assert_eq!(ep.url.as_str(), "https://dns.example/dns-query");
        assert!(!ep.host_is_ip);
        assert!(parse_doh_url("https://1.1.1.1/dns-query").unwrap().host_is_ip);
        assert!(parse_doh_url("https://[2606:4700:4700::1111]/dns-query").unwrap().host_is_ip);
        assert!(parse_doh_url("http://127.0.0.1:8053/dns-query").is_ok());
        for bad in ["http://dns.example/dns-query", "ftp://x/", "https://user:pw@dns.example/", "dns.example", "https://"] {
            assert!(parse_doh_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn rejects_bad_settings() {
        let check = |f: &dyn Fn(&mut Config)| {
            let mut c = Config::default();
            f(&mut c);
            c.validate().is_err()
        };
        assert!(check(&|c| c.upstream.resolvers.iter_mut().for_each(|r| r.enabled = false)));
        assert!(check(&|c| c.lists[0].id = "../evil".into()));
        assert!(check(&|c| c.lists[0].url = Some("http://example.com/list.txt".into())));
        assert!(check(&|c| c.lists.push(c.lists[0].clone())));
        assert!(check(&|c| c.upstream.resolvers[0].ips.push("0.0.0.0".parse().unwrap())));
        assert!(check(&|c| {
            c.upstream.bootstrap.clear();
            c.upstream.resolvers[0].ips.clear();
        }));
        assert!(check(&|c| c.update_interval_hours = 0));
        assert!(check(&|c| c.upstream.resolvers[0].name = " ".into()));
    }

    #[test]
    fn list_ids() {
        assert!(valid_list_id("hagezi-pro-plus"));
        assert!(!valid_list_id("Hagezi"));
        assert!(!valid_list_id("a/b"));
        assert!(!valid_list_id(""));
        assert_eq!(new_list_id("My  Work List!", &[]), "my-work-list");
        assert_eq!(new_list_id("My list", &["my-list", "my-list-2"]), "my-list-3");
        assert_eq!(new_list_id("???", &[]), "list");
    }
}

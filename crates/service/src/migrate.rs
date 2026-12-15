//! Takes over the settings of the original Foxhole, which Foxhole Pro replaces. The installer
//! removes Foxhole first (keeping its settings); the first `install-service` imports them:
//!
//! - its allow/block entries become the user's own rules (`@@||domain^` / `||domain^`);
//! - its blocklists and DNS-over-HTTPS servers, if they were changed from Foxhole's defaults;
//! - whether the unencrypted fallback was turned off.
//!
//! Foxhole's folder (%ProgramData%\Foxhole) is left as it was.
#![cfg_attr(not(windows), allow(dead_code))]

use anyhow::{Context, Result};
use foxhole_core::{
    config::{new_list_id, Config, ListConfig, Resolver},
    presets::{self, ResolverPreset},
    rules,
};
use serde::Deserialize;
use std::net::{IpAddr, SocketAddr};

const FOXHOLE_DEFAULT_LIST: &str = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/pro.plus.txt";
const FOXHOLE_DEFAULT_DOH: [&str; 2] = ["https://security.cloudflare-dns.com/dns-query", "https://dns.quad9.net/dns-query"];

#[derive(Deserialize, Default)]
#[serde(default)]
struct OldConfig {
    update_interval_hours: Option<u64>,
    lists: Option<Vec<OldList>>,
    upstream: Option<OldUpstream>,
    allow: Vec<String>,
    block: Vec<String>,
}

#[derive(Deserialize)]
struct OldList {
    name: String,
    url: String,
    #[serde(default)]
    mirrors: Vec<String>,
    #[serde(default = "yes")]
    enabled: bool,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct OldUpstream {
    timeout_ms: Option<u64>,
    fallback: Option<Vec<SocketAddr>>,
    doh: Option<Vec<OldDoh>>,
}

#[derive(Deserialize)]
struct OldDoh {
    url: String,
    #[serde(default)]
    host: String,
    #[serde(default)]
    ips: Vec<IpAddr>,
}

fn yes() -> bool {
    true
}

pub struct Imported {
    pub config: Config,
    pub custom_rules: String,
    pub notes: Vec<String>,
}

/// Converts the text of Foxhole's config.toml. Entries that can't be carried over are skipped
/// and mentioned in `notes`.
pub fn convert(text: &str) -> Result<Imported> {
    let old: OldConfig = toml::from_str(text).context("reading Foxhole's settings")?;
    let mut cfg = Config::default();
    let mut notes = Vec::new();

    if let Some(h) = old.update_interval_hours.filter(|h| (1..=168).contains(h)) {
        cfg.update_interval_hours = h;
    }

    if let Some(lists) = old.lists {
        let customized = lists.len() != 1 || lists[0].url != FOXHOLE_DEFAULT_LIST || !lists[0].enabled;
        if customized {
            cfg.lists.clear();
            for l in lists {
                let mut list = match presets::LISTS.iter().find(|p| p.url == l.url) {
                    Some(p) => p.to_list(),
                    None => {
                        let taken: Vec<&str> = cfg.lists.iter().map(|l| l.id.as_str()).collect();
                        ListConfig { id: new_list_id(&l.name, &taken), name: l.name.clone(), url: Some(l.url.clone()), mirrors: l.mirrors, enabled: true }
                    }
                };
                list.enabled = l.enabled;
                if cfg.lists.iter().any(|x| x.id == list.id) {
                    continue;
                }
                let probe = Config { lists: vec![list.clone()], ..Default::default() };
                match probe.validate() {
                    Ok(()) => cfg.lists.push(list),
                    Err(e) => notes.push(format!("skipped blocklist \"{}\": {e:#}", l.name)),
                }
            }
        }
    }

    if let Some(up) = old.upstream {
        if let Some(t) = up.timeout_ms.filter(|t| (200..=10_000).contains(t)) {
            cfg.upstream.timeout_ms = t;
        }
        if let Some(fallback) = up.fallback {
            cfg.upstream.plain_fallback = !fallback.is_empty();
        }
        if let Some(doh) = up.doh.filter(|d| !d.is_empty()) {
            let urls: Vec<&str> = doh.iter().map(|d| d.url.as_str()).collect();
            if urls != FOXHOLE_DEFAULT_DOH {
                let resolvers: Vec<Resolver> = doh
                    .iter()
                    .filter_map(|d| {
                        let r = match ResolverPreset::matching(&d.url) {
                            Some(p) => p.to_resolver(),
                            None => Resolver {
                                name: if d.host.is_empty() { d.url.clone() } else { d.host.clone() },
                                url: d.url.clone(),
                                ips: d.ips.clone(),
                                enabled: true,
                            },
                        };
                        match foxhole_core::config::parse_doh_url(&r.url) {
                            Ok(_) => Some(r),
                            Err(e) => {
                                notes.push(format!("skipped DNS server {}: {e:#}", d.url));
                                None
                            }
                        }
                    })
                    .collect();
                if !resolvers.is_empty() {
                    cfg.upstream.resolvers = resolvers;
                }
            }
        }
    }

    let mut custom = String::new();
    if !old.block.is_empty() || !old.allow.is_empty() {
        custom.push_str("! Imported from Foxhole\n");
    }
    for (prefix, domains) in [("", &old.block), ("@@", &old.allow)] {
        for d in domains {
            match rules::normalize(d) {
                Some(d) => custom.push_str(&format!("{prefix}||{d}^\n")),
                None => notes.push(format!("skipped \"{d}\": not a domain name")),
            }
        }
    }

    cfg.validate().context("the imported settings aren't valid")?;
    Ok(Imported { config: cfg, custom_rules: custom, notes })
}

/// Imports from %ProgramData%\Foxhole\config.toml, if there is one that only administrators
/// could have written. Returns whether anything was imported.
#[cfg(windows)]
pub fn import_foxhole() -> Result<bool> {
    use foxhole_core::store::{self, ConfigUpdate};
    let base = std::env::var_os("ProgramData").map(std::path::PathBuf::from).unwrap_or_else(|| r"C:\ProgramData".into());
    let path = base.join("Foxhole").join("config.toml");
    if !path.exists() {
        return Ok(false);
    }
    if !crate::datadir::trusted_file(&path) {
        tracing::warn!(path = %path.display(), "Foxhole's settings file could have been written by another user; not importing it");
        return Ok(false);
    }
    let text = std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    let imported = convert(&text)?;
    for n in &imported.notes {
        tracing::warn!("Foxhole import: {n}");
    }
    let mut update = ConfigUpdate { config: imported.config, custom_rules: imported.custom_rules, uploads: vec![] };
    update.validate()?;
    store::apply(&update)?;
    tracing::info!("imported settings from Foxhole");
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_foxhole_config_keeps_pro_defaults() {
        let text = r#"
update_interval_hours = 24
allow = ["Example.org", "bad domain"]
block = ["tracker.example"]

[[lists]]
name = "hagezi-pro-plus"
url = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/pro.plus.txt"
mirrors = ["https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.plus.txt"]
enabled = true

[upstream]
timeout_ms = 1500
fallback = ["1.1.1.2:53", "9.9.9.9:53"]

[[upstream.doh]]
url = "https://security.cloudflare-dns.com/dns-query"
host = "security.cloudflare-dns.com"
ips = ["1.1.1.2", "1.0.0.2"]

[[upstream.doh]]
url = "https://dns.quad9.net/dns-query"
host = "dns.quad9.net"
ips = ["9.9.9.9", "149.112.112.112"]
"#;
        let i = convert(text).unwrap();
        let d = Config::default();
        assert_eq!(i.config, d);
        assert_eq!(i.custom_rules, "! Imported from Foxhole\n||tracker.example^\n@@||example.org^\n");
        assert_eq!(i.notes.len(), 1);
    }

    #[test]
    fn customized_lists_and_servers_are_carried_over() {
        let text = r#"
[[lists]]
name = "oisd"
url = "https://big.oisd.nl/"

[[lists]]
name = "My list"
url = "https://example.com/list.txt"
enabled = false

[[lists]]
name = "insecure"
url = "http://example.com/list.txt"

[upstream]
fallback = []

[[upstream.doh]]
url = "https://dns.adguard-dns.com/dns-query"
host = "dns.adguard-dns.com"
ips = ["94.140.14.14"]

[[upstream.doh]]
url = "https://doh.example/dns-query"
host = "doh.example"
ips = ["192.0.2.53"]
"#;
        let i = convert(text).unwrap();
        let ids: Vec<&str> = i.config.lists.iter().map(|l| l.id.as_str()).collect();
        assert_eq!(ids, ["oisd-big", "my-list"]);
        assert!(!i.config.lists[1].enabled);
        assert!(!i.config.upstream.plain_fallback);
        assert_eq!(i.config.upstream.resolvers[0].name, "AdGuard DNS – Default");
        assert_eq!(i.config.upstream.resolvers[1].name, "doh.example");
        assert_eq!(i.notes.len(), 1, "{:?}", i.notes);
    }

    #[test]
    fn empty_file_gives_defaults() {
        let i = convert("").unwrap();
        assert_eq!(i.config, Config::default());
        assert!(i.custom_rules.is_empty());
    }
}

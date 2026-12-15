//! Downloading and caching blocklists, and building the matcher from them.

use crate::{
    config::{Config, ListConfig, MAX_LIST_BYTES},
    paths,
    rules::{self, Matcher, MatcherBuilder},
};
use anyhow::{anyhow, bail, ensure, Result};
use std::{
    collections::HashMap,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tracing::{info, warn};

pub struct Built {
    pub matcher: Matcher,
    /// Rules each list contributed, by list id.
    pub counts: HashMap<String, usize>,
    pub custom_rules: usize,
}

/// Builds the matcher from the cached list files plus the user's own rules. Lists with no cached
/// copy yet are skipped; the updater downloads them and rebuilds.
pub fn build_matcher(cfg: &Config, custom_rules: &str) -> Built {
    let mut b = MatcherBuilder::new();
    let mut counts = HashMap::new();
    for l in cfg.lists.iter().filter(|l| l.enabled) {
        match std::fs::read_to_string(paths::list_path(&l.id)) {
            Ok(text) => {
                counts.insert(l.id.clone(), b.add_list(&l.name, &text));
            }
            Err(_) => info!(list = %l.name, "no cached copy yet"),
        }
    }
    let custom_rules = b.add_user_rules(custom_rules);
    Built { matcher: b.build(), counts, custom_rules }
}

/// When the cached copy was last written (Unix seconds).
pub fn updated_at(id: &str) -> Option<u64> {
    let modified = std::fs::metadata(paths::list_path(id)).ok()?.modified().ok()?;
    modified.duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs())
}

fn is_fresh(id: &str, max_age: Duration) -> bool {
    std::fs::metadata(paths::list_path(id))
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| SystemTime::now().duration_since(t).ok())
        .is_some_and(|age| age < max_age)
}

/// What happened to one list during a refresh.
pub enum Fetched {
    Updated,
    /// Cached copy still fresh, or an imported list.
    Skipped,
    Failed(String),
}

/// Downloads every enabled list whose cache is missing or older than the update interval (all of
/// them when `force`). Lists are fetched one at a time to keep memory use flat.
pub async fn refresh(cfg: &Config, client: &reqwest::Client, force: bool) -> Vec<(String, Fetched)> {
    let max_age = Duration::from_secs(cfg.update_interval_hours.max(1) * 3600 * 9 / 10);
    let _ = tokio::fs::create_dir_all(paths::lists_dir()).await;
    let mut out = Vec::new();
    for list in cfg.lists.iter().filter(|l| l.enabled && !l.is_imported()) {
        if !force && is_fresh(&list.id, max_age) {
            out.push((list.id.clone(), Fetched::Skipped));
            continue;
        }
        let r = match download(client, list).await {
            Ok(text) => match crate::config::write_atomic(&paths::list_path(&list.id), text.as_bytes()) {
                Ok(()) => {
                    info!(list = %list.name, bytes = text.len(), "updated blocklist");
                    Fetched::Updated
                }
                Err(e) => Fetched::Failed(format!("couldn't save it: {e:#}")),
            },
            Err(e) => {
                warn!(list = %list.name, error = %format!("{e:#}"), "download failed (keeping the cached copy)");
                Fetched::Failed(format!("{e:#}"))
            }
        };
        out.push((list.id.clone(), r));
    }
    out
}

async fn download(client: &reqwest::Client, list: &ListConfig) -> Result<String> {
    let urls = list.url.iter().chain(&list.mirrors);
    let mut last = anyhow!("no URL configured");
    for u in urls {
        match fetch(client, u).await {
            Ok(t) => return Ok(t),
            Err(e) => {
                warn!(url = %u, error = %format!("{e:#}"), "fetch failed");
                last = e;
            }
        }
    }
    Err(last)
}

pub async fn fetch(client: &reqwest::Client, url: &str) -> Result<String> {
    let mut resp = client.get(url).send().await?.error_for_status()?;
    if resp.content_length().is_some_and(|n| n > MAX_LIST_BYTES as u64) {
        bail!("the list is larger than {} MB", MAX_LIST_BYTES / (1024 * 1024));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        buf.extend_from_slice(&chunk);
        ensure!(buf.len() <= MAX_LIST_BYTES, "the list is larger than {} MB", MAX_LIST_BYTES / (1024 * 1024));
    }
    let text = decode(buf);
    // Never replace a good cache with an HTML error page or an empty file.
    ensure!(rules::has_rules(&text), "the download contained no usable rules");
    Ok(text)
}

/// Lists are UTF-8 (or ASCII) in practice; anything else is decoded lossily, and a BOM dropped.
pub fn decode(bytes: Vec<u8>) -> String {
    let text = match String::from_utf8(bytes) {
        Ok(t) => t,
        Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
    };
    match text.strip_prefix('\u{feff}') {
        Some(t) => t.to_string(),
        None => text,
    }
}

//! Recent queries, kept in memory for the app's query log. Never written to disk, and emptied
//! whenever the service stops.
//!
//! The service only sees queries from this PC's DNS client, so entries can't be attributed to a
//! user or program. Anyone signed in to the PC can read the log through the app; turning it off
//! in Settings drops what was kept.

use serde::{Deserialize, Serialize};
use std::{
    collections::VecDeque,
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Blocked,
    /// An exception rule matched (so a block rule, if any, didn't apply); then resolved upstream.
    Allowed,
    Resolved,
    Cached,
    /// No resolver answered.
    Failed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    /// Increases by one per query; the app asks for entries after the last id it has.
    pub id: u64,
    /// Unix time in milliseconds.
    pub time_ms: u64,
    pub name: String,
    /// "A", "AAAA", "HTTPS", …
    pub qtype: String,
    pub outcome: Outcome,
    /// The rule's domain, for Blocked/Allowed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// The list it came from; None with a rule means the user's own rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub list: Option<String>,
    /// The resolver that answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    /// Time to answer, in milliseconds.
    pub ms: f32,
}

pub struct QueryLog {
    inner: Mutex<Inner>,
}

struct Inner {
    entries: VecDeque<Entry>,
    capacity: usize,
    next_id: u64,
}

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

impl QueryLog {
    pub fn new(capacity: usize) -> Self {
        Self { inner: Mutex::new(Inner { entries: VecDeque::new(), capacity, next_id: 1 }) }
    }

    /// 0 turns the log off and drops what it held.
    pub fn set_capacity(&self, capacity: usize) {
        let mut i = self.inner.lock().unwrap();
        i.capacity = capacity;
        while i.entries.len() > capacity {
            i.entries.pop_front();
        }
    }

    pub fn enabled(&self) -> bool {
        self.inner.lock().unwrap().capacity > 0
    }

    /// Fills in the id; does nothing when the log is off.
    pub fn push(&self, mut e: Entry) {
        let mut i = self.inner.lock().unwrap();
        if i.capacity == 0 {
            return;
        }
        e.id = i.next_id;
        i.next_id += 1;
        if i.entries.len() >= i.capacity {
            i.entries.pop_front();
        }
        i.entries.push_back(e);
    }

    /// Up to `limit` entries newer than `after`, oldest first.
    pub fn since(&self, after: u64, limit: usize) -> Vec<Entry> {
        let i = self.inner.lock().unwrap();
        // Ids are consecutive, so the first wanted entry's position follows from the front's id.
        let first = i.entries.front().map_or(0, |e| e.id);
        let skip = (after + 1).saturating_sub(first) as usize;
        i.entries.iter().skip(skip).take(limit).cloned().collect()
    }

    pub fn clear(&self) {
        self.inner.lock().unwrap().entries.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str) -> Entry {
        Entry {
            id: 0,
            time_ms: 0,
            name: name.into(),
            qtype: "A".into(),
            outcome: Outcome::Resolved,
            rule: None,
            list: None,
            upstream: None,
            ms: 1.0,
        }
    }

    #[test]
    fn ring_buffer_and_since() {
        let log = QueryLog::new(3);
        for n in ["a", "b", "c", "d"] {
            log.push(entry(n));
        }
        let all = log.since(0, 10);
        assert_eq!(all.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(), ["b", "c", "d"]);
        assert_eq!(all[0].id, 2);
        assert_eq!(log.since(3, 10).len(), 1);
        assert_eq!(log.since(4, 10).len(), 0);
        assert_eq!(log.since(0, 1)[0].name, "b");
    }

    #[test]
    fn capacity_zero_turns_it_off() {
        let log = QueryLog::new(5);
        log.push(entry("a"));
        log.set_capacity(0);
        log.push(entry("b"));
        assert!(log.since(0, 10).is_empty());
        assert!(!log.enabled());
    }
}

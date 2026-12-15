//! Parsing of AdGuard-style, hosts-style and plain-domain blocklists into DNS-level rules, and the
//! matcher that decides whether a name is blocked, by which rule and from which list.
//!
//! Supported (the DNS-level subset of AdGuard's syntax):
//! - `||example.com^` blocks the domain and all its subdomains; `@@` makes it an exception.
//! - `|example.com^` (single pipe) matches the domain only, not its subdomains.
//! - `$important` beats non-important rules of the opposite kind; `$badfilter` cancels the rule it
//!   names, in every list.
//! - Hosts lines (`0.0.0.0 a.example b.example`) block exactly the names given, as in a hosts file.
//!   Lines mapping names to a real address are left alone: that is a rewrite, not a block.
//! - Plain domain lines (`example.com`) block the domain and its subdomains.
//!
//! Skipped, because they mean nothing at the DNS level or need features this resolver doesn't
//! have: cosmetic rules, regexes, wildcards, paths, and rules with any other modifier.

use hashbrown::{DefaultHashBuilder, HashTable};
use std::{borrow::Cow, hash::BuildHasher, net::IpAddr};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule<'a> {
    pub domain: Cow<'a, str>,
    /// `@@` exception rule.
    pub allow: bool,
    /// `$important`.
    pub important: bool,
    /// Matches the domain itself only (`|domain^`, or a hosts line).
    pub exact: bool,
    /// `$badfilter`: cancels the identical rule without it.
    pub badfilter: bool,
}

const IGNORED_HOSTS: &[&str] = &[
    "localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost", "ip6-loopback",
    "ip6-localnet", "ip6-mcastprefix", "ip6-allnodes", "ip6-allrouters", "ip6-allhosts",
];

/// Parses one list line, handing each rule it contains to `out`. Most lines hold zero or one
/// rule; hosts lines can name several hosts.
pub fn parse_line<'a>(line: &'a str, out: &mut impl FnMut(Rule<'a>)) {
    let line = line.trim();
    if line.is_empty() || line.starts_with('!') || line.starts_with('#') || line.starts_with('[') {
        return;
    }
    if ["##", "#@#", "#?#", "#$#", "#%#"].iter().any(|m| line.contains(m)) {
        return;
    }

    let (allow, rest) = match line.strip_prefix("@@") {
        Some(r) => (true, r),
        None => (false, line),
    };

    // ||domain^ and |domain^, with optional modifiers
    let (exact, body) = match (rest.strip_prefix("||"), rest.strip_prefix('|')) {
        (Some(b), _) => (false, Some(b)),
        (None, Some(b)) => (true, Some(b)),
        _ => (false, None),
    };
    if let Some(body) = body {
        let (pat, mods) = match body.split_once('$') {
            Some((p, m)) => (p, Some(m)),
            None => (body, None),
        };
        let (mut important, mut badfilter) = (false, false);
        for m in mods.into_iter().flat_map(|m| m.split(',')) {
            match m.trim().to_ascii_lowercase().as_str() {
                "important" => important = true,
                "badfilter" => badfilter = true,
                _ => return,
            }
        }
        // `^` (separator) and `|` (end of address) mean the same thing after a bare hostname.
        let pat = pat.strip_suffix('|').unwrap_or(pat);
        let pat = pat.strip_suffix('^').unwrap_or(pat);
        if let Some(domain) = host(pat) {
            out(Rule { domain, allow, important, exact, badfilter });
        }
        return;
    }
    if allow {
        return;
    }

    // hosts-style (`0.0.0.0 a.example b.example  # comment`) or a plain domain
    let rest = rest.split('#').next().unwrap_or_default();
    let mut parts = rest.split_whitespace();
    let Some(first) = parts.next() else { return };
    if let Ok(ip) = first.parse::<IpAddr>() {
        if is_block_address(ip) {
            for h in parts.filter_map(host) {
                out(Rule { domain: h, allow: false, important: false, exact: true, badfilter: false });
            }
        }
    } else if parts.next().is_none() {
        if let Some(domain) = host(first) {
            out(Rule { domain, allow: false, important: false, exact: false, badfilter: false });
        }
    }
}

/// Addresses hosts files use to mean "nowhere".
fn is_block_address(ip: IpAddr) -> bool {
    ip.is_unspecified() || ip.is_loopback()
}

/// A normalized hostname from a list, unless it is one that must never be blocked.
fn host(s: &str) -> Option<Cow<'_, str>> {
    normalize(s).filter(|d| !IGNORED_HOSTS.contains(&d.as_ref()))
}

/// Lowercase, without a trailing dot, if `s` is a valid hostname (and not an IP address).
/// Borrows when nothing needs changing, which is nearly always for list content.
pub fn normalize(s: &str) -> Option<Cow<'_, str>> {
    let s = s.trim();
    let s = s.strip_suffix('.').unwrap_or(s);
    if s.is_empty() || s.len() > 253 || !s.split('.').all(valid_label) || s.parse::<IpAddr>().is_ok() {
        return None;
    }
    if s.bytes().any(|b| b.is_ascii_uppercase()) {
        Some(Cow::Owned(s.to_ascii_lowercase()))
    } else {
        Some(Cow::Borrowed(s))
    }
}

fn valid_label(l: &str) -> bool {
    !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Calls `f` for every rule in `text`.
pub fn for_each_rule<'a>(text: &'a str, mut f: impl FnMut(Rule<'a>)) {
    for line in text.lines() {
        parse_line(line, &mut f);
    }
}

/// True if `text` holds at least one usable rule (an HTML error page doesn't).
pub fn has_rules(text: &str) -> bool {
    text.lines().any(|l| {
        let mut found = false;
        parse_line(l, &mut |_| found = true);
        found
    })
}

// Rule kinds as bit flags, so a domain listed in several ways keeps all of them. Precedence,
// highest first: the user's own rules, then `$important` rules, then plain rules; within each
// level an allow beats a block (AdGuard semantics). The same six bits shifted up by EXACT_SHIFT
// are rules that apply to the domain itself only.
const BLOCK: u16 = 1 << 0;
const ALLOW: u16 = 1 << 1;
const BLOCK_IMPORTANT: u16 = 1 << 2;
const ALLOW_IMPORTANT: u16 = 1 << 3;
const BLOCK_USER: u16 = 1 << 4;
const ALLOW_USER: u16 = 1 << 5;
const SUBTREE: u16 = 0x3f;
const EXACT_SHIFT: u16 = 6;
const ANY_BLOCK: u16 = (BLOCK | BLOCK_IMPORTANT | BLOCK_USER) * (1 | 1 << EXACT_SHIFT);
const LEVELS: [(u16, u16); 3] = [(ALLOW_USER, BLOCK_USER), (ALLOW_IMPORTANT, BLOCK_IMPORTANT), (ALLOW, BLOCK)];

/// Source numbers: one per list, in the order added. The user's own rules have their own.
pub const SOURCE_USER: u8 = u8::MAX;
const SOURCE_NONE: u8 = u8::MAX - 1;
pub const MAX_SOURCES: usize = 250;

fn flag(allow: bool, important: bool, user: bool) -> u16 {
    match (user, important, allow) {
        (true, _, false) => BLOCK_USER,
        (true, _, true) => ALLOW_USER,
        (false, true, false) => BLOCK_IMPORTANT,
        (false, true, true) => ALLOW_IMPORTANT,
        (false, false, false) => BLOCK,
        (false, false, true) => ALLOW,
    }
}

/// 12 bytes per domain, plus the name itself in a shared arena.
#[derive(Clone, Copy)]
struct Entry {
    off: u32,
    flags: u16,
    len: u8,
    /// First list that blocked / allowed this domain (`SOURCE_*` if none or the user).
    block_src: u8,
    allow_src: u8,
}

/// Why a name was blocked or allowed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit<'a> {
    /// The rule's domain: the name itself or one of its parents.
    pub rule: &'a str,
    /// The list's name, or None for the user's own rules.
    pub list: Option<&'a str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict<'a> {
    /// No rule applies.
    Pass,
    Blocked(Hit<'a>),
    /// An exception rule applies (and beat any block rule).
    Allowed(Hit<'a>),
}

/// Compact suffix matcher. Domains live in one byte arena and are found through a hash table of
/// indices, so a million rules take tens of megabytes rather than hundreds.
#[derive(Default)]
pub struct Matcher {
    arena: Vec<u8>,
    entries: Vec<Entry>,
    table: HashTable<u32>,
    hasher: DefaultHashBuilder,
    sources: Vec<String>,
    block_count: usize,
}

/// Collects rules from several lists, then resolves `$badfilter` across all of them.
#[derive(Default)]
pub struct MatcherBuilder {
    m: Matcher,
    badfilters: Vec<(String, u16)>,
}

impl MatcherBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a list's rules; returns how many it contributed. Lists past `MAX_SOURCES` still count
    /// but are attributed to no list.
    pub fn add_list(&mut self, name: &str, text: &str) -> usize {
        let src = if self.m.sources.len() < MAX_SOURCES {
            self.m.sources.push(name.to_string());
            (self.m.sources.len() - 1) as u8
        } else {
            SOURCE_NONE
        };
        self.add(text, src, false)
    }

    /// The user's own rules: they beat every list rule, `$important` included.
    pub fn add_user_rules(&mut self, text: &str) -> usize {
        self.add(text, SOURCE_USER, true)
    }

    fn add(&mut self, text: &str, src: u8, user: bool) -> usize {
        let mut n = 0;
        for_each_rule(text, |r| {
            let mut f = flag(r.allow, r.important, user);
            if r.exact {
                f <<= EXACT_SHIFT;
            }
            if r.badfilter {
                self.badfilters.push((r.domain.into_owned(), f));
            } else {
                self.m.insert(&r.domain, f, src, r.allow);
                n += 1;
            }
        });
        n
    }

    pub fn build(mut self) -> Matcher {
        for (domain, f) in std::mem::take(&mut self.badfilters) {
            self.m.clear_flag(&domain, f);
        }
        // Growth leaves up to half of each buffer unused; the matcher is read-only from here on.
        self.m.arena.shrink_to_fit();
        self.m.entries.shrink_to_fit();
        let Matcher { table, entries, arena, hasher, .. } = &mut self.m;
        table.shrink_to_fit(|&j| Matcher::hash(hasher, Matcher::name_of(arena, &entries[j as usize])));
        self.m
    }
}

impl Matcher {
    fn hash(hasher: &DefaultHashBuilder, s: &[u8]) -> u64 {
        hasher.hash_one(s)
    }

    fn name_of<'a>(arena: &'a [u8], e: &Entry) -> &'a [u8] {
        &arena[e.off as usize..e.off as usize + e.len as usize]
    }

    fn find(&self, domain: &[u8]) -> Option<usize> {
        let h = Self::hash(&self.hasher, domain);
        self.table
            .find(h, |&i| Self::name_of(&self.arena, &self.entries[i as usize]) == domain)
            .map(|&i| i as usize)
    }

    fn insert(&mut self, domain: &str, f: u16, src: u8, allow: bool) {
        let d = domain.as_bytes();
        let i = match self.find(d) {
            Some(i) => i,
            None => {
                let i = self.entries.len();
                self.entries.push(Entry {
                    off: self.arena.len() as u32,
                    len: d.len() as u8,
                    flags: 0,
                    block_src: SOURCE_NONE,
                    allow_src: SOURCE_NONE,
                });
                self.arena.extend_from_slice(d);
                let Matcher { table, entries, arena, hasher, .. } = self;
                let h = Self::hash(hasher, d);
                table.insert_unique(h, i as u32, |&j| Self::hash(hasher, Self::name_of(arena, &entries[j as usize])));
                i
            }
        };
        let e = &mut self.entries[i];
        if e.flags & ANY_BLOCK == 0 && f & ANY_BLOCK != 0 {
            self.block_count += 1;
        }
        e.flags |= f;
        let slot = if allow { &mut e.allow_src } else { &mut e.block_src };
        if *slot == SOURCE_NONE || (src == SOURCE_USER) {
            *slot = src;
        }
    }

    fn clear_flag(&mut self, domain: &str, f: u16) {
        if let Some(i) = self.find(domain.as_bytes()) {
            let e = &mut self.entries[i];
            let was_blocking = e.flags & ANY_BLOCK != 0;
            e.flags &= !f;
            if was_blocking && e.flags & ANY_BLOCK == 0 {
                self.block_count -= 1;
            }
        }
    }

    /// Number of distinct domains with a block rule.
    pub fn len(&self) -> usize {
        self.block_count
    }

    pub fn is_empty(&self) -> bool {
        self.block_count == 0
    }

    /// `name` must be lowercase without a trailing dot. Rules for the name and every parent
    /// domain apply; see the precedence notes above.
    pub fn check(&self, name: &str) -> Verdict<'_> {
        // (entry, effective flags), most specific first. Names have at most 127 labels; a rule
        // deeper than 16 levels up is not worth a heap allocation.
        let mut hits = [(0usize, 0u16); 16];
        let mut n = 0;
        let mut s = name;
        let mut first = true;
        loop {
            if let Some(i) = self.find(s.as_bytes()) {
                let raw = self.entries[i].flags;
                let f = if first { (raw & SUBTREE) | (raw >> EXACT_SHIFT) } else { raw & SUBTREE };
                if f != 0 && n < hits.len() {
                    hits[n] = (i, f);
                    n += 1;
                }
            }
            first = false;
            match s.find('.') {
                Some(i) => s = &s[i + 1..],
                None => break,
            }
        }
        let hits = &hits[..n];
        for (allow, block) in LEVELS {
            if let Some(&(i, _)) = hits.iter().find(|(_, f)| f & allow != 0) {
                return Verdict::Allowed(self.hit(i, allow == ALLOW_USER, true));
            }
            if let Some(&(i, _)) = hits.iter().find(|(_, f)| f & block != 0) {
                return Verdict::Blocked(self.hit(i, block == BLOCK_USER, false));
            }
        }
        Verdict::Pass
    }

    fn hit(&self, i: usize, user: bool, allow: bool) -> Hit<'_> {
        let e = &self.entries[i];
        let rule = std::str::from_utf8(Self::name_of(&self.arena, e)).unwrap_or_default();
        let src = if user { SOURCE_USER } else if allow { e.allow_src } else { e.block_src };
        let list = match src {
            SOURCE_USER | SOURCE_NONE => None,
            s => self.sources.get(s as usize).map(String::as_str),
        };
        Hit { rule, list }
    }

    pub fn is_blocked(&self, name: &str) -> bool {
        matches!(self.check(name), Verdict::Blocked(_))
    }

    /// Approximate memory held, for the status page.
    pub fn memory_bytes(&self) -> usize {
        self.arena.capacity()
            + self.entries.capacity() * std::mem::size_of::<Entry>()
            + self.table.capacity() * (std::mem::size_of::<u32>() + 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(line: &str) -> Vec<Rule<'_>> {
        let mut v = vec![];
        parse_line(line, &mut |r| v.push(r));
        v
    }

    fn rule(d: &str, allow: bool, important: bool, exact: bool) -> Vec<Rule<'static>> {
        vec![Rule { domain: Cow::Owned(d.into()), allow, important, exact, badfilter: false }]
    }

    fn build(lists: &[(&str, &str)], user: &str) -> Matcher {
        let mut b = MatcherBuilder::new();
        for (name, text) in lists {
            b.add_list(name, text);
        }
        b.add_user_rules(user);
        b.build()
    }

    #[test]
    fn parses_common_forms() {
        assert_eq!(parse("||ads.example.com^"), rule("ads.example.com", false, false, false));
        assert_eq!(parse("@@||ok.example.com^"), rule("ok.example.com", true, false, false));
        assert_eq!(parse("@@||ok.example.com^|"), rule("ok.example.com", true, false, false));
        assert_eq!(parse("||Track.Example.com^$important"), rule("track.example.com", false, true, false));
        assert_eq!(parse("||nocaret.example$important"), rule("nocaret.example", false, true, false));
        assert_eq!(parse("|exact.example^"), rule("exact.example", false, false, true));
        assert_eq!(parse("0.0.0.0 bad.example.net # c"), rule("bad.example.net", false, false, true));
        assert_eq!(parse("plain.example.org"), rule("plain.example.org", false, false, false));
        assert_eq!(parse("plain.example.org # trailing comment"), rule("plain.example.org", false, false, false));
        assert!(parse("||x.example^$badfilter")[0].badfilter);
    }

    #[test]
    fn hosts_line_with_several_names() {
        let got: Vec<String> = parse("0.0.0.0 a.example b.example localhost c.example #x d.example")
            .into_iter()
            .map(|r| r.domain.into_owned())
            .collect();
        assert_eq!(got, ["a.example", "b.example", "c.example"]);
    }

    #[test]
    fn skips_non_dns_rules() {
        for l in [
            "! comment", "# comment", "[Adblock Plus 2.0]", "example.com##.ad", "||x.com^$third-party",
            "||x.com/path^", "/regex/", "||*.x.com^", "127.0.0.1 localhost", "0.0.0.0 0.0.0.0", "",
            "localhost", "||localhost^", "two words", "192.168.1.1 router.example", "||x.com^$dnstype=AAAA",
        ] {
            assert_eq!(parse(l), vec![], "{l}");
        }
    }

    #[test]
    fn suffix_matching_and_allow_precedence() {
        let m = build(&[("A", "||example.com^\n@@||ok.example.com^\n")], "");
        assert!(m.is_blocked("example.com"));
        assert!(m.is_blocked("a.b.example.com"));
        assert!(!m.is_blocked("ok.example.com"));
        assert!(!m.is_blocked("x.ok.example.com"));
        assert!(!m.is_blocked("notexample.com"));
        assert_eq!(m.len(), 1);
    }

    #[test]
    fn exact_rules_skip_subdomains() {
        let m = build(&[("hosts", "0.0.0.0 tracker.example\n|pixel.example^\n")], "");
        assert!(m.is_blocked("tracker.example"));
        assert!(!m.is_blocked("www.tracker.example"));
        assert!(m.is_blocked("pixel.example"));
        assert!(!m.is_blocked("a.pixel.example"));
    }

    #[test]
    fn important_and_user_precedence() {
        let m = build(
            &[(
                "L",
                "@@||tracker.example^\n||tracker.example^$important\n\
                 ||cdn.example^$important\n@@||cdn.example^$important\n\
                 ||ads.example^\n@@||mine.example^\n",
            )],
            "@@||tracker.example^\n||mine.example^\n||both.example^\n@@||both.example^\n",
        );
        assert!(!m.is_blocked("cdn.example"), "important allow beats important block");
        assert!(!m.is_blocked("x.tracker.example"), "user allow beats important block");
        assert!(m.is_blocked("mine.example"), "user block beats list allow");
        assert!(!m.is_blocked("both.example"), "user allow beats user block");
        assert!(m.is_blocked("ads.example"));

        let m = build(&[("L", "@@||tracker.example^\n||tracker.example^$important\n")], "");
        assert!(m.is_blocked("tracker.example"), "important block beats plain allow");
    }

    #[test]
    fn user_rules_marked_important_stay_user_level() {
        let m = build(&[("L", "@@||x.example^$important\n")], "||x.example^$important\n");
        assert!(m.is_blocked("x.example"));
    }

    #[test]
    fn verdict_names_rule_and_list() {
        let m = build(&[("First", "||ads.example^\n"), ("Second", "||ads.example^\n||other.example^\n")], "@@||ok.ads.example^\n");
        assert_eq!(m.check("x.ads.example"), Verdict::Blocked(Hit { rule: "ads.example", list: Some("First") }));
        assert_eq!(m.check("other.example"), Verdict::Blocked(Hit { rule: "other.example", list: Some("Second") }));
        assert_eq!(m.check("ok.ads.example"), Verdict::Allowed(Hit { rule: "ok.ads.example", list: None }));
        assert_eq!(m.check("fine.example"), Verdict::Pass);
    }

    #[test]
    fn badfilter_cancels_across_lists() {
        let m = build(&[("A", "||a.example^\n||b.example^\n"), ("B", "||a.example^$badfilter\n")], "");
        assert!(!m.is_blocked("a.example"));
        assert!(m.is_blocked("b.example"));
        assert_eq!(m.len(), 1);
    }

    #[test]
    fn many_domains_and_lookups() {
        let text: String = (0..50_000).map(|i| format!("||d{i}.example^\n")).collect();
        let m = build(&[("big", &text)], "");
        assert_eq!(m.len(), 50_000);
        assert!(m.is_blocked("www.d49999.example"));
        assert!(!m.is_blocked("d50000.example"));
    }
}

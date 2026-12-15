//! Built-in choices offered in the app's dropdowns.
//!
//! Resolver addresses are pinned so the service never needs DNS to reach its DNS servers. Every
//! entry was checked against the live service (a DoH query sent to each pinned IPv4 address) on
//! 2026-12-15, except Mullvad, whose addresses match its published DNS records but whose servers
//! couldn't be reached from the network the check ran on.

use crate::config::{ListConfig, Resolver};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Filtering {
    /// Answers everything as asked.
    None,
    /// Blocks known malware and phishing domains.
    Security,
    /// Also blocks ads and trackers.
    Ads,
    /// Also blocks adult content (and usually enforces safe search).
    Family,
}

impl Filtering {
    pub fn label(self) -> &'static str {
        match self {
            Filtering::None => "No filtering",
            Filtering::Security => "Blocks malware",
            Filtering::Ads => "Blocks malware, ads & trackers",
            Filtering::Family => "Blocks malware & adult content",
        }
    }
}

pub struct ResolverPreset {
    pub provider: &'static str,
    pub variant: &'static str,
    pub url: &'static str,
    pub ips: &'static [&'static str],
    pub filtering: Filtering,
}

impl ResolverPreset {
    /// "Cloudflare – Security".
    pub fn label(&self) -> String {
        if self.variant.is_empty() {
            self.provider.to_string()
        } else {
            format!("{} – {}", self.provider, self.variant)
        }
    }

    pub fn to_resolver(&self) -> Resolver {
        Resolver {
            name: self.label(),
            url: self.url.into(),
            ips: self.ips.iter().map(|s| s.parse().expect("preset IPs are valid")).collect(),
            enabled: true,
        }
    }

    /// The preset this resolver was made from, if it still points at the same URL.
    pub fn matching(url: &str) -> Option<&'static ResolverPreset> {
        RESOLVERS.iter().find(|p| p.url.eq_ignore_ascii_case(url.trim()))
    }
}

pub const RESOLVERS: &[ResolverPreset] = &[
    ResolverPreset {
        provider: "Cloudflare",
        variant: "Security",
        url: "https://security.cloudflare-dns.com/dns-query",
        ips: &["1.1.1.2", "1.0.0.2", "2606:4700:4700::1112", "2606:4700:4700::1002"],
        filtering: Filtering::Security,
    },
    ResolverPreset {
        provider: "Cloudflare",
        variant: "Standard",
        url: "https://cloudflare-dns.com/dns-query",
        ips: &["1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"],
        filtering: Filtering::None,
    },
    ResolverPreset {
        provider: "Cloudflare",
        variant: "Family",
        url: "https://family.cloudflare-dns.com/dns-query",
        ips: &["1.1.1.3", "1.0.0.3", "2606:4700:4700::1113", "2606:4700:4700::1003"],
        filtering: Filtering::Family,
    },
    ResolverPreset {
        provider: "Quad9",
        variant: "Secured",
        url: "https://dns.quad9.net/dns-query",
        ips: &["9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"],
        filtering: Filtering::Security,
    },
    ResolverPreset {
        provider: "Quad9",
        variant: "Unsecured",
        url: "https://dns10.quad9.net/dns-query",
        ips: &["9.9.9.10", "149.112.112.10", "2620:fe::10", "2620:fe::fe:10"],
        filtering: Filtering::None,
    },
    ResolverPreset {
        provider: "AdGuard DNS",
        variant: "Default",
        url: "https://dns.adguard-dns.com/dns-query",
        ips: &["94.140.14.14", "94.140.15.15", "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"],
        filtering: Filtering::Ads,
    },
    ResolverPreset {
        provider: "AdGuard DNS",
        variant: "Family",
        url: "https://family.adguard-dns.com/dns-query",
        ips: &["94.140.14.15", "94.140.15.16", "2a10:50c0::bad1:ff", "2a10:50c0::bad2:ff"],
        filtering: Filtering::Family,
    },
    ResolverPreset {
        provider: "AdGuard DNS",
        variant: "Unfiltered",
        url: "https://unfiltered.adguard-dns.com/dns-query",
        ips: &["94.140.14.140", "94.140.14.141", "2a10:50c0::1:ff", "2a10:50c0::2:ff"],
        filtering: Filtering::None,
    },
    ResolverPreset {
        provider: "Mullvad",
        variant: "Standard",
        url: "https://dns.mullvad.net/dns-query",
        ips: &["194.242.2.2", "2a07:e340::2"],
        filtering: Filtering::None,
    },
    ResolverPreset {
        provider: "Mullvad",
        variant: "Ad-blocking",
        url: "https://adblock.dns.mullvad.net/dns-query",
        ips: &["194.242.2.3", "2a07:e340::3"],
        filtering: Filtering::Ads,
    },
    ResolverPreset {
        provider: "Mullvad",
        variant: "Base",
        url: "https://base.dns.mullvad.net/dns-query",
        ips: &["194.242.2.4", "2a07:e340::4"],
        filtering: Filtering::Ads,
    },
    ResolverPreset {
        provider: "Google Public DNS",
        variant: "",
        url: "https://dns.google/dns-query",
        ips: &["8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844"],
        filtering: Filtering::None,
    },
    ResolverPreset {
        provider: "Control D",
        variant: "Unfiltered",
        url: "https://freedns.controld.com/p0",
        ips: &["76.76.2.0", "76.76.10.0", "2606:1a40::11"],
        filtering: Filtering::None,
    },
    ResolverPreset {
        provider: "Control D",
        variant: "Malware",
        url: "https://freedns.controld.com/p1",
        ips: &["76.76.2.1", "76.76.10.1", "2606:1a40::11"],
        filtering: Filtering::Security,
    },
    ResolverPreset {
        provider: "Control D",
        variant: "Ads & Tracking",
        url: "https://freedns.controld.com/p2",
        ips: &["76.76.2.2", "76.76.10.2", "2606:1a40::11"],
        filtering: Filtering::Ads,
    },
    ResolverPreset {
        provider: "DNS4EU",
        variant: "Protective",
        url: "https://protective.joindns4.eu/dns-query",
        ips: &["86.54.11.1", "86.54.11.201", "2a13:1001::86:54:11:1", "2a13:1001::86:54:11:201"],
        filtering: Filtering::Security,
    },
    ResolverPreset {
        provider: "DNS4EU",
        variant: "Protective + Ad-blocking",
        url: "https://noads.joindns4.eu/dns-query",
        ips: &["86.54.11.13", "86.54.11.213", "2a13:1001::86:54:11:13", "2a13:1001::86:54:11:213"],
        filtering: Filtering::Ads,
    },
    ResolverPreset {
        provider: "DNS4EU",
        variant: "Unfiltered",
        url: "https://unfiltered.joindns4.eu/dns-query",
        ips: &["86.54.11.100", "86.54.11.200", "2a13:1001::86:54:11:100", "2a13:1001::86:54:11:200"],
        filtering: Filtering::None,
    },
    ResolverPreset {
        provider: "OpenDNS",
        variant: "Standard",
        url: "https://doh.opendns.com/dns-query",
        ips: &["208.67.222.222", "208.67.220.220", "2620:119:fc::2"],
        filtering: Filtering::Security,
    },
    ResolverPreset {
        provider: "OpenDNS",
        variant: "FamilyShield",
        url: "https://doh.familyshield.opendns.com/dns-query",
        ips: &["208.67.222.123", "208.67.220.123", "2620:119:fc::3"],
        filtering: Filtering::Family,
    },
    ResolverPreset {
        provider: "CIRA Canadian Shield",
        variant: "Private",
        url: "https://private.canadianshield.cira.ca/dns-query",
        ips: &["149.112.121.10", "149.112.122.10", "2620:10a:80bb::10", "2620:10a:80bc::10"],
        filtering: Filtering::None,
    },
    ResolverPreset {
        provider: "CIRA Canadian Shield",
        variant: "Protected",
        url: "https://protected.canadianshield.cira.ca/dns-query",
        ips: &["149.112.121.20", "149.112.122.20", "2620:10a:80bb::20", "2620:10a:80bc::20"],
        filtering: Filtering::Security,
    },
];

pub struct ListPreset {
    /// Used as the list's id when added from the preset, so adding it twice is detectable.
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub url: &'static str,
    pub mirrors: &'static [&'static str],
    /// Rough size when checked, to warn before stacking many large lists.
    pub approx_rules: u32,
}

impl ListPreset {
    pub fn to_list(&self) -> ListConfig {
        ListConfig {
            id: self.id.into(),
            name: self.name.into(),
            url: Some(self.url.into()),
            mirrors: self.mirrors.iter().map(|s| s.to_string()).collect(),
            enabled: true,
        }
    }
}

macro_rules! hagezi {
    ($id:literal, $file:literal, $name:literal, $desc:literal, $n:literal) => {
        ListPreset {
            id: $id,
            name: $name,
            description: $desc,
            url: concat!("https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/", $file),
            mirrors: &[concat!("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/", $file)],
            approx_rules: $n,
        }
    };
}

pub const LISTS: &[ListPreset] = &[
    hagezi!("hagezi-light", "light.txt", "Hagezi Light", "Ads, tracking, malware. Very few false positives.", 91_000),
    hagezi!("hagezi-normal", "multi.txt", "Hagezi Normal", "Balanced all-round protection.", 179_000),
    hagezi!("hagezi-pro", "pro.txt", "Hagezi Pro", "Stronger protection; occasional false positives.", 237_000),
    hagezi!("hagezi-pro-plus", "pro.plus.txt", "Hagezi Pro++", "Aggressive. Foxhole's default.", 251_000),
    hagezi!("hagezi-ultimate", "ultimate.txt", "Hagezi Ultimate", "Most aggressive; expect to allowlist some sites.", 275_000),
    hagezi!("hagezi-tif", "tif.txt", "Hagezi Threat Intelligence", "Malware, phishing, scam and cryptojacking domains.", 836_000),
    hagezi!("hagezi-popupads", "popupads.txt", "Hagezi Pop-up Ads", "Pop-up and pop-under ad domains.", 71_000),
    hagezi!("hagezi-gambling", "gambling.txt", "Hagezi Gambling", "Gambling sites.", 698_000),
    hagezi!("hagezi-native-windows", "native.winoffice.txt", "Hagezi Windows/Office telemetry", "Windows and Office tracking (may affect some features).", 400),
    ListPreset {
        id: "oisd-small",
        name: "OISD Small",
        description: "Ads, tracking, malware. Rarely breaks anything.",
        url: "https://small.oisd.nl/",
        mirrors: &[],
        approx_rules: 69_000,
    },
    ListPreset {
        id: "oisd-big",
        name: "OISD Big",
        description: "OISD's full list.",
        url: "https://big.oisd.nl/",
        mirrors: &[],
        approx_rules: 220_000,
    },
    ListPreset {
        id: "oisd-nsfw",
        name: "OISD NSFW",
        description: "Adult content.",
        url: "https://nsfw.oisd.nl/",
        mirrors: &[],
        approx_rules: 449_000,
    },
    ListPreset {
        id: "adguard-dns",
        name: "AdGuard DNS filter",
        description: "The list behind AdGuard DNS.",
        url: "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
        mirrors: &[],
        approx_rules: 206_000,
    },
    ListPreset {
        id: "stevenblack-unified",
        name: "Steven Black Unified hosts",
        description: "Classic hosts file: ads and malware.",
        url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
        mirrors: &[],
        approx_rules: 91_000,
    },
    ListPreset {
        id: "1hosts-lite",
        name: "1Hosts Lite",
        description: "Ads and tracking, tuned to avoid breakage.",
        url: "https://raw.githubusercontent.com/badmojr/1Hosts/master/Lite/adblock.txt",
        mirrors: &[],
        approx_rules: 102_000,
    },
    ListPreset {
        id: "peter-lowe",
        name: "Peter Lowe's ad servers",
        description: "Small, long-running list of ad and tracking servers.",
        url: "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=adblock&showintro=0&mimetype=plaintext",
        mirrors: &[],
        approx_rules: 3_500,
    },
];

pub fn list_preset(id: &str) -> Option<&'static ListPreset> {
    LISTS.iter().find(|p| p.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    #[test]
    fn presets_are_valid_config() {
        let mut cfg = Config::default();
        cfg.upstream.resolvers = RESOLVERS.iter().map(ResolverPreset::to_resolver).collect();
        cfg.lists = LISTS.iter().map(ListPreset::to_list).collect();
        cfg.validate().unwrap();
    }

    #[test]
    fn list_ids_are_unique() {
        let mut ids: Vec<_> = LISTS.iter().map(|l| l.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), LISTS.len());
    }
}

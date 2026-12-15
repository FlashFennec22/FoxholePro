//! Update checks against the project's GitHub releases, used by the tray icon.
//!
//! Runs as the signed-in user (the tray is unelevated): asks GitHub for the latest release and,
//! if it is newer than this build, the tray offers to open its release page in the browser. Nothing
//! is downloaded or installed here: the user gets the installer from the release page themselves.
//!
//! The page opened is always this repository's own releases page, never a URL taken from GitHub's
//! reply, so the reply can at worst show a wrong version number or notes.

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::{fmt, time::Duration};
use windows_sys::Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL};

const LATEST_URL: &str = "https://api.github.com/repos/FlashFennec22/FoxholePro/releases/latest";
/// Opened for the user when an update is available.
pub const RELEASE_PAGE: &str = "https://github.com/FlashFennec22/FoxholePro/releases/latest";
const MAX_REPLY_BYTES: u64 = 1024 * 1024;
/// Release notes longer than this are cut short in the prompt (the release page has the rest).
const MAX_NOTES_CHARS: usize = 600;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(u64, u64, u64);

impl Version {
    pub fn current() -> Self {
        Self::parse(env!("CARGO_PKG_VERSION")).expect("crate version is x.y.z")
    }

    /// Finds the first `x.y` or `x.y.z` in `s`, so tags like `v0.2.0` and `Foxhole0.1.1` both work.
    pub fn parse(s: &str) -> Option<Self> {
        let rest = &s[s.find(|c: char| c.is_ascii_digit())?..];
        let end = rest.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(rest.len());
        let mut parts = rest[..end].trim_end_matches('.').split('.').map(|p| p.parse::<u64>().ok());
        let major = parts.next()??;
        let minor = parts.next()??;
        let patch = parts.next().unwrap_or(Some(0))?;
        if parts.next().is_some() {
            return None;
        }
        Some(Version(major, minor, patch))
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

/// The latest published release, as GitHub describes it.
#[derive(Clone, Debug)]
pub struct Release {
    pub version: Version,
    /// Start of the release notes, for the prompt.
    pub notes: String,
}

#[derive(Deserialize)]
struct ApiRelease {
    #[serde(default)]
    tag_name: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
}

/// The latest published release (GitHub's `latest` never returns drafts or pre-releases).
pub fn latest() -> Result<Release> {
    use std::io::Read;
    let resp = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(20))
        .user_agent(concat!("foxholepro-app/", env!("CARGO_PKG_VERSION")))
        .build()?
        .get(LATEST_URL)
        .header(reqwest::header::ACCEPT, "application/vnd.github+json")
        .send()
        .context("asking GitHub for the latest release")?;
    // GitHub answers 404 when nothing has been published yet (or the repository isn't public).
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        bail!("no Foxhole Pro release has been published on GitHub yet");
    }
    let resp = resp.error_for_status().context("asking GitHub for the latest release")?;
    let mut body = Vec::new();
    resp.take(MAX_REPLY_BYTES + 1).read_to_end(&mut body).context("asking GitHub for the latest release")?;
    if body.len() as u64 > MAX_REPLY_BYTES {
        bail!("GitHub's reply was unexpectedly large");
    }
    release_from_api(&body)
}

fn release_from_api(api_json: &[u8]) -> Result<Release> {
    let api: ApiRelease = serde_json::from_slice(api_json).context("unexpected reply from GitHub")?;
    if api.draft || api.prerelease {
        bail!("the latest release is a draft or pre-release");
    }
    let version = Version::parse(&api.tag_name)
        .or_else(|| api.name.as_deref().and_then(Version::parse))
        .with_context(|| format!("the latest release ({:?}) has no version number", api.tag_name))?;
    Ok(Release { version, notes: short_notes(api.body.as_deref().unwrap_or_default()) })
}

fn short_notes(notes: &str) -> String {
    let notes = notes.replace('\r', "");
    let notes = notes.trim();
    match notes.char_indices().nth(MAX_NOTES_CHARS) {
        Some((cut, _)) => format!("{}…", notes[..cut].trim_end()),
        None => notes.to_string(),
    }
}

/// Opens the releases page in the user's default browser.
pub fn open_release_page() -> Result<()> {
    let verb = foxhole_core::win::wide("open");
    let url = foxhole_core::win::wide(RELEASE_PAGE);
    let result = unsafe { ShellExecuteW(std::ptr::null_mut(), verb.as_ptr(), url.as_ptr(), std::ptr::null(), std::ptr::null(), SW_SHOWNORMAL) };
    // Values above 32 mean success (the documented ShellExecute convention).
    if result as usize <= 32 {
        bail!("couldn't open {RELEASE_PAGE} (error {})", result as usize);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_versions_from_tags_and_names() {
        assert_eq!(Version::parse("v0.2.0"), Some(Version(0, 2, 0)));
        assert_eq!(Version::parse("Foxhole0.1.1"), Some(Version(0, 1, 1)));
        assert_eq!(Version::parse("Release 0.1.0"), Some(Version(0, 1, 0)));
        assert_eq!(Version::parse("1.4"), Some(Version(1, 4, 0)));
        assert_eq!(Version::parse("v1.2.3-beta.1"), Some(Version(1, 2, 3)));
        assert_eq!(Version::parse("Releases"), None);
        assert_eq!(Version::parse("2026"), None);
        assert_eq!(Version::parse("1.2.3.4"), None);
        assert!(Version(0, 10, 0) > Version(0, 9, 9));
        assert!(Version(1, 0, 0) > Version(0, 99, 99));
    }

    fn api_json(tag: &str, name: &str, prerelease: bool) -> String {
        format!(r#"{{"tag_name":"{tag}","name":"{name}","body":"Notes\r\nline two","draft":false,"prerelease":{prerelease},"html_url":"https://example.com/"}}"#)
    }

    #[test]
    fn reads_the_release() {
        let r = release_from_api(api_json("v9.8.7", "Foxhole Pro 9.8.7", false).as_bytes()).unwrap();
        assert_eq!(r.version, Version(9, 8, 7));
        assert_eq!(r.notes, "Notes\nline two");
    }

    #[test]
    fn falls_back_to_the_release_name_for_the_version() {
        let r = release_from_api(api_json("latest", "Foxhole Pro 1.2.0", false).as_bytes()).unwrap();
        assert_eq!(r.version, Version(1, 2, 0));
        assert!(release_from_api(api_json("latest", "Newest", false).as_bytes()).is_err());
    }

    #[test]
    fn missing_notes_are_fine() {
        let r = release_from_api(br#"{"tag_name":"v1.0.0","body":null}"#).unwrap();
        assert_eq!(r.notes, "");
    }

    #[test]
    fn skips_pre_releases_and_bad_replies() {
        assert!(release_from_api(api_json("v9.8.7", "", true).as_bytes()).is_err());
        assert!(release_from_api(b"[]").is_err());
        assert!(release_from_api(b"not json").is_err());
    }

    #[test]
    fn long_notes_are_cut_short() {
        let notes = short_notes(&"x".repeat(MAX_NOTES_CHARS + 50));
        assert_eq!(notes.chars().count(), MAX_NOTES_CHARS + 1);
        assert!(notes.ends_with('…'));
        assert_eq!(short_notes(" Notes\r\nline two\r\n"), "Notes\nline two");
    }

    /// Talks to GitHub: `cargo test -p foxholepro-app -- --ignored`.
    #[test]
    #[ignore]
    fn live_latest_release() {
        match latest() {
            Ok(r) => assert!(r.version >= Version(0, 1, 0), "{r:?}"),
            Err(e) => assert!(e.to_string().contains("no Foxhole Pro release"), "{e:#}"),
        }
    }
}

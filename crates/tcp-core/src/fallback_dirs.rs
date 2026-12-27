//! The Tor Project's list of fallback directory mirrors: a snapshot shipped with the
//! program, and newer lists fetched through Tor.

use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, SocketAddrV6};
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

/// The file tor itself is built with.
pub const SOURCE_URL: &str = "https://gitlab.torproject.org/tpo/core/tor/-/raw/main/src/app/config/fallback_dirs.inc";
/// Days between automatic updates.
pub const UPDATE_DAYS: u64 = 7;

const SNAPSHOT: &str = include_str!("../assets/fallback_dirs.inc");
/// The file is about 30 KB.
const MAX_BYTES: usize = 512 * 1024;
const MAX_ENTRIES: usize = 2000;
/// Fewer entries are not taken for a complete list (the official one has 200).
const MIN_ENTRIES: usize = 50;

/// A list as published.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FallbackList {
    /// When the Tor Project generated it.
    pub generated_unix: i64,
    /// `address orport=N id=HEX [ipv6=[address]:port]`
    pub lines: Vec<String>,
}

/// The list shipped with the program.
pub fn snapshot() -> &'static FallbackList {
    static LIST: OnceLock<FallbackList> = OnceLock::new();
    LIST.get_or_init(|| parse(SNAPSHOT).unwrap_or_default())
}

/// Reads the official file: entries of adjacent C strings, separated by commas, with
/// comments between them. `None` when it is not a complete list with a date.
pub fn parse(text: &str) -> Option<FallbackList> {
    if text.len() > MAX_BYTES {
        return None;
    }
    let generated_unix = text
        .lines()
        .find_map(|l| l.trim().strip_prefix("//")?.trim().strip_prefix("Generated on:"))
        .and_then(parse_date)?;
    let mut lines: Vec<String> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut entry = String::new();
    let mut take = |entry: &mut String| {
        if let Some(line) = clean_line(entry) {
            if lines.len() < MAX_ENTRIES && seen.insert(crate::config::fallback_dir_fingerprint(&line).map(str::to_string)) {
                lines.push(line);
            }
        }
        entry.clear();
    };
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        let after = &rest[c.len_utf8()..];
        rest = if let Some(comment) = rest.strip_prefix("/*") {
            comment.split_once("*/").map_or("", |(_, r)| r)
        } else if rest.starts_with("//") {
            rest.split_once('\n').map_or("", |(_, r)| r)
        } else if c == '"' {
            let (s, r) = after.split_once('"')?;
            entry.push_str(s);
            r
        } else {
            if c == ',' {
                take(&mut entry);
            }
            after
        };
    }
    take(&mut entry);
    (lines.len() >= MIN_ENTRIES).then_some(FallbackList { generated_unix, lines })
}

/// An entry with every part checked, in the form tor reads.
fn clean_line(line: &str) -> Option<String> {
    let mut parts = line.split_ascii_whitespace();
    let ip: Ipv4Addr = parts.next()?.parse().ok()?;
    let (mut port, mut id, mut ipv6) = (None, None, None);
    for p in parts {
        let (key, value) = p.split_once('=')?;
        match key {
            "orport" => port = Some(value.parse::<u16>().ok().filter(|p| *p > 0)?),
            "id" => id = Some(value).filter(|v| v.len() == 40 && v.bytes().all(|b| b.is_ascii_hexdigit())),
            "ipv6" => ipv6 = Some(value.parse::<SocketAddrV6>().ok().filter(|a| a.port() > 0 && a.scope_id() == 0)?),
            _ => return None,
        }
    }
    let mut out = format!("{ip} orport={} id={}", port?, id?.to_ascii_uppercase());
    if let Some(a) = ipv6 {
        out.push_str(&format!(" ipv6={a}"));
    }
    Some(out)
}

/// `Wed, 2 Dec 2026 14:20:11 +0000`
fn parse_date(s: &str) -> Option<i64> {
    let mut parts = s.split_ascii_whitespace().skip(1);
    let day: u8 = parts.next()?.parse().ok()?;
    let month = parts.next()?;
    let month = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"].iter().position(|m| *m == month)?;
    let year: i32 = parts.next()?.parse().ok()?;
    let mut hms = parts.next()?.split(':').map(|n| n.parse::<u8>().ok());
    let time = time::Time::from_hms(hms.next()??, hms.next()??, hms.next()??).ok()?;
    if parts.next()? != "+0000" {
        return None;
    }
    let date = time::Date::from_calendar_date(year, time::Month::try_from(month as u8 + 1).ok()?, day).ok()?;
    Some(time::PrimitiveDateTime::new(date, time).assume_utc().unix_timestamp()).filter(|t| *t > 0)
}

/// The last list fetched, kept on disk.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FallbackCache {
    /// When it was last fetched (0: never).
    pub fetched_unix: u64,
    pub list: FallbackList,
}

impl FallbackCache {
    pub fn load(path: &Path) -> Self {
        let small = std::fs::metadata(path).is_ok_and(|m| m.len() <= 2 * MAX_BYTES as u64);
        let mut c: Self = small
            .then(|| std::fs::read_to_string(path).ok())
            .flatten()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        // Only what a download could have left there.
        if c.list.lines.len() > MAX_ENTRIES || c.list.lines.iter().any(|l| clean_line(l).as_ref() != Some(l)) {
            c = Self::default();
        }
        c
    }

    pub fn save_atomic(&self, path: &Path) -> Result<(), String> {
        let json = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, json).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, path).map_err(|e| e.to_string())
    }

    /// The fetched list or the one shipped with the program, whichever is newer.
    pub fn active(&self) -> &FallbackList {
        if self.is_newer() {
            &self.list
        } else {
            snapshot()
        }
    }

    /// The fetched list is in use.
    pub fn is_newer(&self) -> bool {
        self.list.lines.len() >= MIN_ENTRIES && self.list.generated_unix > snapshot().generated_unix
    }

    /// Takes over a list fetched at `now`; an older one than the one in use is not.
    /// Returns whether the list in use changed.
    pub fn update(&mut self, list: FallbackList, now: u64) -> bool {
        self.fetched_unix = now;
        let changed = list.generated_unix > self.active().generated_unix;
        if changed {
            self.list = list;
        }
        changed
    }

    /// Due for an automatic update.
    pub fn is_old(&self, now: u64) -> bool {
        now.abs_diff(self.fetched_unix) >= UPDATE_DAYS * 86_400
    }
}

/// Fetches the official list through Tor (`socks_proxy`), from the onion service of the
/// Tor Project's GitLab.
pub fn fetch(socks_proxy: &str) -> Result<FallbackList, String> {
    use std::io::Read;
    let proxy = ureq::Proxy::new(socks_proxy).map_err(|e| e.to_string())?;
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(90))
        .user_agent(concat!("tor-control-panel-rs/", env!("CARGO_PKG_VERSION")))
        .proxy(proxy)
        .build();
    let url = crate::metrics::resolve_tor_url(SOURCE_URL, true);
    let resp = agent.get(&url).call().map_err(|e| crate::metrics::short_ureq_error(&e))?;
    let mut body = Vec::new();
    resp.into_reader().take(MAX_BYTES as u64 + 1).read_to_end(&mut body).map_err(|e| e.to_string())?;
    let day_ahead = crate::clock::unix_now() + 2 * 86_400;
    std::str::from_utf8(&body)
        .ok()
        .and_then(parse)
        // A date to come would keep every later list from being taken.
        .filter(|l| l.generated_unix <= day_ahead)
        .ok_or_else(|| crate::i18n::tr("core.fallback_dirs.not_a_list").to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(n: usize, date: &str) -> String {
        let mut s = format!("/* type=fallback */\n//\n// Generated on: {date}\n\n");
        for i in 0..n {
            s.push_str(&format!("\"10.0.{}.{} orport=443 id={i:040X}\"\n\" ipv6=[2001:db8::{i:x}]:443\"\n/* nickname=a,\"b */\n/* ===== */\n,\n", i / 256, i % 256));
        }
        s
    }

    const DATE: &str = "Wed, 2 Dec 2026 14:20:11 +0000";

    #[test]
    fn the_snapshot_is_complete() {
        let s = snapshot();
        assert_eq!((s.lines.len(), s.generated_unix), (200, 1_796_221_211));
        assert_eq!(SNAPSHOT.matches("orport=").count(), s.lines.len());
        assert_eq!(SNAPSHOT.matches("ipv6=").count(), s.lines.iter().filter(|l| l.contains(" ipv6=[")).count());
        assert_eq!(s.lines[0], "3.109.114.194 orport=9001 id=5E31D455EB9E6ED5429EC682156DC38A3EBD0E1E ipv6=[2406:da1a:195e:ac00:d7a:457c:9786:f14a]:9001");
    }

    #[test]
    fn dates_are_read() {
        assert_eq!(parse_date("Thu, 1 Jan 1970 00:00:01 +0000"), Some(1));
        for d in ["", "Wed", "Wed, 32 Dec 2026 14:20:11 +0000", "Wed, 2 Foo 2026 14:20:11 +0000", "Wed, 2 Dec 2026 14:20 +0000", "Wed, 2 Dec 2026 25:20:11 +0000", "Wed, 2 Dec 2026 14:20:11", "Wed, 2 Dec 99999999999 14:20:11 +0000"] {
            assert_eq!(parse_date(d), None, "{d}");
        }
    }

    #[test]
    fn incomplete_or_foreign_files_are_refused() {
        assert_eq!(parse(&file(60, DATE)).unwrap().lines.len(), 60);
        assert_eq!(parse(&file(MIN_ENTRIES - 1, DATE)), None);
        assert_eq!(parse(&file(60, "yesterday")), None);
        assert_eq!(parse("<html>Generated on: Wed, 2 Dec 2026 14:20:11 +0000</html>"), None);
        assert_eq!(parse(&format!("{}{}", file(60, DATE), " ".repeat(MAX_BYTES))), None);
        assert_eq!(parse(&format!("{}\"open", file(60, DATE))), None);
        // The same relays again are not more entries.
        let twice = file(30, DATE);
        assert_eq!(parse(&format!("{twice}{twice}")), None);
    }

    #[test]
    fn only_checked_entries_pass() {
        let id = "a".repeat(40);
        assert_eq!(clean_line(&format!("1.2.3.4  orport=1 id={id}")), Some(format!("1.2.3.4 orport=1 id={}", "A".repeat(40))));
        for l in [
            String::new(),
            "1.2.3.4".into(),
            format!("1.2.3.4 id={id}"),
            format!("1.2.3 orport=1 id={id}"),
            format!("1.2.3.4 orport=0 id={id}"),
            format!("1.2.3.4 orport=70000 id={id}"),
            format!("1.2.3.4 orport=1 id={}", &id[1..]),
            format!("1.2.3.4 orport=1 id={id} ipv6=::1"),
            format!("1.2.3.4 orport=1 id={id} weight=5"),
            format!("1.2.3.4 orport=1 id={id}\nSocksPort 0"),
        ] {
            assert_eq!(clean_line(&l), None, "{l}");
        }
    }

    #[test]
    fn damaged_files_never_panic() {
        let whole = file(55, DATE);
        let t0 = std::time::Instant::now();
        for cut in (0..whole.len()).step_by(37) {
            let _ = parse(&whole[..cut]);
            let mut s = whole.clone();
            s.replace_range(cut..cut + 1, "網");
            if let Some(l) = parse(&s) {
                assert!(l.lines.iter().all(|l| clean_line(l).as_ref() == Some(l)));
            }
        }
        for s in ["/*", "//", "\"", "/", "*/", ",,,,", "/*/", "\0"] {
            assert_eq!(parse(&format!("// Generated on: {DATE}\n{s}")), None);
            let _ = parse(&format!("// Generated on: {DATE}\n{}", s.repeat(MAX_BYTES / 8)));
        }
        assert!(t0.elapsed().as_secs() < 20);
    }

    #[test]
    fn an_older_list_does_not_replace_a_newer_one() {
        let mut c = FallbackCache::default();
        assert_eq!(c.active(), snapshot());
        assert!(c.is_old(1_800_000_000));
        let older = parse(&file(60, "Wed, 2 Dec 2020 14:20:11 +0000")).unwrap();
        assert!(!c.update(older, 1_800_000_000));
        assert_eq!(c.active(), snapshot());
        assert!(!c.is_old(1_800_000_000 + UPDATE_DAYS * 86_400 - 1) && c.is_old(1_800_000_000 + UPDATE_DAYS * 86_400));
        let newer = parse(&file(60, "Sat, 2 Jan 2027 14:20:11 +0000")).unwrap();
        assert!(c.update(newer.clone(), 5) && !c.update(newer.clone(), 6));
        assert_eq!((c.active(), c.is_newer()), (&newer, true));
    }

    #[test]
    fn the_file_is_checked_when_read_back() {
        let dir = std::env::temp_dir().join(format!("tcp_fb_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("f.json");
        let mut c = FallbackCache::default();
        c.update(parse(&file(60, "Sat, 2 Jan 2027 14:20:11 +0000")).unwrap(), 9);
        c.save_atomic(&path).unwrap();
        assert_eq!(FallbackCache::load(&path), c);
        c.list.lines[3].push_str("\nSocksPort 0");
        c.save_atomic(&path).unwrap();
        assert_eq!(FallbackCache::load(&path), FallbackCache::default());
        std::fs::write(&path, "{").unwrap();
        assert_eq!(FallbackCache::load(&path), FallbackCache::default());
        std::fs::remove_file(&path).unwrap();
        assert_eq!(FallbackCache::load(&path), FallbackCache::default());
        std::fs::remove_dir(&dir).unwrap();
    }
}

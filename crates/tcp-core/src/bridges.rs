//! Bridge list handling: parsing/deduplication, the external bridges file, and the
//! bridge cache queue (bridges held back for later use when the active set is limited
//! or temporarily unreachable).
use crate::config::{BridgeFileFormat, LineEnding};
use crate::parsers::parse_bridge_line;
use crate::sanitize::validate_torrc_value;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use thiserror::Error;

/// External bridges files larger than this are refused (a few thousand bridge lines).
pub const MAX_BRIDGE_FILE_BYTES: u64 = 1024 * 1024;
/// Maximum number of bridges accepted from one file / kept in the cache.
pub const MAX_BRIDGE_LINES: usize = 5000;

#[derive(Debug, Error)]
pub enum BridgeFileError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("bridges file is larger than {MAX_BRIDGE_FILE_BYTES} bytes")]
    TooLarge,
    #[error("bridges file path is empty")]
    NoPath,
    #[error("bridges file is not valid UTF-8")]
    NotUtf8,
    #[error("failed to (de)serialize bridge cache: {0}")]
    Serde(String),
}

/// Identity used to de-duplicate bridges: the fingerprint when present (the original
/// panel also de-duplicated by hash), otherwise transport + endpoint (+ url= for
/// webtunnel-style bridges that share placeholder endpoints).
/// Whether a bridge line is starred (its key is among `pinned`).
pub fn is_pinned(line: &str, pinned: &[String]) -> bool {
    bridge_key(line).is_some_and(|k| pinned.contains(&k))
}

/// Puts the starred bridges first, each group keeping its order.
pub fn pinned_first(lines: Vec<String>, pinned: &[String]) -> Vec<String> {
    let (mut a, b): (Vec<String>, Vec<String>) = lines.into_iter().partition(|l| is_pinned(l, pinned));
    a.extend(b);
    a
}

pub fn bridge_key(line: &str) -> Option<String> {
    let p = parse_bridge_line(line)?;
    if let Some(fp) = p.fingerprint {
        return Some(format!("fp:{fp}"));
    }
    let url = line
        .split_whitespace()
        .find_map(|t| t.strip_prefix("url="))
        .unwrap_or("");
    Some(format!(
        "ep:{}|{}|{}",
        p.transport.to_ascii_lowercase(),
        p.endpoint,
        url
    ))
}

/// Normalizes one bridge line: trims, drops a leading `Bridge ` keyword and rejects
/// comments, blank lines, control characters and anything that does not parse.
pub fn normalize_bridge_line(raw: &str) -> Option<String> {
    let t = raw.trim().trim_end_matches('\r').trim();
    if t.is_empty() || t.starts_with('#') {
        return None;
    }
    let t = t
        .strip_prefix("Bridge ")
        .or_else(|| t.strip_prefix("bridge "))
        .unwrap_or(t)
        .trim();
    let clean = validate_torrc_value(t).ok()?;
    parse_bridge_line(&clean)?;
    Some(clean)
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ParsedBridgeList {
    pub bridges: Vec<String>,
    /// Lines that were neither blank/comments nor valid bridges.
    pub rejected: usize,
    /// Valid lines dropped because an equivalent bridge was already listed.
    pub duplicates: usize,
}

/// Parses free-form bridge text (CRLF / LF / CR, optional `Bridge ` prefixes, `#`
/// comments) into a de-duplicated list, preserving order.
pub fn parse_bridge_list_text(text: &str) -> ParsedBridgeList {
    let mut out = ParsedBridgeList::default();
    let mut seen = HashSet::new();
    for raw in text.split(['\n', '\r']) {
        let t = raw.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        match normalize_bridge_line(t) {
            Some(line) => {
                let key = bridge_key(&line).unwrap_or_else(|| line.clone());
                if !seen.insert(key) {
                    out.duplicates += 1;
                } else if out.bridges.len() < MAX_BRIDGE_LINES {
                    out.bridges.push(line);
                }
            }
            None => out.rejected += 1,
        }
    }
    out
}

/// De-duplicates an already-normalized list, preserving the first occurrence.
pub fn dedupe_bridges(lines: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    lines
        .into_iter()
        .filter(|l| seen.insert(bridge_key(l).unwrap_or_else(|| l.clone())))
        .collect()
}

/// Reads an external bridges file (size-limited, UTF-8, any line ending, with or
/// without `Bridge ` prefixes).
pub fn read_bridges_file(path: &Path) -> Result<ParsedBridgeList, BridgeFileError> {
    if path.as_os_str().is_empty() {
        return Err(BridgeFileError::NoPath);
    }
    let meta = fs::metadata(path)?;
    if meta.len() > MAX_BRIDGE_FILE_BYTES {
        return Err(BridgeFileError::TooLarge);
    }
    let bytes = fs::read(path)?;
    let text = String::from_utf8(bytes).map_err(|_| BridgeFileError::NotUtf8)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    Ok(parse_bridge_list_text(text))
}

/// Renders bridges in the configured file format.
pub fn render_bridges_file(
    bridges: &[String],
    format: BridgeFileFormat,
    eol: LineEnding,
) -> String {
    let mut out = String::new();
    for b in bridges {
        if format == BridgeFileFormat::TorrcPrefixed {
            out.push_str("Bridge ");
        }
        out.push_str(b);
        out.push_str(eol.as_str());
    }
    out
}

/// Writes the bridges file atomically (temp file + rename).
pub fn write_bridges_file(
    path: &Path,
    bridges: &[String],
    format: BridgeFileFormat,
    eol: LineEnding,
) -> Result<(), BridgeFileError> {
    if path.as_os_str().is_empty() {
        return Err(BridgeFileError::NoPath);
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp = path.with_extension("tcp-tmp");
    fs::write(&tmp, render_bridges_file(bridges, format, eol))?;
    fs::rename(&tmp, path)?;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedBridge {
    pub line: String,
    /// Unix seconds when the bridge entered the cache.
    pub added_unix: i64,
    /// Failed reachability checks so far.
    pub failures: u16,
}

/// What Tor itself reported about one bridge (from its GUARD events: the panel never
/// connects to bridges on its own).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeHealth {
    /// Failures in a row (DOWN / BAD); a success resets it.
    #[serde(default)]
    pub fail_streak: u16,
    /// Unix seconds of the last success (UP / GOOD), 0 = never.
    #[serde(default)]
    pub last_ok_unix: i64,
    /// Unix seconds of the last failure (DOWN / BAD), 0 = never.
    #[serde(default)]
    pub last_fail_unix: i64,
    /// Unix seconds when the bridge was first recorded/added, 0 = unknown.
    #[serde(default)]
    pub added_unix: i64,
}

/// Most bridges whose health is remembered.
const MAX_HEALTH_ENTRIES: usize = 1024;

/// FIFO queue of bridges that are known but not currently in use, and what Tor
/// reported about the bridges (by [`bridge_key`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeCache {
    pub entries: Vec<CachedBridge>,
    #[serde(default)]
    pub health: std::collections::BTreeMap<String, BridgeHealth>,
    /// Unix seconds when each fallback directory (by fingerprint) was first recorded.
    #[serde(default)]
    pub fallback_added: std::collections::BTreeMap<String, i64>,
    /// The file could not be read and has no copy yet: the next save makes one first.
    #[serde(skip)]
    pub keep_first: bool,
}

impl BridgeCache {
    /// Records a result Tor reported for a bridge; returns its failures in a row.
    pub fn record_health(&mut self, key: &str, ok: bool) -> u16 {
        let now = crate::clock::unix_now();
        let h = self.health.entry(key.to_string()).or_default();
        if h.added_unix == 0 {
            h.added_unix = now;
        }
        if ok {
            h.fail_streak = 0;
            h.last_ok_unix = now;
        } else {
            h.fail_streak = h.fail_streak.saturating_add(1);
            h.last_fail_unix = now;
        }
        let streak = h.fail_streak;
        if self.health.len() > MAX_HEALTH_ENTRIES {
            // Forget the bridges seen working longest ago (never working first).
            let mut by_age: Vec<(i64, String)> = self.health.iter().map(|(k, h)| (h.last_ok_unix, k.clone())).collect();
            by_age.sort();
            let drop_n = self.health.len() - MAX_HEALTH_ENTRIES;
            for (_, k) in by_age.into_iter().filter(|(_, k)| k != key).take(drop_n) {
                self.health.remove(&k);
            }
        }
        streak
    }

    /// What Tor reported about a bridge line (default when nothing yet).
    pub fn health_of(&self, line: &str) -> BridgeHealth {
        bridge_key(line).and_then(|k| self.health.get(&k).copied()).unwrap_or_default()
    }

    /// Filters out built-in bridges whose `fail_streak >= max_errors`.
    /// Safety fallback: if every line would be skipped, keeps all `lines` and returns `0` skipped
    /// so Tor never receives an empty bridge list.
    pub fn filter_healthy_builtin(&self, lines: &[String], max_errors: u16) -> (Vec<String>, usize) {
        if max_errors == 0 || lines.is_empty() {
            return (lines.to_vec(), 0);
        }
        let healthy: Vec<String> = lines
            .iter()
            .filter(|l| self.health_of(l).fail_streak < max_errors)
            .cloned()
            .collect();
        if healthy.is_empty() {
            (lines.to_vec(), 0)
        } else {
            let skipped = lines.len().saturating_sub(healthy.len());
            (healthy, skipped)
        }
    }

    /// Resets `fail_streak` to `0` for all matching bridge lines while preserving timestamps.
    /// Returns `true` if any entry was modified.
    pub fn reset_fail_streaks(&mut self, lines: &[String]) -> bool {
        let mut changed = false;
        for line in lines {
            if let Some(h) = bridge_key(line).and_then(|k| self.health.get_mut(&k)) {
                if h.fail_streak > 0 {
                    h.fail_streak = 0;
                    changed = true;
                }
            }
        }
        changed
    }

    /// Ensures every line in `lines` has a non-zero `added_unix` in `health`. Returns `true`
    /// if any timestamp was filled in.
    pub fn ensure_added_timestamps(&mut self, lines: &[String]) -> bool {
        let now = crate::clock::unix_now();
        let mut dirty = false;
        for raw in lines {
            let Some(key) = bridge_key(raw) else {
                continue;
            };
            let queued_ts = self
                .entries
                .iter()
                .find(|e| bridge_key(&e.line).as_deref() == Some(key.as_str()))
                .map(|e| e.added_unix)
                .filter(|&ts| ts > 0);
            let h = self.health.entry(key).or_default();
            if h.added_unix == 0 {
                h.added_unix = queued_ts.unwrap_or(now);
                dirty = true;
            }
        }
        dirty
    }

    /// Records the fallback directories in `lines` that are new, now, and forgets those
    /// that are gone. Returns `true` when something changed.
    pub fn sync_fallback_dirs<'a>(&mut self, lines: impl IntoIterator<Item = &'a str>) -> bool {
        let now = crate::clock::unix_now();
        let current: std::collections::BTreeMap<String, i64> = lines
            .into_iter()
            .filter_map(crate::config::fallback_dir_fingerprint)
            .map(|fp| {
                let fp = fp.to_ascii_uppercase();
                let at = self.fallback_added.get(&fp).copied().filter(|t| *t > 0).unwrap_or(now);
                (fp, at)
            })
            .collect();
        let changed = current != self.fallback_added;
        self.fallback_added = current;
        changed
    }

    /// Replaces the entire spare queue from edited bridge lines, preserving existing `added_unix`
    /// and failure counts by bridge key while bounding to `capacity`.
    pub fn replace_queue<I>(&mut self, lines: I, capacity: usize)
    where
        I: IntoIterator<Item = String>,
    {
        let now = crate::clock::unix_now();
        let prev = std::mem::take(&mut self.entries);
        let mut prev_by_key: std::collections::HashMap<String, CachedBridge> =
            std::collections::HashMap::new();
        for e in prev {
            let key = bridge_key(&e.line).unwrap_or_else(|| e.line.clone());
            prev_by_key.entry(key).or_insert(e);
        }
        let mut seen = HashSet::new();
        for raw in lines {
            let Some(line) = normalize_bridge_line(&raw) else {
                continue;
            };
            let key = bridge_key(&line).unwrap_or_else(|| line.clone());
            if !seen.insert(key.clone()) {
                continue;
            }
            let (added_unix, failures) = match prev_by_key.get(&key) {
                Some(old) => (
                    if old.added_unix > 0 { old.added_unix } else { now },
                    old.failures,
                ),
                None => {
                    let from_health = self
                        .health
                        .get(&key)
                        .map(|h| h.added_unix)
                        .filter(|&ts| ts > 0)
                        .unwrap_or(now);
                    (from_health, 0)
                }
            };
            let h = self.health.entry(key).or_default();
            if h.added_unix == 0 {
                h.added_unix = added_unix;
            }
            self.entries.push(CachedBridge {
                line,
                added_unix,
                failures,
            });
        }
        let cap = capacity.clamp(1, MAX_BRIDGE_LINES);
        if self.entries.len() > cap {
            self.entries.truncate(cap);
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    fn keys(&self) -> HashSet<String> {
        self.entries
            .iter()
            .filter_map(|e| bridge_key(&e.line))
            .collect()
    }

    /// Appends bridges to the back of the queue, skipping invalid lines, bridges
    /// already queued and any key in `exclude` (e.g. the active set). When the queue
    /// exceeds `capacity`, the oldest entries are dropped. Returns how many were added.
    pub fn enqueue<I>(
        &mut self,
        lines: I,
        failures: u16,
        capacity: usize,
        exclude: &HashSet<String>,
    ) -> usize
    where
        I: IntoIterator<Item = String>,
    {
        let mut known = self.keys();
        let now = crate::clock::unix_now();
        let mut added = 0;
        for raw in lines {
            let Some(line) = normalize_bridge_line(&raw) else {
                continue;
            };
            let key = bridge_key(&line).unwrap_or_else(|| line.clone());
            if exclude.contains(&key) || !known.insert(key.clone()) {
                continue;
            }
            let h = self.health.entry(key).or_default();
            if h.added_unix == 0 {
                h.added_unix = now;
            }
            self.entries.push(CachedBridge {
                line,
                added_unix: h.added_unix,
                failures,
            });
            added += 1;
        }
        let cap = capacity.clamp(1, MAX_BRIDGE_LINES);
        if self.entries.len() > cap {
            let drop_n = self.entries.len() - cap;
            self.entries.drain(..drop_n);
        }
        added
    }

    /// Removes and returns up to `n` entries from the front of the queue.
    pub fn take_front(&mut self, n: usize) -> Vec<CachedBridge> {
        let n = n.min(self.entries.len());
        self.entries.drain(..n).collect()
    }

    /// Puts a bridge that failed a check back at the end of the queue, unless it
    /// reached `max_failures` (then it is discarded). Returns true if re-queued.
    pub fn requeue_failed(
        &mut self,
        mut entry: CachedBridge,
        max_failures: u16,
        capacity: usize,
    ) -> bool {
        entry.failures = entry.failures.saturating_add(1);
        if max_failures > 0 && entry.failures >= max_failures {
            return false;
        }
        let key = bridge_key(&entry.line);
        if key.is_some() && self.keys().contains(key.as_ref().unwrap()) {
            return false;
        }
        self.entries.push(entry);
        let cap = capacity.clamp(1, MAX_BRIDGE_LINES);
        if self.entries.len() > cap {
            let drop_n = self.entries.len() - cap;
            self.entries.drain(..drop_n);
        }
        true
    }

    /// Loads the cache, silently discarding invalid lines. A missing file is an empty
    /// cache, and so is one that cannot be read.
    pub fn load(path: &Path) -> Self {
        Self::read(path).unwrap_or_default()
    }

    /// Like [`Self::load`], but keeps a file that cannot be read as `<name>.broken` and
    /// returns the reason.
    pub fn load_resilient(path: &Path) -> (Self, Option<String>) {
        match Self::read(path) {
            Ok(cache) => (cache, None),
            Err(e) => {
                let keep_first = crate::secrets::keep_broken(path).is_err();
                (Self { keep_first, ..Self::default() }, Some(e))
            }
        }
    }

    fn read(path: &Path) -> Result<Self, String> {
        let meta = match fs::metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            r => r.map_err(|e| e.to_string())?,
        };
        if meta.len() > MAX_BRIDGE_FILE_BYTES * 4 {
            return Err(format!("file too large ({} bytes)", meta.len()));
        }
        // Bridge addresses are private, so the file is protected like `secrets.dat`;
        // anything else (a text file of an earlier version) is refused.
        let data = crate::secrets::unprotect_blob(&fs::read(path).map_err(|e| e.to_string())?)?;
        let text = String::from_utf8(data).map_err(|_| "not a text file".to_string())?;
        // The parser's message would quote the line, which may hold a bridge.
        toml::from_str::<Self>(&text).map(Self::cleaned).map_err(|_| "unknown format".to_string())
    }

    /// Without invalid or repeated lines, at most [`MAX_BRIDGE_LINES`].
    pub fn cleaned(self) -> Self {
        let mut cache = self;
        let mut seen = HashSet::new();
        cache
            .entries
            .retain_mut(|e| match normalize_bridge_line(&e.line) {
                Some(l) => {
                    e.line = l;
                    seen.insert(bridge_key(&e.line).unwrap_or_else(|| e.line.clone()))
                }
                None => false,
            });
        cache.entries.truncate(MAX_BRIDGE_LINES);
        cache
    }

    pub fn save_atomic(&mut self, path: &Path) -> Result<(), BridgeFileError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let text =
            toml::to_string_pretty(self).map_err(|e| BridgeFileError::Serde(e.to_string()))?;
        let data = crate::secrets::protect_blob(text.as_bytes()).map_err(std::io::Error::other)?;
        if self.keep_first && path.exists() {
            crate::secrets::keep_broken(path)?;
        }
        self.keep_first = false;
        crate::secrets::write_atomic(path, &data)?;
        Ok(())
    }
}

/// Splits an ordered candidate list into the active set (first `limit`) and the
/// overflow that should be cached. With `limit = None` everything stays active.
pub fn split_active(candidates: Vec<String>, limit: Option<usize>) -> (Vec<String>, Vec<String>) {
    let candidates = dedupe_bridges(candidates);
    match limit {
        Some(n) if candidates.len() > n => {
            let mut active = candidates;
            let overflow = active.split_off(n);
            (active, overflow)
        }
        _ => (candidates, Vec::new()),
    }
}

/// Keys of a list of bridge lines (for `BridgeCache::enqueue` exclusion).
pub fn key_set(lines: &[String]) -> HashSet<String> {
    lines
        .iter()
        .map(|l| bridge_key(l).unwrap_or_else(|| l.clone()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "obfs4 1.2.3.4:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA cert=x iat-mode=0";
    const A2: &str = "obfs4 9.9.9.9:80 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA cert=y iat-mode=0";
    const B: &str = "obfs4 5.6.7.8:443 BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB cert=y iat-mode=0";
    const C: &str = "webtunnel 192.0.2.5:443 url=https://a.example/x";
    const D: &str = "webtunnel 192.0.2.5:443 url=https://b.example/y";

    #[test]
    fn parses_mixed_text_dedupes_by_fingerprint_and_url() {
        let text = format!("# comment\r\nBridge {A}\r\n\r\n{A2}\n{B}\r{C}\n{D}\nnot a bridge\n");
        let p = parse_bridge_list_text(&text);
        assert_eq!(p.bridges, vec![A, B, C, D]);
        assert_eq!(p.duplicates, 1);
        assert_eq!(p.rejected, 1);
    }

    #[test]
    fn rejects_control_characters() {
        assert!(normalize_bridge_line("obfs4 1.2.3.4:443\u{0}x").is_none());
        assert!(normalize_bridge_line("obfs4 1.2.3.4:443 \u{202e}x").is_none());
    }

    #[test]
    fn renders_formats_and_line_endings() {
        let v = vec![A.to_string(), B.to_string()];
        assert_eq!(
            render_bridges_file(&v, BridgeFileFormat::Plain, LineEnding::Lf),
            format!("{A}\n{B}\n")
        );
        assert_eq!(
            render_bridges_file(&v, BridgeFileFormat::TorrcPrefixed, LineEnding::CrLf),
            format!("Bridge {A}\r\nBridge {B}\r\n")
        );
    }

    #[test]
    fn file_roundtrip_and_size_limit() {
        let dir = std::env::temp_dir().join(format!("tcp_bridges_{}", std::process::id()));
        let path = dir.join("bridges.txt");
        let v = vec![A.to_string(), C.to_string()];
        write_bridges_file(&path, &v, BridgeFileFormat::TorrcPrefixed, LineEnding::CrLf).unwrap();
        assert_eq!(read_bridges_file(&path).unwrap().bridges, v);
        let big = dir.join("big.txt");
        fs::write(&big, vec![b'a'; (MAX_BRIDGE_FILE_BYTES + 1) as usize]).unwrap();
        assert!(matches!(
            read_bridges_file(&big),
            Err(BridgeFileError::TooLarge)
        ));
    }

    #[test]
    fn cache_queue_is_fifo_bounded_and_deduped() {
        let mut c = BridgeCache::default();
        let active = key_set(&[B.to_string()]);
        let added = c.enqueue(
            [A.to_string(), A2.to_string(), B.to_string(), C.to_string()],
            0,
            10,
            &active,
        );
        assert_eq!(added, 2, "A2 duplicates A, B is active");
        assert_eq!(c.enqueue([D.to_string()], 0, 2, &HashSet::new()), 1);
        assert_eq!(c.len(), 2);
        assert_eq!(c.entries[0].line, C, "oldest dropped first");
        let first = c.take_front(1).remove(0);
        assert_eq!(first.line, C);
        assert!(c.requeue_failed(first.clone(), 3, 10));
        assert_eq!(c.entries.last().unwrap().failures, 1);
        let mut worn = first;
        worn.failures = 2;
        c.take_front(10);
        assert!(!c.requeue_failed(worn, 3, 10), "dropped after max failures");
    }

    #[test]
    fn cache_persists_and_discards_tampered_lines() {
        let dir = std::env::temp_dir().join(format!("tcp_bcache_{}", std::process::id()));
        let path = dir.join("bridge_cache.toml");
        let mut c = BridgeCache::default();
        c.enqueue([A.to_string(), B.to_string()], 0, 10, &HashSet::new());
        c.entries.push(CachedBridge {
            line: "obfs4 1.2.3.4:443\nControlPort 0.0.0.0:9051".into(),
            added_unix: 0,
            failures: 0,
        });
        c.save_atomic(&path).unwrap();
        let loaded = BridgeCache::load(&path);
        assert_eq!(
            loaded
                .entries
                .iter()
                .map(|e| e.line.as_str())
                .collect::<Vec<_>>(),
            vec![A, B]
        );
    }

    #[test]
    fn split_active_respects_limit() {
        let (a, o) = split_active(vec![A.into(), B.into(), C.into()], Some(2));
        assert_eq!((a.len(), o), (2, vec![C.to_string()]));
        let (a, o) = split_active(vec![A.into(), A2.into()], None);
        assert_eq!((a.len(), o.len()), (1, 0));
    }

    #[test]
    fn health_from_tor_reports() {
        let mut c = BridgeCache::default();
        let line = "obfs4 192.0.2.10:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=x iat-mode=0";
        let key = bridge_key(line).unwrap();
        assert_eq!(c.health_of(line), BridgeHealth::default());
        assert_eq!(c.record_health(&key, false), 1);
        assert!(c.health_of(line).last_fail_unix > 0);
        assert!(c.health_of(line).added_unix > 0);
        assert_eq!(c.record_health(&key, false), 2);
        assert_eq!(c.health_of(line).fail_streak, 2);
        assert_eq!(c.record_health(&key, true), 0);
        let h = c.health_of(line);
        assert_eq!(h.fail_streak, 0);
        assert!(h.last_ok_unix > 0);
        assert!(h.last_fail_unix > 0);
        assert!(h.added_unix > 0);
        // Survives saving and loading.
        let text = toml::to_string_pretty(&c).unwrap();
        let back: BridgeCache = toml::from_str(&text).unwrap();
        assert_eq!(back.health_of(line), h);
        // Older cache files without health or without new fields still load.
        let old: BridgeCache = toml::from_str("entries = []").unwrap();
        assert!(old.health.is_empty());
        let old_health: BridgeCache = toml::from_str(
            "entries = []\n[health.\"k\"]\nfail_streak = 2\nlast_ok_unix = 1234\n",
        )
        .unwrap();
        let kh = old_health.health.get("k").copied().unwrap();
        assert_eq!(kh.fail_streak, 2);
        assert_eq!(kh.last_ok_unix, 1234);
        assert_eq!(kh.last_fail_unix, 0);
        assert_eq!(kh.added_unix, 0);
    }

    #[test]
    fn ensure_added_and_replace_queue_preserve_metadata() {
        let mut c = BridgeCache::default();
        c.enqueue([A.to_string()], 2, 10, &HashSet::new());
        c.entries[0].added_unix = 1700000000;
        c.replace_queue([A.to_string(), B.to_string(), "invalid".to_string()], 10);
        assert_eq!(c.entries.len(), 2);
        assert_eq!(c.entries[0].added_unix, 1700000000);
        assert_eq!(c.entries[0].failures, 2);
        assert!(c.entries[1].added_unix > 0);
        assert!(c.ensure_added_timestamps(&[C.to_string()]));
        assert!(c.health_of(C).added_unix > 0);
        assert!(!c.ensure_added_timestamps(&[C.to_string()]));
    }

    #[test]
    fn filter_healthy_builtin_skips_failing_and_keeps_healthy() {
        let mut c = BridgeCache::default();
        let key_b = bridge_key(B).unwrap();
        for _ in 0..3 {
            c.record_health(&key_b, false);
        }
        let lines = vec![A.to_string(), B.to_string(), C.to_string()];
        let (healthy, skipped) = c.filter_healthy_builtin(&lines, 3);
        assert_eq!(skipped, 1);
        assert_eq!(healthy, vec![A.to_string(), C.to_string()]);
    }

    #[test]
    fn filter_healthy_builtin_falls_back_when_all_fail() {
        let mut c = BridgeCache::default();
        for line in [A, B] {
            let key = bridge_key(line).unwrap();
            for _ in 0..3 {
                c.record_health(&key, false);
            }
        }
        let lines = vec![A.to_string(), B.to_string()];
        let (healthy, skipped) = c.filter_healthy_builtin(&lines, 3);
        assert_eq!(skipped, 0);
        assert_eq!(healthy, lines);
    }

    #[test]
    fn reset_fail_streaks_zeroes_streak_preserving_timestamps() {
        let mut c = BridgeCache::default();
        let key_a = bridge_key(A).unwrap();
        c.record_health(&key_a, false);
        c.record_health(&key_a, false);
        let before = c.health_of(A);
        assert_eq!(before.fail_streak, 2);
        assert!(before.last_fail_unix > 0);
        assert!(before.added_unix > 0);

        let lines = vec![A.to_string(), B.to_string()];
        assert!(c.reset_fail_streaks(&lines));
        let after = c.health_of(A);
        assert_eq!(after.fail_streak, 0);
        assert_eq!(after.last_fail_unix, before.last_fail_unix);
        assert_eq!(after.added_unix, before.added_unix);
        assert!(!c.reset_fail_streaks(&lines));
    }
}

#[cfg(test)]
mod fallback_dir_tests {
    use super::*;

    const A: &str = "5.42.82.205 orport=4242 id=31EC3B9A38E197863647E7DBDE90771887C3E259";
    const B: &str = "5.182.86.212 orport=443 id=8b31226353e33a49d43a0140f05aa056337e8578";

    #[test]
    fn fallback_directories_keep_the_date_they_were_added() {
        let mut c = BridgeCache::default();
        assert!(c.sync_fallback_dirs([A, "not a line"]));
        assert_eq!(c.fallback_added.len(), 1);
        c.fallback_added.values_mut().for_each(|t| *t = 1000);
        assert!(c.sync_fallback_dirs([A, B, A]));
        assert_eq!(c.fallback_added["31EC3B9A38E197863647E7DBDE90771887C3E259"], 1000);
        assert!(c.fallback_added["8B31226353E33A49D43A0140F05AA056337E8578"] > 1000);
        assert!(!c.sync_fallback_dirs([B, A]));
        assert!(c.sync_fallback_dirs([B]));
        assert_eq!(c.fallback_added.len(), 1);
    }

    #[test]
    fn a_cache_with_dates_is_read_back() {
        let mut c = BridgeCache::default();
        c.sync_fallback_dirs([A, B]);
        c.record_health("fp:x", true);
        let text = toml::to_string(&c).unwrap();
        assert_eq!(toml::from_str::<BridgeCache>(&text).unwrap(), c);
        assert_eq!(toml::from_str::<BridgeCache>("entries = []").unwrap(), BridgeCache::default());
    }
}

#[cfg(test)]
mod pin_tests {
    use super::*;

    #[test]
    fn starred_bridges_come_first_in_order() {
        let a = "obfs4 1.1.1.1:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA cert=x iat-mode=0".to_string();
        let b = "obfs4 2.2.2.2:443 BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB cert=x iat-mode=0".to_string();
        let c = "obfs4 3.3.3.3:443 CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC cert=x iat-mode=0".to_string();
        let pins = vec![bridge_key(&c).unwrap(), bridge_key(&b).unwrap()];
        assert!(is_pinned(&b, &pins) && !is_pinned(&a, &pins));
        let out = pinned_first(vec![a.clone(), b.clone(), c.clone()], &pins);
        assert_eq!(out, vec![b, c, a]);
    }
}

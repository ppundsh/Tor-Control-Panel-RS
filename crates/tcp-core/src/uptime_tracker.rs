//! Relay uptime from Tor's own hourly consensuses, observed locally.
//!
//! Tor fetches a new consensus every hour anyway; each one lists the relays running
//! at that hour. Recording which relays were listed gives each relay's 1-month uptime
//! without downloading anything. Hours when the panel or Tor did not run are simply
//! not observed: a relay's uptime is the share of *observed* hours it was listed.
//!
//! For days with no observation, a baseline from one Onionoo uptime download (the
//! 1-month graph) fills in, so the value is usable from the first day.
//!
//! The file is protected like `secrets.dat` (DPAPI): the observed hours show when
//! this computer ran Tor.
//!
//! Storage: a 720-slot ring (one slot per hour, `hour % 720`) and, per relay, a
//! 720-bit bitmap — about 100 bytes per relay.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;

/// Hours kept (30 days).
pub const WINDOW_HOURS: u64 = 720;
const WORDS: usize = (WINDOW_HOURS as usize).div_ceil(64);
/// Days shown (one value per day).
pub const DAYS: u64 = WINDOW_HOURS / 24;
const MAX_FILE_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct UptimeTracker {
    /// Slot → the absolute hour (unix / 3600) recorded in it; 0 = never.
    observed: Vec<u64>,
    /// Upper-case hex fingerprint → bitmap over the slots.
    relays: HashMap<String, Vec<u64>>,
}

impl Default for UptimeTracker {
    fn default() -> Self {
        Self { observed: vec![0; WINDOW_HOURS as usize], relays: HashMap::new() }
    }
}

impl UptimeTracker {
    pub fn load(path: &Path) -> Self {
        let ok = std::fs::metadata(path).is_ok_and(|m| m.len() <= MAX_FILE_BYTES);
        let mut t: Self = if ok {
            std::fs::read(path)
                .ok()
                .and_then(|b| crate::secrets::unprotect_blob(&b).ok())
                .and_then(|b| serde_json::from_slice(&b).ok())
                .unwrap_or_default()
        } else {
            Self::default()
        };
        if t.observed.len() != WINDOW_HOURS as usize {
            t = Self::default();
        }
        t.relays.retain(|k, v| k.len() == 40 && v.len() == WORDS);
        t
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        let tmp = path.with_extension("tmp");
        let json = serde_json::to_vec(self).map_err(std::io::Error::other)?;
        std::fs::write(&tmp, crate::secrets::protect_blob(&json).map_err(std::io::Error::other)?)?;
        std::fs::rename(tmp, path)
    }

    /// Records one consensus: `hour` (its valid-after time / 3600) and the relays it
    /// lists. Returns false when the hour was already recorded or is older than the
    /// window's content for its slot.
    pub fn record<'a>(&mut self, hour: u64, relays: impl IntoIterator<Item = &'a str>) -> bool {
        let slot = (hour % WINDOW_HOURS) as usize;
        let prev = self.observed[slot];
        if prev >= hour {
            return false;
        }
        let (w, b) = (slot / 64, slot % 64);
        for bits in self.relays.values_mut() {
            bits[w] &= !(1u64 << b);
        }
        self.observed[slot] = hour;
        for fp in relays {
            let bits = self.relays.entry(fp.to_ascii_uppercase()).or_insert_with(|| vec![0; WORDS]);
            bits[w] |= 1u64 << b;
        }
        self.relays.retain(|_, v| v.iter().any(|x| *x != 0));
        true
    }

    fn valid(&self, slot: usize, now_hour: u64) -> bool {
        let h = self.observed[slot];
        h != 0 && h <= now_hour && now_hour - h < WINDOW_HOURS
    }

    /// Observed hours within the window.
    pub fn observed_hours(&self, now_hour: u64) -> usize {
        (0..WINDOW_HOURS as usize).filter(|s| self.valid(*s, now_hour)).count()
    }

    /// Per day (oldest first, `DAYS` entries): (hours listed, hours observed).
    fn days(&self, fp: &str, now_hour: u64) -> Vec<(u32, u32)> {
        let mut out = vec![(0u32, 0u32); DAYS as usize];
        let bits = self.relays.get(fp);
        for slot in 0..WINDOW_HOURS as usize {
            if !self.valid(slot, now_hour) {
                continue;
            }
            let age_days = ((now_hour - self.observed[slot]) / 24).min(DAYS - 1) as usize;
            let d = DAYS as usize - 1 - age_days;
            out[d].1 += 1;
            if bits.is_some_and(|b| b[slot / 64] & (1u64 << (slot % 64)) != 0) {
                out[d].0 += 1;
            }
        }
        out
    }

    /// Daily uptime fractions for the last 30 days (oldest first): observed days from
    /// the local record; days without observation from `baseline` (Onionoo's 1-month
    /// graph, spread evenly over the 30 days that ended at `baseline_end_unix`); days
    /// with neither are left out.
    pub fn month_series(&self, fp: &str, now_unix: u64, baseline: &[f32], baseline_end_unix: u64) -> Vec<f32> {
        let now_hour = now_unix / 3600;
        let days = self.days(fp, now_hour);
        let mut out = Vec::with_capacity(days.len());
        for (d, (up, obs)) in days.iter().enumerate() {
            if *obs > 0 {
                out.push(*up as f32 / *obs as f32);
                continue;
            }
            if baseline.is_empty() || baseline_end_unix == 0 {
                continue;
            }
            // Day d covers [now - (DAYS-d) days, now - (DAYS-d-1) days).
            let day_mid = now_unix.saturating_sub((DAYS - d as u64) * 86_400) + 43_200;
            let span = DAYS * 86_400;
            let start = baseline_end_unix.saturating_sub(span);
            if day_mid < start || day_mid >= baseline_end_unix {
                continue;
            }
            let i = ((day_mid - start) as f64 / span as f64 * baseline.len() as f64) as usize;
            if let Some(v) = baseline.get(i.min(baseline.len() - 1)) {
                out.push(*v);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_and_reports_uptime() {
        let mut t = UptimeTracker::default();
        let a = "A".repeat(40);
        let b = "B".repeat(40);
        let base = 500_000u64; // hour
        for h in 0..48 {
            let list: Vec<&str> = if h % 2 == 0 { vec![&a, &b] } else { vec![&a] };
            assert!(t.record(base + h, list));
        }
        assert!(!t.record(base + 47, [a.as_str()]));
        let now = (base + 47) * 3600;
        assert_eq!(t.observed_hours(base + 47), 48);
        let sa = t.month_series(&a, now, &[], 0);
        let sb = t.month_series(&b, now, &[], 0);
        assert_eq!(sa.len(), 2);
        assert!(sa.iter().all(|v| (*v - 1.0).abs() < 1e-6));
        assert!(sb.iter().all(|v| (*v - 0.5).abs() < 1e-6));
        // Baseline fills the 28 unobserved days.
        let full = t.month_series(&b, now, &[0.9; 30], now);
        assert_eq!(full.len(), 30);
        // A new hour in an old slot clears that slot's bits; relays never seen again drop out.
        for h in 0..WINDOW_HOURS {
            t.record(base + 48 + h, [a.as_str()]);
        }
        assert!(!t.relays.contains_key(&b));
    }
}

use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fmt;
use std::net::IpAddr;

/// Maximum traffic samples stored in memory (24h @ 1 sample/sec).
pub const MAX_SPEED_DATA_LENGTH: usize = 24 * 60 * 60;

/// Parsed Tor version (e.g. 0.4.9.15).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default)]
pub struct TorVersion {
    pub major: u32,
    pub minor: u32,
    pub micro: u32,
    pub patch: u32,
}

impl TorVersion {
    pub const fn new(major: u32, minor: u32, micro: u32, patch: u32) -> Self {
        Self {
            major,
            minor,
            micro,
            patch,
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        let clean = s
            .trim()
            .trim_start_matches("Tor ")
            .split(|c: char| !c.is_ascii_digit() && c != '.')
            .next()?;
        let mut parts = clean.split('.').filter(|p| !p.is_empty());
        let major = parts.next()?.parse().ok()?;
        let minor = parts.next().unwrap_or("0").parse().ok()?;
        let micro = parts.next().unwrap_or("0").parse().ok()?;
        let patch = parts.next().unwrap_or("0").parse().ok()?;
        Some(Self {
            major,
            minor,
            micro,
            patch,
        })
    }

    pub const MIN_SUPPORTED: Self = Self::new(0, 4, 0, 5);
    pub const CIRCUIT_PADDING: Self = Self::new(0, 4, 1, 1);
    pub const VANGUARDS_LITE: Self = Self::new(0, 4, 7, 1);
    pub const CONFLUX: Self = Self::new(0, 4, 8, 1);
    pub const HIDDEN_SERVICE_POW: Self = Self::new(0, 4, 8, 4);
    pub const BRIDGE_DIST_SETTINGS: Self = Self::new(0, 4, 9, 1);
    pub const DOS_BEGIN_DIR: Self = Self::new(0, 4, 9, 15);
    /// MetricsPort, AssumeReachableIPv6, AddressDisableIPv6, OutboundBindAddressPT.
    pub const V0_4_5: Self = Self::new(0, 4, 5, 1);
    /// OverloadStatistics, DormantTimeoutEnabled, DormantTimeoutDisabledByIdleStreams.
    pub const V0_4_6: Self = Self::new(0, 4, 6, 1);
    /// Happy Families (`FamilyId`), `ReevaluateExitPolicy`.
    pub const HAPPY_FAMILIES: Self = Self::new(0, 4, 9, 1);
}

impl fmt::Display for TorVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}.{}", self.major, self.minor, self.micro, self.patch)
    }
}

/// Tor consensus router flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct RouterFlags(pub u16);

impl RouterFlags {
    pub const AUTHORITY: Self = Self(1 << 0);
    pub const BAD_EXIT: Self = Self(1 << 1);
    pub const EXIT: Self = Self(1 << 2);
    pub const FAST: Self = Self(1 << 3);
    pub const GUARD: Self = Self(1 << 4);
    pub const HS_DIR: Self = Self(1 << 5);
    pub const STABLE: Self = Self(1 << 6);
    pub const V2_DIR: Self = Self(1 << 7);
    pub const BRIDGE: Self = Self(1 << 8);
    pub const RELAY: Self = Self(1 << 9);
    pub const MIDDLE_ONLY: Self = Self(1 << 10);
    pub const CONFLUX: Self = Self(1 << 11);

    #[inline]
    pub fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[inline]
    pub fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }

}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouterInfo {
    pub fingerprint: String,
    pub nickname: String,
    pub ipv4: Option<IpAddr>,
    pub or_port_v4: u16,
    pub ipv6: Option<IpAddr>,
    pub or_port_v6: u16,
    pub dir_port: u16,
    pub flags: RouterFlags,
    pub version: String,
    pub bandwidth_kb: u64,
    pub country_code: String,
    pub ping_ms: Option<u32>,
    pub port_alive: Option<bool>,
    pub transport: String,
    pub is_bridge: bool,
    pub bridge_line: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CircuitStatus {
    Launched,
    Built,
    GuardWait,
    Extended,
    Failed,
    Closed,
    Unknown,
}

impl CircuitStatus {
    pub fn from_tor_str(s: &str) -> Self {
        match s {
            "LAUNCHED" => Self::Launched,
            "BUILT" => Self::Built,
            "GUARD_WAIT" => Self::GuardWait,
            "EXTENDED" => Self::Extended,
            "FAILED" => Self::Failed,
            "CLOSED" => Self::Closed,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CircuitHop {
    pub fingerprint: String,
    pub nickname: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CircuitInfo {
    pub id: String,
    pub status: CircuitStatus,
    pub purpose: String,
    pub hops: Vec<CircuitHop>,
    pub build_flags: Vec<String>,
    pub bytes_read: u64,
    pub bytes_written: u64,
    #[serde(default)]
    pub circ_bw_read: u64,
    #[serde(default)]
    pub circ_bw_written: u64,
    #[serde(default)]
    pub delivered_read: u64,
    #[serde(default)]
    pub delivered_written: u64,
    pub created_at: String,
    /// SOCKS user name of the streams this circuit was built for (stream isolation;
    /// Tor Browser uses the site's first-party domain).
    #[serde(default)]
    pub socks_username: String,
    /// Failure/close reason reported by Tor (`REASON=...`).
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamInfo {
    pub id: String,
    pub circuit_id: String,
    pub status: String,
    pub target: String,
    pub purpose: String,
    pub source_addr: String,
    pub protocol: String,
    pub bytes_read: u64,
    pub bytes_written: u64,
    #[serde(default)]
    pub socks_username: String,
    /// Failure/close reason reported by Tor (`REASON=...`).
    #[serde(default)]
    pub reason: String,
    /// Reason given by the exit (`REMOTE_REASON=...`, with `REASON=END`).
    #[serde(default)]
    pub remote_reason: String,
    /// Full path of the program at the application end (new streams only; empty
    /// when unknown). Kept in memory only.
    #[serde(default, skip_serializing)]
    pub source_app: String,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct TrafficSample {
    pub timestamp_sec: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    /// Of `rx_bytes` / `tx_bytes`: application data (what circuits delivered to or took
    /// from programs); the rest is protocol overhead and other traffic.
    #[serde(default)]
    pub app_rx: u64,
    #[serde(default)]
    pub app_tx: u64,
    /// Connections (streams) open in that second.
    #[serde(default)]
    pub streams: u32,
}

/// Something that happened, marked on the traffic chart at its time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChartEventKind {
    /// A circuit started carrying connections.
    NewCircuit,
    /// The exit carrying the most connections changed.
    ExitChanged,
    /// New circuits were requested (NEWNYM).
    NewNym,
    Dormant,
    Wake,
    NetworkDown,
    NetworkUp,
    /// An entry guard changed state.
    Guard,
}

impl ChartEventKind {
    /// Bit in the chart's event filter (dormant / wake and down / up share one).
    pub fn filter_bit(self) -> u8 {
        match self {
            Self::NewCircuit => 1,
            Self::ExitChanged => 2,
            Self::NewNym => 4,
            Self::Dormant | Self::Wake => 8,
            Self::NetworkDown | Self::NetworkUp => 16,
            Self::Guard => 32,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ChartEvent {
    pub timestamp_sec: u64,
    pub kind: ChartEventKind,
    pub detail: String,
}

#[derive(Debug, Clone, Default)]
pub struct TrafficHistory {
    pub samples: VecDeque<TrafficSample>,
    pub session_rx: u64,
    pub session_tx: u64,
    pub max_rx_speed: u64,
    pub max_tx_speed: u64,
    pub current_rx_speed: u64,
    pub current_tx_speed: u64,
    pub circ_cell_read: u64,
    pub circ_cell_written: u64,
    pub circ_delivered_read: u64,
    pub circ_delivered_written: u64,
    /// Application data reported by circuits, not yet counted in a sample.
    pub pending_app_rx: u64,
    pub pending_app_tx: u64,
    /// Connections open now (stored with the next sample).
    pub streams_now: u32,
    /// Events marked on the chart, oldest first.
    pub events: VecDeque<ChartEvent>,
}

impl TrafficHistory {
    /// Notes an event for the chart at the current time.
    pub fn push_event(&mut self, kind: ChartEventKind, detail: impl Into<String>) {
        self.events.push_back(ChartEvent { timestamp_sec: crate::clock::unix_now_u64(), kind, detail: detail.into() });
        self.prune_events();
    }

    /// Removes and wipes `NewCircuit` and `ExitChanged` chart events while keeping system events.
    pub fn clear_browsing_events(&mut self) {
        use zeroize::Zeroize;
        let mut kept = VecDeque::with_capacity(self.events.len());
        while let Some(mut ev) = self.events.pop_front() {
            if matches!(ev.kind, ChartEventKind::NewCircuit | ChartEventKind::ExitChanged) {
                ev.detail.zeroize();
            } else {
                kept.push_back(ev);
            }
        }
        self.events = kept;
        if self.events.is_empty() {
            self.events.shrink_to_fit();
        }
    }

    /// Drops events older than the oldest sample (and keeps the list bounded).
    fn prune_events(&mut self) {
        let oldest = self.samples.front().map(|s| s.timestamp_sec);
        while let Some(e) = self.events.front() {
            let too_old = oldest.is_some_and(|o| e.timestamp_sec + 1 < o);
            if too_old || self.events.len() > 4000 {
                self.events.pop_front();
            } else {
                break;
            }
        }
    }

    pub fn push_circ_bw(
        &mut self,
        read: u64,
        written: u64,
        delivered_read: u64,
        delivered_written: u64,
    ) {
        self.circ_cell_read = self.circ_cell_read.saturating_add(read);
        self.circ_cell_written = self.circ_cell_written.saturating_add(written);
        self.circ_delivered_read = self.circ_delivered_read.saturating_add(delivered_read);
        self.circ_delivered_written = self.circ_delivered_written.saturating_add(delivered_written);
        self.pending_app_rx = self.pending_app_rx.saturating_add(delivered_read);
        self.pending_app_tx = self.pending_app_tx.saturating_add(delivered_written);
    }

    pub fn push_bw(&mut self, timestamp_sec: u64, rx_bytes: u64, tx_bytes: u64) {
        self.session_rx = self.session_rx.saturating_add(rx_bytes);
        self.session_tx = self.session_tx.saturating_add(tx_bytes);
        self.current_rx_speed = rx_bytes;
        self.current_tx_speed = tx_bytes;
        if rx_bytes > self.max_rx_speed {
            self.max_rx_speed = rx_bytes;
        }
        if tx_bytes > self.max_tx_speed {
            self.max_tx_speed = tx_bytes;
        }
        if self.samples.len() >= MAX_SPEED_DATA_LENGTH {
            self.samples.pop_front();
        }
        // Circuit and total counts come in separate events that do not line up exactly:
        // a second never shows more application data than traffic, and what is left
        // counts in the next second (at most one second's worth is carried over).
        // Never before the previous sample (seconds stay in order).
        let timestamp_sec = self.samples.back().map_or(timestamp_sec, |s| timestamp_sec.max(s.timestamp_sec + 1));
        let app_rx = self.pending_app_rx.min(rx_bytes);
        let app_tx = self.pending_app_tx.min(tx_bytes);
        self.pending_app_rx = (self.pending_app_rx - app_rx).min(rx_bytes);
        self.pending_app_tx = (self.pending_app_tx - app_tx).min(tx_bytes);
        self.samples.push_back(TrafficSample {
            timestamp_sec,
            rx_bytes,
            tx_bytes,
            app_rx,
            app_tx,
            streams: self.streams_now,
        });
        self.prune_events();
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum TorProcessState {
    #[default]
    Stopped,
    Starting,
    Bootstrapping { percent: u8, summary: String },
    Running,
    Error(String),
}

#[cfg(test)]
mod traffic_tests {
    use super::*;

    #[test]
    fn application_data_never_exceeds_the_traffic_of_a_second() {
        let mut h = TrafficHistory::default();
        h.push_circ_bw(0, 0, 900, 50);
        h.push_bw(1, 600, 100);
        let s = h.samples[0];
        assert_eq!((s.app_rx, s.app_tx), (600, 50));
        // The rest counts in the next second.
        h.push_bw(2, 1000, 100);
        assert_eq!(h.samples[1].app_rx, 300);
        // Nothing left over.
        h.push_bw(3, 1000, 100);
        assert_eq!(h.samples[2].app_rx, 0);
    }

    #[test]
    fn clear_browsing_events_removes_only_circuit_and_exit_markers() {
        let mut h = TrafficHistory::default();
        h.push_event(ChartEventKind::Guard, "UP");
        h.push_event(ChartEventKind::NewCircuit, "#3 · 192.42.116.60 · do***.org:443");
        h.push_event(ChartEventKind::ExitChanged, "DE -> NL");
        h.push_event(ChartEventKind::NewNym, "manual");
        h.push_event(ChartEventKind::NetworkUp, "");

        h.clear_browsing_events();
        let kinds: Vec<ChartEventKind> = h.events.iter().map(|e| e.kind).collect();
        assert_eq!(
            kinds,
            vec![ChartEventKind::Guard, ChartEventKind::NewNym, ChartEventKind::NetworkUp]
        );
    }
}

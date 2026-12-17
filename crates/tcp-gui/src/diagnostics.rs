//! Passive connection telemetry, anomaly banner detection, optional automatic closing
//! of failing circuits, and the diagnostics wizard (test circuits via `EXTENDCIRCUIT 0`
//! and one request each to www.torproject.org's official .onion and, for comparison,
//! to the same site through an exit relay).

use crate::i18n::Texts;
use crate::theme_win11::FluentPalette;
use crate::views::monitor::{active_circuit_ids, circuit_is_browsing, NodeMeasureActions};
use crate::widgets::{fluent_button, fluent_card, fluent_card_divider, fluent_content_dialog};
use eframe::egui::{self, Color32, Id, RichText, Ui};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc as std_mpsc, Arc};
use std::time::{Duration, Instant};
use tcp_core::metrics::TtfbResult;
use tcp_core::models::{CircuitInfo, CircuitStatus, StreamInfo};
use tcp_core::tools::GuardResetKind;
use tokio::sync::mpsc as tokio_mpsc;

const BUILD_SAMPLE_MAX: usize = 60;
const BUILD_WINDOW: Duration = Duration::from_secs(300);
const DNS_FAIL_WINDOW: Duration = Duration::from_secs(120);
const STREAM_FAIL_WINDOW: Duration = Duration::from_secs(120);
const GUARD_DOWN_WINDOW: Duration = Duration::from_secs(300);
const STRATEGY_FRESH_WINDOW: Duration = Duration::from_secs(180);
const LIVENESS_RECOVERY_WINDOW: Duration = Duration::from_secs(90);
/// Pause between two automatic closings of failing circuits.
const AUTO_CLOSE_COOLDOWN: Duration = Duration::from_secs(120);
const DISMISS_SNOOZE: Duration = Duration::from_secs(900);
const GUARD_HINT_COOLDOWN: Duration = Duration::from_secs(12 * 3600);
const PROBE_TIMEOUT: Duration = Duration::from_secs(15);
const PROBE_COUNT: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AnomalyKind {
    StaleBuildTimeout,
    DnsResolveFailures,
    StalledCircuits,
    GuardOrBridgeUnhealthy,
    StrategyNeedsRefresh,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AnomalySeverity {
    Info,
    Warn,
    Error,
}

#[derive(Debug, Clone)]
pub struct AnomalyItem {
    pub kind: AnomalyKind,
    pub severity: AnomalySeverity,
    pub title: String,
    pub detail: String,
    pub primary_action_label: String,
    pub action: DiagAction,
}

#[derive(Debug, Clone)]
pub enum DiagAction {
    None,
    OpenWizard,
    Dismiss(AnomalyKind),
    StartProbe,
    CancelProbe,
    DropTimeouts,
    ClearDnsCache,
    CloseCircuits(Vec<String>),
    NewNym,
    DropGuards,
    OpenBridgesPage,
    ManualMaint(NodeMeasureActions),
}

#[derive(Debug, Clone)]
struct BuildSample {
    at: Instant,
    elapsed_ms: u64,
    ok: bool,
    reason: String,
    hops_reached: usize,
}

impl BuildSample {
    /// The circuit failed before its entry answered (Tor lists only the hops that were
    /// reached). Having no path to try, or being closed from here, is not the entry's fault.
    fn is_entry_failure(&self) -> bool {
        !self.ok && self.hops_reached == 0 && !matches!(self.reason.as_str(), "NOPATH" | "REQUESTED")
    }
}

/// Signs of a failing entry: guards reported down (last 5 minutes) and circuits that
/// failed before their first hop (last 2 minutes).
#[derive(Debug, Clone, Copy, Default)]
pub struct GuardIssues {
    pub downs: usize,
    pub entry_failures: usize,
}

impl GuardIssues {
    /// Either sign on its own has reached `limit`.
    pub fn reached(&self, limit: usize) -> bool {
        self.downs >= limit || self.entry_failures >= limit
    }

    pub fn total(&self) -> usize {
        self.downs + self.entry_failures
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WizardPhase {
    #[default]
    Idle,
    Probing,
    Done,
}

#[derive(Debug)]
pub struct CircuitProbe {
    pub index: usize,
    pub circ_id: Option<String>,
    pub started_at: Instant,
    pub hop1_ms: Option<u64>,
    pub hop2_ms: Option<u64>,
    pub hop3_ms: Option<u64>,
    pub total_ms: Option<u64>,
    pub failed_reason: Option<String>,
    pending_id_rx: Option<tokio_mpsc::Receiver<Result<String, String>>>,
}

impl CircuitProbe {
    fn new(index: usize, rx: tokio_mpsc::Receiver<Result<String, String>>, now: Instant) -> Self {
        Self {
            index,
            circ_id: None,
            started_at: now,
            hop1_ms: None,
            hop2_ms: None,
            hop3_ms: None,
            total_ms: None,
            failed_reason: None,
            pending_id_rx: Some(rx),
        }
    }

    pub fn is_finished(&self) -> bool {
        self.total_ms.is_some() || self.failed_reason.is_some()
    }
}

#[derive(Debug, Clone)]
pub struct OnionTtfbProbe {
    pub started_at: Instant,
    pub connect_ms: Option<u64>,
    pub ttfb_ms: Option<u64>,
    pub status_code: Option<u16>,
    pub error: Option<String>,
    pub finished: bool,
}

#[derive(Default)]
pub struct WizardState {
    pub phase: WizardPhase,
    pub probes: Vec<CircuitProbe>,
    pub before_ms: Option<u64>,
    pub last_ms: Option<u64>,
    pub onion_probe: Option<OnionTtfbProbe>,
    pub before_onion_ttfb_ms: Option<u64>,
    pub last_onion_ttfb_ms: Option<u64>,
    onion_rx: Option<std_mpsc::Receiver<Result<TtfbResult, String>>>,
    onion_cancel: Option<Arc<AtomicBool>>,
    /// The same site through an exit relay (`www.torproject.org`), for comparison.
    pub web_probe: Option<OnionTtfbProbe>,
    pub before_web_ttfb_ms: Option<u64>,
    pub last_web_ttfb_ms: Option<u64>,
    web_rx: Option<std_mpsc::Receiver<Result<TtfbResult, String>>>,
    web_cancel: Option<Arc<AtomicBool>>,
    /// This run includes the comparison through an exit relay.
    compare: bool,
    probe_run_seq: u64,
}

impl WizardState {
    /// Whether a test circuit or the onion site request of the latest run failed.
    pub fn has_failed_check(&self) -> bool {
        self.probes.iter().any(|p| p.failed_reason.is_some())
            || self.onion_probe.as_ref().is_some_and(|p| p.error.is_some())
            || self.web_probe.as_ref().is_some_and(|p| p.error.is_some())
    }

    /// Stops a site request still running and forgets it.
    fn stop_site_probes(&mut self) {
        for c in [self.onion_cancel.take(), self.web_cancel.take()].into_iter().flatten() {
            c.store(true, Ordering::Relaxed);
        }
        self.onion_rx = None;
        self.onion_probe = None;
        self.web_rx = None;
        self.web_probe = None;
    }
}

fn new_site_probe(now: Instant) -> OnionTtfbProbe {
    OnionTtfbProbe { started_at: now, connect_ms: None, ttfb_ms: None, status_code: None, error: None, finished: false }
}

/// Takes the answer of a site request when it has come: records it in `probe` and
/// returns the time to first byte (`None` when it failed). `None` while waiting.
fn poll_site_probe(
    rx: &mut Option<std_mpsc::Receiver<Result<TtfbResult, String>>>,
    cancel: &mut Option<Arc<AtomicBool>>,
    probe: &mut Option<OnionTtfbProbe>,
) -> Option<Option<u64>> {
    let answer = match rx.as_ref()?.try_recv() {
        Ok(r) => r,
        Err(std_mpsc::TryRecvError::Empty) => return None,
        Err(std_mpsc::TryRecvError::Disconnected) => Err("probe channel closed".to_string()),
    };
    *rx = None;
    *cancel = None;
    let op = probe.as_mut()?;
    op.finished = true;
    match answer {
        Ok(res) => {
            op.connect_ms = Some(res.connect_ms);
            op.ttfb_ms = Some(res.ttfb_ms);
            op.status_code = res.status_code;
            Some(Some(res.ttfb_ms))
        }
        Err(e) => {
            op.error = Some(e);
            Some(None)
        }
    }
}

pub type OnionProbeSpawn = (
    String,
    std_mpsc::Sender<Result<TtfbResult, String>>,
    Arc<AtomicBool>,
);

#[derive(Default)]
pub struct WizardPollCmd {
    pub spawn_probe_tx: Option<tokio_mpsc::Sender<Result<String, String>>>,
    pub close_circuits: Vec<String>,
    pub spawn_onion_probe: Option<OnionProbeSpawn>,
    /// The comparison request to the same site through an exit relay.
    pub spawn_web_probe: Option<OnionProbeSpawn>,
}

pub struct DiagnosticsEngine {
    pub learned_timeout_ms: Option<u64>,
    pub learned_close_ms: Option<u64>,
    pub timeout_rate: f64,
    pub last_liveness_up_at: Option<Instant>,
    in_flight_builds: HashMap<String, (Instant, usize)>,
    recent_builds: VecDeque<BuildSample>,
    recent_dns_fails: VecDeque<Instant>,
    recent_stream_fails: VecDeque<(Instant, String)>,
    recent_guard_downs: VecDeque<(Instant, String)>,
    strategy_changed_at: Option<Instant>,
    /// Circuits that existed when the node policy changed.
    strategy_old_circuits: HashSet<String>,
    dismissed: HashMap<AnomalyKind, Instant>,
    last_guard_hint_at: Option<Instant>,
    last_auto_close_at: Option<Instant>,
    pub thresholds: tcp_core::config::DiagnosticsThresholds,
    pub wizard_open: bool,
    pub wizard: WizardState,
}

impl Default for DiagnosticsEngine {
    fn default() -> Self {
        Self {
            learned_timeout_ms: None,
            learned_close_ms: None,
            timeout_rate: 0.0,
            last_liveness_up_at: None,
            in_flight_builds: HashMap::new(),
            recent_builds: VecDeque::new(),
            recent_dns_fails: VecDeque::new(),
            recent_stream_fails: VecDeque::new(),
            recent_guard_downs: VecDeque::new(),
            strategy_changed_at: None,
            strategy_old_circuits: HashSet::new(),
            dismissed: HashMap::new(),
            last_guard_hint_at: None,
            last_auto_close_at: None,
            thresholds: tcp_core::config::DiagnosticsThresholds::default(),
            wizard_open: false,
            wizard: WizardState::default(),
        }
    }
}

impl DiagnosticsEngine {
    /// Updates anomaly/speed thresholds from user settings, clamped to safe limits.
    pub fn set_thresholds(&mut self, thresholds: tcp_core::config::DiagnosticsThresholds) {
        self.thresholds = thresholds.sanitized();
    }
    /// Clears connection-scoped telemetry when Tor stops (wizard open flag kept).
    pub fn reset_on_tor_stop(&mut self) {
        self.learned_timeout_ms = None;
        self.learned_close_ms = None;
        self.timeout_rate = 0.0;
        self.last_liveness_up_at = None;
        self.in_flight_builds.clear();
        self.recent_builds.clear();
        self.recent_dns_fails.clear();
        self.recent_stream_fails.clear();
        self.recent_guard_downs.clear();
        self.forget_strategy_change();
        if let Some(cancel) = self.wizard.onion_cancel.take() {
            cancel.store(true, Ordering::Relaxed);
        }
        self.wizard.onion_rx = None;
        self.wizard.onion_probe = None;
        self.wizard.before_onion_ttfb_ms = None;
        self.wizard.last_onion_ttfb_ms = None;
        self.wizard.phase = WizardPhase::Idle;
        self.wizard.probes.clear();
        self.wizard.before_ms = None;
        self.wizard.last_ms = None;
    }

    pub fn on_build_timeout(&mut self, _kind: &str, timeout_ms: u64, close_ms: u64, timeout_rate: f64) {
        if timeout_ms > 0 {
            self.learned_timeout_ms = Some(timeout_ms);
        }
        if close_ms > 0 {
            self.learned_close_ms = Some(close_ms);
        }
        self.timeout_rate = timeout_rate;
    }

    pub fn on_liveness(&mut self, up: bool) {
        self.on_liveness_at(up, Instant::now());
    }

    fn on_liveness_at(&mut self, up: bool, now: Instant) {
        if up {
            self.last_liveness_up_at = Some(now);
            // What failed while the network was down says nothing about the connection now.
            self.recent_builds.retain(|b| b.ok);
            self.recent_dns_fails.clear();
            self.recent_stream_fails.clear();
            self.recent_guard_downs.clear();
        }
    }

    pub fn on_guard(&mut self, relay: &str, status: &str) {
        self.on_guard_at(relay, status, Instant::now());
    }

    fn on_guard_at(&mut self, relay: &str, status: &str, now: Instant) {
        let up = status.to_ascii_uppercase();
        if matches!(up.as_str(), "DOWN" | "BAD") {
            self.recent_guard_downs.push_back((now, relay.to_string()));
        } else if matches!(up.as_str(), "UP" | "GOOD") {
            self.recent_guard_downs.retain(|(_, r)| r != relay);
        }
        self.prune(now);
    }

    /// Processes a `CIRC` event. Returns `Some(circ_id)` when an isolated wizard probe
    /// finishes building and should be closed immediately via `CLOSECIRCUIT`.
    pub fn on_circuit(&mut self, c: &CircuitInfo) -> Option<String> {
        self.on_circuit_at(c, Instant::now())
    }

    fn on_circuit_at(&mut self, c: &CircuitInfo, now: Instant) -> Option<String> {
        self.prune(now);
        let hops = c.hops.len();
        let mut close_probe_id = None;
        // The wizard's test circuits are measured on their own, not as ordinary builds.
        let is_probe = self.wizard.probes.iter().any(|p| p.circ_id.as_deref() == Some(c.id.as_str()));

        match c.status {
            CircuitStatus::Launched | CircuitStatus::GuardWait | CircuitStatus::Extended => {
                let entry = self
                    .in_flight_builds
                    .entry(c.id.clone())
                    .or_insert((now, hops));
                if hops > entry.1 {
                    entry.1 = hops;
                }
                if let Some(probe) = self
                    .wizard
                    .probes
                    .iter_mut()
                    .find(|p| p.circ_id.as_deref() == Some(c.id.as_str()) && !p.is_finished())
                {
                    let elapsed = now.saturating_duration_since(probe.started_at).as_millis() as u64;
                    if hops >= 1 && probe.hop1_ms.is_none() {
                        probe.hop1_ms = Some(elapsed);
                    }
                    if hops >= 2 && probe.hop2_ms.is_none() {
                        probe.hop2_ms = Some(elapsed);
                    }
                    if hops >= 3 && probe.hop3_ms.is_none() {
                        probe.hop3_ms = Some(elapsed);
                    }
                }
            }
            CircuitStatus::Built => {
                if let Some((started, max_hops)) = self.in_flight_builds.remove(&c.id).filter(|_| !is_probe) {
                    let elapsed = now.saturating_duration_since(started).as_millis() as u64;
                    self.push_build_sample(BuildSample {
                        at: now,
                        elapsed_ms: elapsed,
                        ok: true,
                        reason: String::new(),
                        hops_reached: hops.max(max_hops),
                    });
                }
                if let Some(probe) = self
                    .wizard
                    .probes
                    .iter_mut()
                    .find(|p| p.circ_id.as_deref() == Some(c.id.as_str()) && !p.is_finished())
                {
                    let elapsed = now.saturating_duration_since(probe.started_at).as_millis() as u64;
                    if hops >= 1 && probe.hop1_ms.is_none() {
                        probe.hop1_ms = Some(elapsed);
                    }
                    if hops >= 2 && probe.hop2_ms.is_none() {
                        probe.hop2_ms = Some(elapsed);
                    }
                    if hops >= 3 && probe.hop3_ms.is_none() {
                        probe.hop3_ms = Some(elapsed);
                    }
                    probe.total_ms = Some(elapsed);
                    close_probe_id = Some(c.id.clone());
                }
            }
            CircuitStatus::Failed | CircuitStatus::Closed => {
                let prev = self.in_flight_builds.remove(&c.id);
                let hops_reached = hops.max(prev.map_or(0, |(_, h)| h));
                // Launched before the network came back: the outage is the likely cause.
                let from_outage = prev
                    .zip(self.last_liveness_up_at)
                    .is_some_and(|((started, _), up_at)| started < up_at);
                if c.status == CircuitStatus::Failed && !from_outage && !is_probe {
                    let elapsed = prev
                        .map(|(started, _)| now.saturating_duration_since(started).as_millis() as u64)
                        .unwrap_or(0);
                    self.push_build_sample(BuildSample {
                        at: now,
                        elapsed_ms: elapsed,
                        ok: false,
                        reason: c.reason.clone(),
                        hops_reached,
                    });
                }
                if let Some(probe) = self
                    .wizard
                    .probes
                    .iter_mut()
                    .find(|p| p.circ_id.as_deref() == Some(c.id.as_str()) && !p.is_finished())
                {
                    probe.failed_reason = Some(if !c.reason.is_empty() {
                        c.reason.clone()
                    } else if c.status == CircuitStatus::Closed {
                        "CLOSED".to_string()
                    } else {
                        "FAILED".to_string()
                    });
                }
            }
            CircuitStatus::Unknown => {}
        }

        close_probe_id
    }

    pub fn on_stream(&mut self, s: &StreamInfo) {
        self.on_stream_at(s, Instant::now());
    }

    fn on_stream_at(&mut self, s: &StreamInfo, now: Instant) {
        self.prune(now);
        let failed = s.status == "FAILED";
        // The exit could not resolve the name (`END` + remote reason), or Tor itself. Onion
        // services that cannot be reached also end in RESOLVEFAILED, without any DNS.
        let host = s.target.rsplit_once(':').map_or(s.target.as_str(), |(h, _)| h);
        let resolve_failed = s.reason == "RESOLVEFAILED" || s.remote_reason == "RESOLVEFAILED";
        if failed && resolve_failed && !host.to_ascii_lowercase().ends_with(".onion") {
            self.recent_dns_fails.push_back(now);
        }
        // Nothing came back through the circuit: Tor detaches the stream (or gives up) with
        // its own TIMEOUT. Reasons sent by the exit prove that the circuit works.
        if (failed || s.status == "DETACHED")
            && s.reason == "TIMEOUT"
            && !s.circuit_id.is_empty()
            && s.circuit_id != "0"
        {
            self.recent_stream_fails.push_back((now, s.circuit_id.clone()));
        }
    }

    /// The node policy changed; `circuits` are the ones built under the old policy.
    pub fn note_strategy_changed(&mut self, circuits: &HashMap<String, CircuitInfo>) {
        self.strategy_changed_at = Some(Instant::now());
        self.strategy_old_circuits = circuits.keys().cloned().collect();
        self.dismissed.remove(&AnomalyKind::StrategyNeedsRefresh);
    }

    fn forget_strategy_change(&mut self) {
        self.strategy_changed_at = None;
        self.strategy_old_circuits.clear();
    }

    pub fn dismiss(&mut self, kind: AnomalyKind) {
        self.dismissed.insert(kind, Instant::now());
        if kind == AnomalyKind::GuardOrBridgeUnhealthy {
            self.last_guard_hint_at = Some(Instant::now());
        }
    }

    pub fn clear_after_action(&mut self, action: &DiagAction) {
        match action {
            DiagAction::DropTimeouts => {
                self.dismissed.remove(&AnomalyKind::StaleBuildTimeout);
                self.recent_builds.retain(|b| b.ok || b.reason != "TIMEOUT");
                self.learned_timeout_ms = None;
            }
            DiagAction::ClearDnsCache => {
                self.dismissed.remove(&AnomalyKind::DnsResolveFailures);
                self.recent_dns_fails.clear();
            }
            DiagAction::CloseCircuits(ids) => {
                let set: HashSet<&str> = ids.iter().map(String::as_str).collect();
                self.recent_stream_fails.retain(|(_, cid)| !set.contains(cid.as_str()));
                self.dismissed.remove(&AnomalyKind::StalledCircuits);
                self.dismissed.remove(&AnomalyKind::StrategyNeedsRefresh);
                self.forget_strategy_change();
            }
            DiagAction::NewNym => {
                self.recent_stream_fails.clear();
                self.recent_dns_fails.clear();
                self.dismissed.remove(&AnomalyKind::StalledCircuits);
                self.dismissed.remove(&AnomalyKind::StrategyNeedsRefresh);
                self.forget_strategy_change();
            }
            DiagAction::DropGuards => {
                self.recent_guard_downs.clear();
                self.recent_builds.clear();
                self.dismissed.remove(&AnomalyKind::GuardOrBridgeUnhealthy);
                self.last_guard_hint_at = Some(Instant::now());
            }
            DiagAction::ManualMaint(m) => {
                if m.clear_dns {
                    self.recent_dns_fails.clear();
                    self.dismissed.remove(&AnomalyKind::DnsResolveFailures);
                }
                if m.drop_timeouts {
                    self.recent_builds.retain(|b| b.ok || b.reason != "TIMEOUT");
                    self.learned_timeout_ms = None;
                    self.dismissed.remove(&AnomalyKind::StaleBuildTimeout);
                }
                if m.drop_guards || m.reset_guards_kind.is_some() {
                    self.recent_guard_downs.clear();
                    self.dismissed.remove(&AnomalyKind::GuardOrBridgeUnhealthy);
                    self.last_guard_hint_at = Some(Instant::now());
                }
            }
            DiagAction::None
            | DiagAction::OpenWizard
            | DiagAction::Dismiss(_)
            | DiagAction::StartProbe
            | DiagAction::CancelProbe
            | DiagAction::OpenBridgesPage => {}
        }
    }

    /// Starts a speed test; `compare` adds the request to the same site through an
    /// exit relay (a setting, off by default).
    pub fn start_wizard_probe(&mut self, compare: bool) {
        if self.wizard.phase == WizardPhase::Probing {
            return;
        }
        self.wizard.compare = compare;
        if !compare {
            self.wizard.last_web_ttfb_ms = None;
            self.wizard.before_web_ttfb_ms = None;
        }
        if let Some(prev) = self.wizard.last_ms.take() {
            self.wizard.before_ms = Some(prev);
        }
        if let Some(prev) = self.wizard.last_onion_ttfb_ms.take() {
            self.wizard.before_onion_ttfb_ms = Some(prev);
        }
        if let Some(prev) = self.wizard.last_web_ttfb_ms.take() {
            self.wizard.before_web_ttfb_ms = Some(prev);
        }
        self.wizard.stop_site_probes();
        self.wizard.probes.clear();
        self.wizard.probe_run_seq = self.wizard.probe_run_seq.wrapping_add(1);
        self.wizard.phase = WizardPhase::Probing;
    }

    pub fn cancel_wizard_probe(&mut self) -> Vec<String> {
        let mut to_close = Vec::new();
        for p in &self.wizard.probes {
            if !p.is_finished() {
                if let Some(id) = &p.circ_id {
                    to_close.push(id.clone());
                }
            }
        }
        self.wizard.stop_site_probes();
        if self.wizard.last_web_ttfb_ms.is_none() && self.wizard.before_web_ttfb_ms.is_some() {
            self.wizard.last_web_ttfb_ms = self.wizard.before_web_ttfb_ms.take();
        }
        if self.wizard.last_ms.is_none() && self.wizard.before_ms.is_some() {
            self.wizard.last_ms = self.wizard.before_ms.take();
        }
        if self.wizard.last_onion_ttfb_ms.is_none() && self.wizard.before_onion_ttfb_ms.is_some() {
            self.wizard.last_onion_ttfb_ms = self.wizard.before_onion_ttfb_ms.take();
        }
        self.wizard.phase =
            if self.wizard.last_ms.is_some() || self.wizard.last_onion_ttfb_ms.is_some() {
                WizardPhase::Done
            } else {
                WizardPhase::Idle
            };
        self.wizard.probes.clear();
        to_close
    }

    pub fn poll_wizard_probes(&mut self, tor_running: bool) -> WizardPollCmd {
        self.poll_wizard_probes_at(tor_running, Instant::now())
    }

    fn poll_wizard_probes_at(&mut self, tor_running: bool, now: Instant) -> WizardPollCmd {
        let mut out = WizardPollCmd::default();
        if self.wizard.phase != WizardPhase::Probing {
            return out;
        }
        if !tor_running {
            out.close_circuits = self.cancel_wizard_probe();
            return out;
        }

        // Drain any newly created circuit IDs and check timeouts.
        for probe in &mut self.wizard.probes {
            if probe.circ_id.is_none() {
                if let Some(rx) = &mut probe.pending_id_rx {
                    match rx.try_recv() {
                        Ok(Ok(id)) => {
                            probe.circ_id = Some(id);
                            probe.pending_id_rx = None;
                        }
                        Ok(Err(e)) => {
                            probe.failed_reason = Some(e);
                            probe.pending_id_rx = None;
                        }
                        Err(tokio_mpsc::error::TryRecvError::Disconnected) => {
                            probe.failed_reason = Some("ControlPort closed".to_string());
                            probe.pending_id_rx = None;
                        }
                        Err(tokio_mpsc::error::TryRecvError::Empty) => {}
                    }
                }
            }
            if !probe.is_finished() && now.saturating_duration_since(probe.started_at) >= PROBE_TIMEOUT {
                probe.failed_reason = Some("TIMEOUT".to_string());
                if let Some(id) = &probe.circ_id {
                    out.close_circuits.push(id.clone());
                }
            }
        }

        let current_done = self.wizard.probes.last().is_none_or(CircuitProbe::is_finished);
        if current_done {
            if self.wizard.probes.len() < PROBE_COUNT {
                let (tx, rx) = tokio_mpsc::channel(1);
                let idx = self.wizard.probes.len() + 1;
                self.wizard.probes.push(CircuitProbe::new(idx, rx, now));
                out.spawn_probe_tx = Some(tx);
            } else {
                if self.wizard.last_ms.is_none() {
                    let totals: Vec<u64> = self
                        .wizard
                        .probes
                        .iter()
                        .filter_map(|p| p.total_ms)
                        .collect();
                    if !totals.is_empty() {
                        let sum: u64 = totals.iter().sum();
                        self.wizard.last_ms = Some(sum / totals.len() as u64);
                    }
                }
                if self.wizard.onion_probe.is_none() {
                    // The official .onion and, for comparison, the same site through
                    // an exit relay; each on its own isolated circuit.
                    let spawn = |suffix: &str| {
                        let (tx, rx) = std_mpsc::channel();
                        let cancel = Arc::new(AtomicBool::new(false));
                        let iso_user = format!("tcp-diag-{}{suffix}", self.wizard.probe_run_seq);
                        (rx, cancel.clone(), (iso_user, tx, cancel))
                    };
                    let (rx, cancel, cmd) = spawn("");
                    self.wizard.onion_probe = Some(new_site_probe(now));
                    self.wizard.onion_rx = Some(rx);
                    self.wizard.onion_cancel = Some(cancel);
                    out.spawn_onion_probe = Some(cmd);
                    if self.wizard.compare {
                        let (rx, cancel, cmd) = spawn("-web");
                        self.wizard.web_probe = Some(new_site_probe(now));
                        self.wizard.web_rx = Some(rx);
                        self.wizard.web_cancel = Some(cancel);
                        out.spawn_web_probe = Some(cmd);
                    }
                } else {
                    let w = &mut self.wizard;
                    if let Some(ttfb) = poll_site_probe(&mut w.onion_rx, &mut w.onion_cancel, &mut w.onion_probe) {
                        if ttfb.is_some() {
                            w.last_onion_ttfb_ms = ttfb;
                        }
                    }
                    if let Some(ttfb) = poll_site_probe(&mut w.web_rx, &mut w.web_cancel, &mut w.web_probe) {
                        if ttfb.is_some() {
                            w.last_web_ttfb_ms = ttfb;
                        }
                    }
                    let finished = |p: &Option<OnionTtfbProbe>| p.as_ref().is_none_or(|p| p.finished);
                    if finished(&w.onion_probe) && finished(&w.web_probe) {
                        w.phase = WizardPhase::Done;
                    }
                }
            }
        }

        out
    }

    pub fn recent_median_build_ms(&self) -> Option<u64> {
        let mut ok: Vec<u64> = self
            .recent_builds
            .iter()
            .filter(|b| b.ok && b.elapsed_ms > 0)
            .map(|b| b.elapsed_ms)
            .collect();
        if ok.is_empty() {
            return None;
        }
        ok.sort_unstable();
        Some(ok[ok.len() / 2])
    }

    pub fn guard_issues_at(&self, now: Instant) -> GuardIssues {
        GuardIssues {
            downs: self
                .recent_guard_downs
                .iter()
                .filter(|(t, _)| now.saturating_duration_since(*t) <= GUARD_DOWN_WINDOW)
                .count(),
            entry_failures: self
                .recent_builds
                .iter()
                .filter(|b| b.is_entry_failure() && now.saturating_duration_since(b.at) <= DNS_FAIL_WINDOW)
                .count(),
        }
    }

    pub fn recent_dns_fail_count(&self) -> usize {
        self.recent_dns_fails.len()
    }

    pub fn evaluate_anomalies(
        &self,
        tor_running: bool,
        network_up: Option<bool>,
        use_bridges: bool,
        circuits: &HashMap<String, CircuitInfo>,
        _streams: &HashMap<String, StreamInfo>,
    ) -> Vec<AnomalyItem> {
        self.evaluate_anomalies_at(tor_running, network_up, use_bridges, circuits, Instant::now())
    }

    fn evaluate_anomalies_at(
        &self,
        tor_running: bool,
        network_up: Option<bool>,
        use_bridges: bool,
        circuits: &HashMap<String, CircuitInfo>,
        now: Instant,
    ) -> Vec<AnomalyItem> {
        if !tor_running || network_up == Some(false) {
            return Vec::new();
        }
        let snoozed = |kind: AnomalyKind| {
            self.dismissed
                .get(&kind)
                .is_some_and(|t| now.saturating_duration_since(*t) < DISMISS_SNOOZE)
        };

        let mut out = Vec::new();
        let th = self.thresholds.sanitized();

        // 1. Stale BuildTimeout (network switch / sleep-wake recovery or elevated CBT)
        let builds_2m = self.recent_builds.iter().filter(|b| now.saturating_duration_since(b.at) <= DNS_FAIL_WINDOW);
        let finished_2m = builds_2m.clone().count();
        let recent_timeouts_2m = builds_2m.filter(|b| !b.ok && b.reason.eq_ignore_ascii_case("TIMEOUT")).count();
        // Tor sets its timeout so that about one build in five times out: on their own,
        // timeouts point to a problem once they are most of the builds.
        let timeouts_dominate = recent_timeouts_2m * 2 >= finished_2m;
        let learned = self.learned_timeout_ms.unwrap_or(0);
        let post_recovery = self
            .last_liveness_up_at
            .is_some_and(|t| now.saturating_duration_since(t) <= LIVENESS_RECOVERY_WINDOW);
        if !snoozed(AnomalyKind::StaleBuildTimeout)
            && ((learned >= th.cbt_warn_ms
                && recent_timeouts_2m >= th.build_timeout_fails_with_cbt)
                || (recent_timeouts_2m >= th.build_timeout_fails_burst && timeouts_dominate)
                || (post_recovery && learned >= th.cbt_recovery_warn_ms))
        {
            out.push(AnomalyItem {
                kind: AnomalyKind::StaleBuildTimeout,
                severity: AnomalySeverity::Warn,
                title: crate::i18n::tr("diag.anom.timeout.title").to_string(),
                detail: crate::trf!(
                    "diag.anom.timeout.detail",
                    cbt_ms = learned,
                    fails = recent_timeouts_2m
                ),
                primary_action_label: crate::i18n::tr("diag.act.drop_timeouts").to_string(),
                action: DiagAction::DropTimeouts,
            });
        }

        // 2. Repeated DNS resolution failures
        let dns_fails = self
            .recent_dns_fails
            .iter()
            .filter(|t| now.saturating_duration_since(**t) <= DNS_FAIL_WINDOW)
            .count();
        if !snoozed(AnomalyKind::DnsResolveFailures) && dns_fails >= th.dns_fail_count {
            out.push(AnomalyItem {
                kind: AnomalyKind::DnsResolveFailures,
                severity: AnomalySeverity::Warn,
                title: crate::i18n::tr("diag.anom.dns.title").to_string(),
                detail: crate::trf!("diag.anom.dns.detail", count = dns_fails),
                primary_action_label: crate::i18n::tr("diag.act.clear_dns").to_string(),
                action: DiagAction::ClearDnsCache,
            });
        }

        // 3. Browsing circuits that repeatedly gave no answer
        let stalled_ids = self.stalled_circuit_ids_at(circuits, now);
        if !snoozed(AnomalyKind::StalledCircuits) && !stalled_ids.is_empty() {
            out.push(AnomalyItem {
                kind: AnomalyKind::StalledCircuits,
                severity: AnomalySeverity::Warn,
                title: crate::i18n::tr("diag.anom.stalled.title").to_string(),
                detail: crate::trf!("diag.anom.stalled.detail", count = stalled_ids.len()),
                primary_action_label: crate::i18n::tr("diag.act.close_stalled").to_string(),
                action: DiagAction::CloseCircuits(stalled_ids),
            });
        }

        // 4. Entry guard or bridge unhealthy (with 12h cooldown)
        let guard = self.guard_issues_at(now);
        let (guard_downs_5m, entry_fails_2m) = (guard.downs, guard.entry_failures);
        let guard_cooled = self
            .last_guard_hint_at
            .is_some_and(|t| now.saturating_duration_since(t) < GUARD_HINT_COOLDOWN);
        if !snoozed(AnomalyKind::GuardOrBridgeUnhealthy)
            && !guard_cooled
            && guard.reached(th.guard_issue_count)
        {
            let (title, detail, label, action) = if use_bridges {
                (
                    crate::i18n::tr("diag.anom.bridge.title").to_string(),
                    crate::trf!(
                        "diag.anom.bridge.detail",
                        downs = guard_downs_5m,
                        fails = entry_fails_2m
                    ),
                    crate::i18n::tr("diag.act.open_bridges").to_string(),
                    DiagAction::OpenBridgesPage,
                )
            } else {
                (
                    crate::i18n::tr("diag.anom.guard.title").to_string(),
                    crate::trf!(
                        "diag.anom.guard.detail",
                        downs = guard_downs_5m,
                        fails = entry_fails_2m
                    ),
                    crate::i18n::tr("diag.act.open_wizard_guard").to_string(),
                    DiagAction::OpenWizard,
                )
            };
            out.push(AnomalyItem {
                kind: AnomalyKind::GuardOrBridgeUnhealthy,
                severity: AnomalySeverity::Error,
                title,
                detail,
                primary_action_label: label,
                action,
            });
        }

        // 5. Recent strategy change while circuits built before it still linger
        if !snoozed(AnomalyKind::StrategyNeedsRefresh) {
            if let Some(changed) = self.strategy_changed_at {
                if now.saturating_duration_since(changed) <= STRATEGY_FRESH_WINDOW {
                    let old_exit_ids: Vec<String> = circuits
                        .values()
                        .filter(|c| {
                            c.status == CircuitStatus::Built
                                && circuit_is_browsing(c)
                                && self.strategy_old_circuits.contains(&c.id)
                        })
                        .map(|c| c.id.clone())
                        .collect();
                    if !old_exit_ids.is_empty() {
                        out.push(AnomalyItem {
                            kind: AnomalyKind::StrategyNeedsRefresh,
                            severity: AnomalySeverity::Info,
                            title: crate::i18n::tr("diag.anom.strategy.title").to_string(),
                            detail: crate::trf!("diag.anom.strategy.detail", count = old_exit_ids.len()),
                            primary_action_label: crate::i18n::tr("diag.act.close_old_exits").to_string(),
                            action: DiagAction::CloseCircuits(old_exit_ids),
                        });
                    }
                }
            }
        }

        out.sort_by_key(|a| std::cmp::Reverse(a.severity));
        out
    }

    /// Failing circuits to close automatically (opt-in, `auto_heal_low_risk`): only those
    /// without a single open connection. Resetting timeouts, the DNS cache, the identity or
    /// the guards is never done automatically.
    pub fn poll_auto_heal(
        &mut self,
        enabled: bool,
        tor_running: bool,
        network_up: Option<bool>,
        circuits: &HashMap<String, CircuitInfo>,
        streams: &HashMap<String, StreamInfo>,
    ) -> Vec<String> {
        self.poll_auto_heal_at(enabled, tor_running, network_up, circuits, streams, Instant::now())
    }

    fn poll_auto_heal_at(
        &mut self,
        enabled: bool,
        tor_running: bool,
        network_up: Option<bool>,
        circuits: &HashMap<String, CircuitInfo>,
        streams: &HashMap<String, StreamInfo>,
        now: Instant,
    ) -> Vec<String> {
        if !enabled || !tor_running || network_up == Some(false) {
            return Vec::new();
        }
        self.prune(now);
        if self
            .last_auto_close_at
            .is_some_and(|t| now.saturating_duration_since(t) < AUTO_CLOSE_COOLDOWN)
        {
            return Vec::new();
        }
        let mut ids = self.stalled_circuit_ids_at(circuits, now);
        if ids.is_empty() {
            return ids;
        }
        // Every state but these three means that the connection still uses its circuit.
        let open: Vec<StreamInfo> = streams
            .values()
            .filter(|s| !matches!(s.status.as_str(), "CLOSED" | "FAILED" | "DETACHED"))
            .cloned()
            .collect();
        let all: Vec<CircuitInfo> = circuits.values().cloned().collect();
        let in_use = active_circuit_ids(&all, &open);
        ids.retain(|id| !in_use.contains(id.as_str()));
        if !ids.is_empty() {
            self.last_auto_close_at = Some(now);
            self.clear_after_action(&DiagAction::CloseCircuits(ids.clone()));
        }
        ids
    }

    fn stalled_circuit_ids_at(&self, circuits: &HashMap<String, CircuitInfo>, now: Instant) -> Vec<String> {
        let mut counts: HashMap<&str, usize> = HashMap::new();
        for (t, cid) in &self.recent_stream_fails {
            if now.saturating_duration_since(*t) <= STREAM_FAIL_WINDOW {
                *counts.entry(cid.as_str()).or_insert(0) += 1;
            }
        }
        let min_fails = self.thresholds.sanitized().stalled_stream_fails;
        let mut ids: Vec<String> = counts
            .into_iter()
            .filter(|(cid, n)| {
                *n >= min_fails
                    && circuits.get(*cid).is_some_and(|c| {
                        c.status == CircuitStatus::Built && circuit_is_browsing(c)
                    })
            })
            .map(|(cid, _)| cid.to_string())
            .collect();
        ids.sort();
        ids
    }

    fn push_build_sample(&mut self, s: BuildSample) {
        self.recent_builds.push_back(s);
        while self.recent_builds.len() > BUILD_SAMPLE_MAX {
            self.recent_builds.pop_front();
        }
    }

    fn prune(&mut self, now: Instant) {
        while self
            .recent_builds
            .front()
            .is_some_and(|b| now.saturating_duration_since(b.at) > BUILD_WINDOW)
        {
            self.recent_builds.pop_front();
        }
        while self
            .recent_dns_fails
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) > DNS_FAIL_WINDOW)
        {
            self.recent_dns_fails.pop_front();
        }
        while self
            .recent_stream_fails
            .front()
            .is_some_and(|(t, _)| now.saturating_duration_since(*t) > STREAM_FAIL_WINDOW)
        {
            self.recent_stream_fails.pop_front();
        }
        while self
            .recent_guard_downs
            .front()
            .is_some_and(|(t, _)| now.saturating_duration_since(*t) > GUARD_DOWN_WINDOW)
        {
            self.recent_guard_downs.pop_front();
        }
        self.in_flight_builds
            .retain(|_, (started, _)| now.saturating_duration_since(*started) <= Duration::from_secs(60));
    }
}

/// Renders the always-on anomaly alert banner when at least one symptom is active.
pub fn render_diagnostic_banner(
    ui: &mut Ui,
    palette: &FluentPalette,
    anomalies: &[AnomalyItem],
) -> DiagAction {
    let Some(top) = anomalies.first() else {
        return DiagAction::None;
    };
    let mut out = DiagAction::None;
    let accent = match top.severity {
        AnomalySeverity::Error => palette.status_err,
        AnomalySeverity::Warn => palette.status_warn,
        AnomalySeverity::Info => palette.accent,
    };

    fluent_card(ui, palette, |ui| {
        let card_rect = ui.max_rect();
        ui.horizontal(|ui| {
            let bar = egui::Rect::from_min_size(
                egui::pos2(card_rect.left() + 2.0, card_rect.top() + 4.0),
                egui::vec2(3.0, (ui.available_height()).max(32.0)),
            );
            ui.painter().rect_filled(bar, egui::CornerRadius::same(2), accent);
            ui.add_space(10.0);

            let right_w = 270.0;
            let text_w = (ui.available_width() - right_w).max(160.0);
            ui.allocate_ui_with_layout(
                egui::vec2(text_w, 0.0),
                egui::Layout::top_down(egui::Align::Min),
                |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&top.title).size(13.5).strong().color(accent));
                        if anomalies.len() > 1 {
                            ui.label(
                                RichText::new(crate::trf!(
                                    "diag.banner.more_count",
                                    n = anomalies.len() - 1
                                ))
                                .size(11.5)
                                .color(palette.text_secondary),
                            );
                        }
                    });
                    ui.add(
                        egui::Label::new(
                            RichText::new(&top.detail)
                                .size(12.0)
                                .color(palette.text_secondary),
                        )
                        .wrap(),
                    );
                },
            );

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if fluent_button(
                    ui,
                    palette,
                    Id::new(("diag_banner_dismiss", top.kind)),
                    crate::i18n::tr("diag.banner.dismiss"),
                    56.0,
                )
                .clicked()
                {
                    out = DiagAction::Dismiss(top.kind);
                }
                if fluent_button(
                    ui,
                    palette,
                    Id::new("diag_banner_open_wizard"),
                    crate::i18n::tr("diag.wizard.btn_open"),
                    86.0,
                )
                .clicked()
                {
                    out = DiagAction::OpenWizard;
                }
                if fluent_button(
                    ui,
                    palette,
                    Id::new(("diag_banner_fix", top.kind)),
                    &top.primary_action_label,
                    118.0,
                )
                .clicked()
                {
                    out = top.action.clone();
                }
            });
        });
    });

    out
}

fn status_dot(ui: &mut Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(10.0, 14.0), egui::Sense::hover());
    if ui.is_rect_visible(rect) {
        ui.painter().circle_filled(rect.center(), 4.5, color);
    }
}

/// Interactive Speed & Connection Diagnostics Wizard modal (`fluent_content_dialog`).
#[allow(clippy::too_many_arguments)]
pub fn render_diagnostic_wizard(
    ctx: &egui::Context,
    palette: &FluentPalette,
    t: &Texts,
    engine: &mut DiagnosticsEngine,
    tor_running: bool,
    network_up: Option<bool>,
    use_bridges: bool,
    circuits: &HashMap<String, CircuitInfo>,
    anomalies: &[AnomalyItem],
) -> DiagAction {
    if !engine.wizard_open {
        return DiagAction::None;
    }
    let mut action = DiagAction::None;
    let mut close_clicked = false;
    let median_ms = engine.recent_median_build_ms();
    let guard_issues = engine.guard_issues_at(Instant::now());
    let dns_fails = engine.recent_dns_fail_count();
    let cbt_ms = engine.learned_timeout_ms;

    fluent_content_dialog(
        ctx,
        palette,
        Id::new("connection_diagnostics_wizard"),
        crate::i18n::tr("diag.wizard.title"),
        580.0,
        |ui| {
            // 1. Header & isolated probe trigger
            ui.horizontal(|ui| {
                ui.spacing_mut().interact_size.y = 30.0;
                let st_col = if !tor_running {
                    palette.text_secondary
                } else if network_up == Some(false) {
                    palette.status_err
                } else {
                    palette.status_ok
                };
                let st_txt = if !tor_running {
                    crate::i18n::tr("diag.wizard.tor_stopped")
                } else if network_up == Some(false) {
                    crate::i18n::tr("diag.wizard.net_down")
                } else {
                    crate::i18n::tr("diag.wizard.tor_connected")
                };
                status_dot(ui, st_col);
                ui.label(RichText::new(st_txt).size(13.0).strong());
                let privacy_tip = crate::i18n::tr("diag.wizard.privacy_note");
                let (mark, mark_resp) =
                    ui.allocate_exact_size(egui::vec2(18.0, 30.0), egui::Sense::click());
                crate::widgets::paint_help_mark(ui.painter(), mark.center(), mark_resp.hovered());
                crate::widgets::pinned_hint(ui.ctx(), Id::new("wiz_privacy_help"), mark, privacy_tip);
                mark_resp
                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                    .on_hover_text(privacy_tip);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if engine.wizard.phase == WizardPhase::Probing {
                        if fluent_button(
                            ui,
                            palette,
                            Id::new("wiz_cancel_probe"),
                            crate::i18n::tr("diag.wizard.cancel_probe"),
                            88.0,
                        )
                        .clicked()
                        {
                            action = DiagAction::CancelProbe;
                        }
                        ui.spinner();
                    } else {
                        ui.add_enabled_ui(tor_running && network_up != Some(false), |ui| {
                            let lbl = if engine.wizard.last_ms.is_some()
                                || engine.wizard.last_onion_ttfb_ms.is_some()
                            {
                                crate::i18n::tr("diag.wizard.reprobe")
                            } else {
                                crate::i18n::tr("diag.wizard.start_probe")
                            };
                            if fluent_button(
                                ui,
                                palette,
                                Id::new("wiz_start_probe"),
                                lbl,
                                126.0,
                            )
                            .clicked()
                            {
                                action = DiagAction::StartProbe;
                            }
                        });
                    }
                });
            });
            ui.add_space(6.0);

            // 2. Three diagnostic dimensions
            let th = engine.thresholds.sanitized();
            fluent_card(ui, palette, |ui| {
                // Dim 1: Entry / Guard / Bridge & Local Network
                let entry_col = if network_up == Some(false) || guard_issues.reached(th.guard_issue_count) {
                    palette.status_err
                } else if guard_issues.total() > 0 {
                    palette.status_warn
                } else if tor_running {
                    palette.status_ok
                } else {
                    palette.text_secondary
                };
                let net_txt = match network_up {
                    Some(true) => crate::i18n::tr("diag.wizard.liveness_up"),
                    Some(false) => crate::i18n::tr("diag.wizard.liveness_down"),
                    None => "—",
                };
                let hop1_avg = avg_opt(engine.wizard.probes.iter().filter_map(|p| p.hop1_ms));
                let entry_role = if use_bridges {
                    crate::i18n::tr("diag.wizard.entry_bridge")
                } else {
                    crate::i18n::tr("diag.wizard.entry_guard")
                };
                ui.horizontal(|ui| {
                    status_dot(ui, entry_col);
                    ui.label(RichText::new(crate::i18n::tr("diag.wizard.dim_entry")).size(13.0).strong());
                });
                ui.label(
                    RichText::new(crate::trf!(
                        "diag.wizard.dim_entry_detail",
                        net = net_txt,
                        role = entry_role,
                        issues = guard_issues.total(),
                        hop1 = fmt_ms_opt(hop1_avg)
                    ))
                    .size(12.0)
                    .color(palette.text_secondary),
                );
                ui.add_space(4.0);
                fluent_card_divider(ui, palette);
                ui.add_space(4.0);

                // Dim 2: Circuit Build Timeout, Probe Timing & Official .onion TTFB
                let build_col = if engine.wizard.has_failed_check()
                    || cbt_ms.is_some_and(|v| v >= th.cbt_warn_ms)
                    || engine.wizard.last_ms.is_some_and(|v| v >= th.probe_slow_ms)
                    || engine.wizard.last_onion_ttfb_ms.is_some_and(|v| v >= th.onion_ttfb_slow_ms)
                {
                    palette.status_warn
                } else if cbt_ms.is_some()
                    || engine.wizard.last_ms.is_some()
                    || engine.wizard.last_onion_ttfb_ms.is_some()
                    || median_ms.is_some()
                {
                    palette.status_ok
                } else {
                    palette.text_secondary
                };
                ui.horizontal(|ui| {
                    status_dot(ui, build_col);
                    ui.label(RichText::new(crate::i18n::tr("diag.wizard.dim_build")).size(13.0).strong());
                });
                ui.label(
                    RichText::new(crate::trf!(
                        "diag.wizard.dim_build_detail",
                        cbt = fmt_ms_opt(cbt_ms),
                        median = fmt_ms_opt(median_ms),
                        rate = format!("{:.0}%", engine.timeout_rate * 100.0)
                    ))
                    .size(12.0)
                    .color(palette.text_secondary),
                );
                if !engine.wizard.probes.is_empty() || engine.wizard.onion_probe.is_some() || engine.wizard.web_probe.is_some() {
                    ui.add_space(3.0);
                    for p in &engine.wizard.probes {
                        let line = if let Some(err) = &p.failed_reason {
                            crate::trf!("diag.wizard.probe_fail", idx = p.index, reason = err)
                        } else if p.is_finished() {
                            crate::trf!(
                                "diag.wizard.probe_ok",
                                idx = p.index,
                                h1 = fmt_ms_opt(p.hop1_ms),
                                h2 = fmt_ms_opt(p.hop2_ms),
                                h3 = fmt_ms_opt(p.hop3_ms),
                                total = fmt_ms_opt(p.total_ms)
                            )
                        } else {
                            let ms = p.started_at.elapsed().as_millis() as u64;
                            crate::trf!("diag.wizard.probe_running", idx = p.index, elapsed = ms)
                        };
                        ui.label(RichText::new(line).size(11.5).color(palette.text_primary));
                    }
                    // The official .onion and the same site through an exit relay,
                    // one line each, then the two side by side.
                    let site_line = |ui: &mut Ui, op: &OnionTtfbProbe, keys: [&'static str; 4]| {
                        let [fail, ok, ok_nocode, running] = keys;
                        let fill = |key: &'static str, args: &[(&str, &dyn std::fmt::Display)]| {
                            tcp_core::i18n::format_template(crate::i18n::tr(key), args)
                        };
                        let (line, col) = if let Some(err) = &op.error {
                            (fill(fail, &[("reason", err)]), palette.status_warn)
                        } else if op.finished {
                            let ttfb = op.ttfb_ms.unwrap_or(0);
                            let conn = op.connect_ms.unwrap_or(0);
                            let txt = match op.status_code {
                                Some(code) => fill(ok, &[("ttfb", &ttfb), ("conn", &conn), ("code", &code)]),
                                None => fill(ok_nocode, &[("ttfb", &ttfb), ("conn", &conn)]),
                            };
                            (txt, palette.text_primary)
                        } else {
                            let ms = op.started_at.elapsed().as_millis() as u64;
                            (fill(running, &[("elapsed", &ms)]), palette.text_secondary)
                        };
                        ui.label(RichText::new(line).size(11.5).color(col));
                    };
                    if let Some(op) = &engine.wizard.onion_probe {
                        site_line(
                            ui,
                            op,
                            ["diag.wizard.onion_fail", "diag.wizard.onion_ok", "diag.wizard.onion_ok_nocode", "diag.wizard.onion_running"],
                        );
                    }
                    if let Some(op) = &engine.wizard.web_probe {
                        site_line(
                            ui,
                            op,
                            ["diag.wizard.web_fail", "diag.wizard.web_ok", "diag.wizard.web_ok_nocode", "diag.wizard.web_running"],
                        );
                    }
                    let done_ttfb = |p: &Option<OnionTtfbProbe>| p.as_ref().filter(|p| p.finished).and_then(|p| p.ttfb_ms);
                    if let (Some(onion), Some(web)) = (done_ttfb(&engine.wizard.onion_probe), done_ttfb(&engine.wizard.web_probe)) {
                        ui.label(
                            RichText::new(crate::trf!("diag.wizard.compare", onion = onion, web = web, delta = fmt_delta_ms(web, onion)))
                                .size(12.0)
                                .strong()
                                .color(palette.text_primary),
                        );
                    }
                    if let (Some(before), Some(after)) = (engine.wizard.before_ms, engine.wizard.last_ms) {
                        let col = if after <= before { palette.status_ok } else { palette.status_warn };
                        let delta = fmt_delta_ms(before, after);
                        ui.label(
                            RichText::new(crate::trf!(
                                "diag.wizard.before_after",
                                before = before,
                                after = after,
                                delta = delta
                            ))
                            .size(12.0)
                            .strong()
                            .color(col),
                        );
                    }
                    for (key, before, after) in [
                        ("diag.wizard.onion_before_after", engine.wizard.before_onion_ttfb_ms, engine.wizard.last_onion_ttfb_ms),
                        ("diag.wizard.web_before_after", engine.wizard.before_web_ttfb_ms, engine.wizard.last_web_ttfb_ms),
                    ] {
                        let (Some(before), Some(after)) = (before, after) else { continue };
                        let col = if after <= before { palette.status_ok } else { palette.status_warn };
                        let delta = fmt_delta_ms(before, after);
                        ui.label(
                            RichText::new(tcp_core::i18n::format_template(
                                crate::i18n::tr(key),
                                &[("before", &before), ("after", &after), ("delta", &delta)],
                            ))
                                .size(12.0)
                                .strong()
                                .color(col),
                        );
                    }
                }
                ui.add_space(4.0);
                fluent_card_divider(ui, palette);
                ui.add_space(4.0);

                // Dim 3: Stream & DNS Health
                let stalled_cnt = anomalies
                    .iter()
                    .find(|a| a.kind == AnomalyKind::StalledCircuits)
                    .map_or(0, |a| match &a.action {
                        DiagAction::CloseCircuits(v) => v.len(),
                        _ => 0,
                    });
                let stream_col = if dns_fails >= th.dns_fail_count || stalled_cnt > 0 {
                    palette.status_warn
                } else if tor_running {
                    palette.status_ok
                } else {
                    palette.text_secondary
                };
                ui.horizontal(|ui| {
                    status_dot(ui, stream_col);
                    ui.label(RichText::new(crate::i18n::tr("diag.wizard.dim_stream")).size(13.0).strong());
                });
                ui.label(
                    RichText::new(crate::trf!(
                        "diag.wizard.dim_stream_detail",
                        dns = dns_fails,
                        stalled = stalled_cnt,
                        built = circuits.values().filter(|c| c.status == CircuitStatus::Built).count()
                    ))
                    .size(12.0)
                    .color(palette.text_secondary),
                );
            });

            ui.add_space(6.0);

            // 3. Recommended Fixes (graded escalation ladder)
            fluent_card(ui, palette, |ui| {
                ui.label(RichText::new(crate::i18n::tr("diag.wizard.reco_heading")).size(13.0).strong());
                ui.add_space(2.0);
                let slow_probe = engine.wizard.last_ms.is_some_and(|v| v >= th.probe_slow_ms)
                    || engine.wizard.last_onion_ttfb_ms.is_some_and(|v| v >= th.onion_ttfb_slow_ms);
                let check_failed = engine.wizard.has_failed_check();
                if check_failed {
                    ui.add(
                        egui::Label::new(
                            RichText::new(crate::i18n::tr("diag.wizard.check_failed_hint"))
                                .size(12.0)
                                .color(palette.status_warn),
                        )
                        .wrap(),
                    );
                    ui.add_space(3.0);
                }
                if anomalies.is_empty() && !slow_probe && !check_failed {
                    ui.label(
                        RichText::new(crate::i18n::tr("diag.wizard.all_healthy"))
                            .size(12.0)
                            .color(palette.status_ok),
                    );
                } else {
                    for a in anomalies {
                        ui.horizontal(|ui| {
                            let w = (ui.available_width() - 132.0).max(160.0);
                            ui.allocate_ui_with_layout(
                                egui::vec2(w, 0.0),
                                egui::Layout::top_down(egui::Align::Min),
                                |ui| {
                                    ui.label(RichText::new(&a.title).size(12.5).strong());
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&a.detail)
                                                .size(11.5)
                                                .color(palette.text_secondary),
                                        )
                                        .wrap(),
                                    );
                                },
                            );
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                let act_to_run = match a.action {
                                    DiagAction::OpenWizard if !use_bridges => DiagAction::DropGuards,
                                    ref other => other.clone(),
                                };
                                let btn_lbl = match a.action {
                                    DiagAction::OpenWizard if !use_bridges => {
                                        crate::i18n::tr("diag.act.drop_guards_confirm")
                                    }
                                    _ => a.primary_action_label.as_str(),
                                };
                                if fluent_button(
                                    ui,
                                    palette,
                                    Id::new(("wiz_fix", a.kind)),
                                    btn_lbl,
                                    122.0,
                                )
                                .clicked()
                                {
                                    action = act_to_run;
                                }
                            });
                        });
                        ui.add_space(3.0);
                    }
                    if slow_probe && anomalies.is_empty() {
                        ui.horizontal(|ui| {
                            let w = (ui.available_width() - 118.0).max(160.0);
                            ui.allocate_ui_with_layout(
                                egui::vec2(w, 0.0),
                                egui::Layout::top_down(egui::Align::Min),
                                |ui| {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(crate::i18n::tr("diag.wizard.slow_probe_hint"))
                                                .size(12.0)
                                                .color(palette.text_secondary),
                                        )
                                        .wrap(),
                                    );
                                },
                            );
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if fluent_button(
                                    ui,
                                    palette,
                                    Id::new("wiz_fix_newnym"),
                                    crate::i18n::tr("diag.act.newnym"),
                                    110.0,
                                )
                                .clicked()
                                {
                                    action = DiagAction::NewNym;
                                }
                            });
                        });
                    }
                }
            });

            ui.add_space(6.0);

            // 4. Collapsible Advanced Manual Maintenance Tools (flush-aligned inside card)
            fluent_card(ui, palette, |ui| {
                let exp_id = Id::new("diag_manual_maint_expanded");
                let mut expanded = ctx.data(|d| d.get_temp::<bool>(exp_id).unwrap_or(false));
                let row_w = ui.available_width().max(160.0);
                let (rect, row_resp) =
                    ui.allocate_exact_size(egui::vec2(row_w, 44.0), egui::Sense::click());
                if row_resp.clicked() {
                    expanded = !expanded;
                    ctx.data_mut(|d| d.insert_temp(exp_id, expanded));
                }
                let body_t = crate::widgets::fold_anim_progress(ctx, exp_id, expanded);
                let visual_open = expanded || body_t > 0.01;
                let hover_t = crate::motion::animate_bool_ease_in_out(ctx, Id::new("diag_maint_hover"), row_resp.hovered());
                let exp_t = crate::motion::spring_bool(ctx, Id::new("diag_maint_exp"), expanded);
                let div_y = rect.bottom() + 10.0;
                let full_hdr_rect = egui::Rect::from_min_max(
                    egui::pos2(rect.left() - 14.0, rect.top() - 14.0),
                    egui::pos2(
                        rect.right() + 14.0,
                        if visual_open { div_y } else { rect.bottom() + 14.0 },
                    ),
                );
                if ui.is_rect_visible(full_hdr_rect) {
                    let p = ui.painter();
                    if hover_t > 0.01 {
                        let hover_bg = if palette.dark {
                            crate::theme_win11::rgba(255, 255, 255, (14.0 * hover_t) as u8)
                        } else {
                            crate::theme_win11::rgba(0, 0, 0, (12.0 * hover_t) as u8)
                        };
                        let cr = if visual_open {
                            egui::CornerRadius {
                                nw: 8,
                                ne: 8,
                                sw: 0,
                                se: 0,
                            }
                        } else {
                            egui::CornerRadius::same(8)
                        };
                        p.rect_filled(full_hdr_rect, cr, hover_bg);
                    }
                    if visual_open {
                        let cut_col = if palette.dark {
                            Color32::from_rgb(20, 20, 20)
                        } else {
                            Color32::from_rgb(228, 228, 228)
                        }
                        .gamma_multiply(body_t.clamp(0.0, 1.0));
                        p.line_segment(
                            [
                                egui::pos2(full_hdr_rect.left(), div_y + 1.0),
                                egui::pos2(full_hdr_rect.right(), div_y + 1.0),
                            ],
                            egui::Stroke::new(2.0_f32, cut_col),
                        );
                    }
                    p.text(
                        egui::pos2(rect.left() + 2.0, rect.center().y - 8.0),
                        egui::Align2::LEFT_CENTER,
                        crate::i18n::tr("diag.wizard.manual_title"),
                        egui::FontId::proportional(13.5),
                        palette.text_primary,
                    );
                    p.text(
                        egui::pos2(rect.left() + 2.0, rect.center().y + 10.0),
                        egui::Align2::LEFT_CENTER,
                        crate::i18n::tr("diag.wizard.manual_subtitle"),
                        egui::FontId::proportional(11.5),
                        palette.text_secondary,
                    );
                    crate::motion::paint_morph_chevron(
                        p,
                        egui::pos2(rect.right() - 10.0, rect.center().y),
                        4.0,
                        2.0,
                        exp_t,
                        palette.text_secondary,
                    );
                }
                let _ = row_resp.on_hover_cursor(egui::CursorIcon::PointingHand);
                if body_t > 0.01 {
                    ui.add_space((12.0 - ui.spacing().item_spacing.y).max(2.0) * body_t);
                }
                crate::widgets::animated_fold_body(ui, exp_id, expanded, |ui| {
                    ui.add_space(4.0);
                    let mut m = NodeMeasureActions::default();
                    render_manual_maint_contents(ui, palette, t, use_bridges, &mut m);
                    if m.clear_dns
                        || m.clear_ping_cache
                        || m.drop_guards
                        || m.drop_timeouts
                        || m.reset_guards_kind.is_some()
                    {
                        action = DiagAction::ManualMaint(m);
                    }
                });
            });
        },
        |ui| {
            let btn_w = 96.0_f32;
            let pad = ((ui.available_width() - btn_w) * 0.5).max(0.0);
            ui.horizontal(|ui| {
                ui.add_space(pad);
                if fluent_button(
                    ui,
                    palette,
                    Id::new("wiz_close_btn"),
                    crate::i18n::tr("diag.wizard.close"),
                    btn_w,
                )
                .clicked()
                {
                    close_clicked = true;
                }
            });
        },
    );

    if close_clicked {
        engine.wizard_open = false;
    }
    action
}

#[derive(Clone, Copy)]
enum MaintIcon {
    DnsClear,
    PingTrash,
    CircuitTimeout,
    Guard,
    AllGuards,
    Bridges,
    SelectedEntry,
    DefaultEntry,
}

fn paint_maint_icon(p: &egui::Painter, icon: MaintIcon, ic: egui::Pos2, col: Color32) {
    let st = egui::Stroke::new(1.5_f32, col);
    match icon {
        MaintIcon::DnsClear => {
            p.line_segment([egui::pos2(ic.x - 5.0, ic.y + 4.5), egui::pos2(ic.x + 5.0, ic.y + 4.5)], st);
            p.line_segment([egui::pos2(ic.x - 3.5, ic.y + 2.0), egui::pos2(ic.x + 3.5, ic.y - 5.0)], st);
            p.line_segment([egui::pos2(ic.x - 1.0, ic.y + 4.0), egui::pos2(ic.x + 5.0, ic.y - 2.0)], st);
        }
        MaintIcon::PingTrash => {
            p.line_segment([egui::pos2(ic.x - 5.5, ic.y - 4.0), egui::pos2(ic.x + 5.5, ic.y - 4.0)], st);
            p.line_segment([egui::pos2(ic.x - 2.0, ic.y - 6.0), egui::pos2(ic.x + 2.0, ic.y - 6.0)], st);
            p.rect_stroke(
                egui::Rect::from_min_size(egui::pos2(ic.x - 4.0, ic.y - 4.0), egui::vec2(8.0, 9.5)),
                1.5,
                st,
                egui::StrokeKind::Inside,
            );
            p.line_segment([egui::pos2(ic.x - 1.5, ic.y - 1.5), egui::pos2(ic.x - 1.5, ic.y + 3.0)], st);
            p.line_segment([egui::pos2(ic.x + 1.5, ic.y - 1.5), egui::pos2(ic.x + 1.5, ic.y + 3.0)], st);
        }
        MaintIcon::CircuitTimeout => {
            crate::views::icons::paint_circuit_icon(p, ic, 11.5, col, false);
        }
        MaintIcon::Guard => {
            crate::views::icons::paint_role_glyph(p, ic, 1, st);
        }
        MaintIcon::AllGuards => {
            crate::views::icons::paint_role_glyph(p, egui::pos2(ic.x - 1.2, ic.y + 0.8), 1, st);
            let back = egui::Stroke::new(1.2_f32, col.gamma_multiply(0.8));
            let pts = [
                egui::pos2(ic.x + 1.8, ic.y - 5.2),
                egui::pos2(ic.x + 5.6, ic.y - 3.4),
                egui::pos2(ic.x + 4.8, ic.y + 1.2),
            ];
            p.line_segment([pts[0], pts[1]], back);
            p.line_segment([pts[1], pts[2]], back);
        }
        MaintIcon::Bridges => {
            p.line_segment([egui::pos2(ic.x - 6.0, ic.y - 2.2), egui::pos2(ic.x + 6.0, ic.y - 2.2)], st);
            p.line_segment([egui::pos2(ic.x - 4.8, ic.y - 2.2), egui::pos2(ic.x - 4.8, ic.y + 4.5)], st);
            p.line_segment([egui::pos2(ic.x + 4.8, ic.y - 2.2), egui::pos2(ic.x + 4.8, ic.y + 4.5)], st);
            let mut arch = Vec::with_capacity(7);
            for i in 0..=6 {
                let u = i as f32 / 6.0;
                let a = std::f32::consts::PI * u;
                arch.push(egui::pos2(ic.x - 3.8 * a.cos(), ic.y + 4.2 - 4.2 * a.sin()));
            }
            p.add(egui::Shape::line(arch, st));
        }
        MaintIcon::SelectedEntry | MaintIcon::DefaultEntry => {
            p.rect_stroke(
                egui::Rect::from_center_size(egui::pos2(ic.x + 2.2, ic.y), egui::vec2(5.2, 8.8)),
                egui::CornerRadius::same(1),
                st,
                egui::StrokeKind::Inside,
            );
            p.line_segment([egui::pos2(ic.x - 5.5, ic.y), egui::pos2(ic.x + 0.8, ic.y)], st);
            p.line_segment([egui::pos2(ic.x - 1.2, ic.y - 2.2), egui::pos2(ic.x + 0.8, ic.y)], st);
            p.line_segment([egui::pos2(ic.x - 1.2, ic.y + 2.2), egui::pos2(ic.x + 0.8, ic.y)], st);
            if matches!(icon, MaintIcon::SelectedEntry) {
                p.circle_filled(egui::pos2(ic.x + 5.2, ic.y - 4.4), 1.8, col);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_maint_action_button(
    ui: &mut Ui,
    palette: &FluentPalette,
    id: Id,
    icon: MaintIcon,
    icon_col: Color32,
    label: &str,
    width: f32,
    enabled: bool,
) -> egui::Response {
    let sense = if enabled {
        egui::Sense::click()
    } else {
        egui::Sense::hover()
    };
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(width, 30.0), sense);
    let hover_t = if enabled {
        crate::motion::animate_bool_ease_in_out(ui.ctx(), id.with("hov"), resp.hovered())
    } else {
        0.0
    };
    if ui.is_rect_visible(rect) {
        let p = ui.painter();
        let fill = crate::widgets::lerp_color(palette.bg_control, palette.bg_control_hover, hover_t);
        p.rect_filled(rect, egui::CornerRadius::same(5), fill);

        let text_col = palette.text_primary;
        let max_text_w = (width - 34.0).max(40.0);
        let mut job = egui::text::LayoutJob::single_section(
            label.to_string(),
            egui::TextFormat {
                font_id: egui::FontId::proportional(13.0),
                color: text_col,
                ..Default::default()
            },
        );
        job.wrap = egui::text::TextWrapping {
            max_width: max_text_w,
            max_rows: 1,
            break_anywhere: true,
            ..Default::default()
        };
        let galley = p.layout_job(job);
        let icon_w = 14.0_f32;
        let gap = 6.0_f32;
        let content_w = icon_w + gap + galley.size().x;
        let start_x = rect.center().x - content_w * 0.5;
        let ic = egui::pos2(start_x + icon_w * 0.5, rect.center().y);
        paint_maint_icon(p, icon, ic, icon_col);
        p.galley(
            egui::pos2(start_x + icon_w + gap, rect.center().y - galley.size().y * 0.5),
            galley,
            text_col,
        );
    }
    if enabled {
        resp.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        resp
    }
}

fn render_manual_maint_contents(
    ui: &mut Ui,
    palette: &FluentPalette,
    t: &Texts,
    use_bridges: bool,
    actions: &mut NodeMeasureActions,
) {
    let items: [(MaintIcon, Color32, &str, &str, u8); 4] = [
        (
            MaintIcon::DnsClear,
            palette.text_secondary,
            t.btn_clear_dns,
            crate::i18n::tr("monitor.relays.clear_tor_s_dns_cache_so"),
            0,
        ),
        (
            MaintIcon::PingTrash,
            palette.text_secondary,
            t.btn_clear_ping,
            crate::i18n::tr("monitor.relays.clear_measured_ping_liveness_results"),
            1,
        ),
        (
            MaintIcon::CircuitTimeout,
            palette.text_secondary,
            crate::i18n::tr("maint.drop_timeouts"),
            crate::i18n::tr("maint.drop_timeouts_tip"),
            2,
        ),
        (
            MaintIcon::Guard,
            palette.accent,
            t.btn_reset_guards,
            crate::i18n::tr("monitor.relays.ask_running_tor_drop_current_guards"),
            3,
        ),
    ];
    let col_w = ((ui.available_width() - 8.0) * 0.5).floor().max(120.0);
    for pair in items.chunks(2) {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            for &(icon, icol, label, tip, tag) in pair {
                if draw_maint_action_button(
                    ui,
                    palette,
                    Id::new(("wiz_maint_top", tag)),
                    icon,
                    icol,
                    label,
                    col_w,
                    true,
                )
                .on_hover_text(tip)
                .clicked()
                {
                    match tag {
                        0 => actions.clear_dns = true,
                        1 => actions.clear_ping_cache = true,
                        2 => actions.drop_timeouts = true,
                        _ => actions.drop_guards = true,
                    }
                }
            }
        });
        ui.add_space(6.0);
    }
    fluent_card_divider(ui, palette);
    ui.add_space(4.0);
    ui.label(
        RichText::new(crate::i18n::tr(
            "monitor.relays.clear_guard_entries_state_file_applies",
        ))
        .size(11.5)
        .color(palette.text_secondary),
    );
    ui.add_space(6.0);
    let guard_kinds = [
        GuardResetKind::All,
        GuardResetKind::Bridges,
        GuardResetKind::Restricted,
        GuardResetKind::Default,
    ];
    for (row_idx, pair) in guard_kinds.chunks(2).enumerate() {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            for &kind in pair {
                let lbl = crate::trf!("monitor.relays.reset", a0 = kind.label());
                let enabled = kind != GuardResetKind::Bridges || use_bridges;
                let tip = if !enabled {
                    crate::i18n::tr("monitor.relays.reset_bridges_disabled_tip")
                } else {
                    crate::i18n::tr(match kind {
                        GuardResetKind::All => "monitor.relays.reset_all_tip",
                        GuardResetKind::Bridges => "monitor.relays.reset_bridges_tip",
                        GuardResetKind::Restricted => "monitor.relays.reset_restricted_tip",
                        GuardResetKind::Default => "monitor.relays.reset_default_tip",
                    })
                };
                let (icon, icol, gid) = match kind {
                    GuardResetKind::All => (MaintIcon::AllGuards, palette.accent, 0u8),
                    GuardResetKind::Bridges => (MaintIcon::Bridges, palette.text_secondary, 1u8),
                    GuardResetKind::Restricted => (MaintIcon::SelectedEntry, palette.accent, 2u8),
                    GuardResetKind::Default => (MaintIcon::DefaultEntry, palette.text_secondary, 3u8),
                };
                let r = ui
                    .add_enabled_ui(enabled, |ui| {
                        if !enabled {
                            ui.multiply_opacity(0.45);
                        }
                        draw_maint_action_button(
                            ui,
                            palette,
                            Id::new(("wiz_maint_guard", gid)),
                            icon,
                            icol,
                            &lbl,
                            col_w,
                            enabled,
                        )
                    })
                    .inner;
                let r = if enabled {
                    r.on_hover_text(tip)
                } else {
                    r.on_disabled_hover_text(tip)
                };
                if enabled && r.clicked() {
                    actions.reset_guards_kind = Some(kind);
                }
            }
        });
        if row_idx == 0 {
            ui.add_space(6.0);
        }
    }
}

fn avg_opt(iter: impl Iterator<Item = u64>) -> Option<u64> {
    let mut sum = 0u64;
    let mut cnt = 0u64;
    for v in iter {
        sum = sum.saturating_add(v);
        cnt += 1;
    }
    (cnt > 0).then(|| sum / cnt)
}

fn fmt_ms_opt(v: Option<u64>) -> String {
    v.map(|ms| format!("{ms} ms")).unwrap_or_else(|| "—".to_string())
}

fn fmt_delta_ms(before: u64, after: u64) -> String {
    let diff = after as i128 - before as i128;
    if diff < 0 {
        format!("{diff} ms")
    } else if diff > 0 {
        format!("+{diff} ms")
    } else {
        "0 ms".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tcp_core::models::CircuitHop;

    fn mk_circ(id: &str, status: CircuitStatus, purpose: &str, hops: usize, reason: &str) -> CircuitInfo {
        CircuitInfo {
            id: id.to_string(),
            status,
            purpose: purpose.to_string(),
            hops: (0..hops)
                .map(|i| CircuitHop {
                    fingerprint: format!("{i:040X}"),
                    nickname: format!("n{i}"),
                })
                .collect(),
            build_flags: Vec::new(),
            bytes_read: 0,
            bytes_written: 0,
            circ_bw_read: 0,
            circ_bw_written: 0,
            delivered_read: 0,
            delivered_written: 0,
            created_at: String::new(),
            socks_username: String::new(),
            reason: reason.to_string(),
        }
    }

    fn mk_stream(id: &str, status: &str, circ_id: &str, reason: &str) -> StreamInfo {
        StreamInfo {
            id: id.to_string(),
            circuit_id: circ_id.to_string(),
            status: status.to_string(),
            target: "example.org:443".to_string(),
            purpose: "USER".to_string(),
            source_addr: String::new(),
            protocol: "SOCKS5".to_string(),
            bytes_read: 0,
            bytes_written: 0,
            socks_username: String::new(),
            reason: reason.to_string(),
            remote_reason: String::new(),
            source_app: String::new(),
        }
    }

    #[test]
    fn stale_build_timeout_is_detected() {
        let mut eng = DiagnosticsEngine::default();
        eng.on_build_timeout("COMPUTED", 12_500, 20_000, 0.4);
        let t0 = Instant::now();
        eng.on_circuit_at(&mk_circ("1", CircuitStatus::Launched, "GENERAL", 0, ""), t0);
        eng.on_circuit_at(&mk_circ("1", CircuitStatus::Failed, "GENERAL", 1, "TIMEOUT"), t0);
        eng.on_circuit_at(&mk_circ("2", CircuitStatus::Launched, "GENERAL", 0, ""), t0);
        eng.on_circuit_at(&mk_circ("2", CircuitStatus::Failed, "GENERAL", 2, "TIMEOUT"), t0);

        assert!(kinds(&eng, &HashMap::new(), t0).contains(&AnomalyKind::StaleBuildTimeout));

    }

    #[test]
    fn stalled_circuit_auto_heal_skips_circuits_with_active_streams() {
        let mut eng = DiagnosticsEngine::default();
        let t0 = Instant::now();
        let mut circs = HashMap::new();
        circs.insert("10".into(), mk_circ("10", CircuitStatus::Built, "GENERAL", 3, ""));
        circs.insert("11".into(), mk_circ("11", CircuitStatus::Built, "GENERAL", 3, ""));
        for cid in ["10", "11"] {
            eng.on_stream_at(&mk_stream("f1", "FAILED", cid, "TIMEOUT"), t0);
            eng.on_stream_at(&mk_stream("f2", "FAILED", cid, "TIMEOUT"), t0);
        }
        // Circuit 10 still has an active SUCCEEDED stream, so only 11 may be auto-closed.
        let mut streams = HashMap::new();
        streams.insert("ok".into(), mk_stream("ok", "SUCCEEDED", "10", ""));
        let acts = eng.poll_auto_heal_at(true, true, Some(true), &circs, &streams, t0);
        assert_eq!(acts, ["11"]);

        // Off by default; and a pause before the next closing.
        let again = |eng: &mut DiagnosticsEngine, on: bool, now: Instant| {
            eng.on_stream_at(&mk_stream("f1", "DETACHED", "11", "TIMEOUT"), now);
            eng.on_stream_at(&mk_stream("f2", "DETACHED", "11", "TIMEOUT"), now);
            eng.poll_auto_heal_at(on, true, Some(true), &circs, &streams, now)
        };
        let later = t0 + AUTO_CLOSE_COOLDOWN;
        assert!(again(&mut eng, true, later - Duration::from_secs(1)).is_empty());
        assert!(again(&mut eng, false, later).is_empty());
        assert_eq!(again(&mut eng, true, later), ["11"]);
    }

    #[test]
    fn guard_unhealthy_never_auto_heals() {
        let mut eng = DiagnosticsEngine::default();
        let t0 = Instant::now();
        for _ in 0..3 {
            eng.on_guard_at("$AAAA", "DOWN", t0);
        }
        let circs = HashMap::new();
        let streams = HashMap::new();
        let anoms = eng.evaluate_anomalies_at(true, Some(true), false, &circs, t0);
        assert!(anoms.iter().any(|a| a.kind == AnomalyKind::GuardOrBridgeUnhealthy));
        assert!(eng
            .poll_auto_heal_at(true, true, Some(true), &circs, &streams, t0)
            .is_empty());
    }

    #[test]
    fn wizard_probe_tracks_hops_and_returns_id_to_close() {
        let mut eng = DiagnosticsEngine::default();
        eng.start_wizard_probe(false);
        let t0 = Instant::now();
        let cmd1 = eng.poll_wizard_probes_at(true, t0);
        let tx1 = cmd1.spawn_probe_tx.expect("probe 1 tx");
        tx1.try_send(Ok("901".into())).unwrap();

        let _ = eng.poll_wizard_probes_at(true, t0);
        assert!(eng.on_circuit_at(&mk_circ("901", CircuitStatus::Launched, "GENERAL", 0, ""), t0).is_none());
        assert!(eng.on_circuit_at(&mk_circ("901", CircuitStatus::Extended, "GENERAL", 1, ""), t0 + Duration::from_millis(80)).is_none());
        assert!(eng.on_circuit_at(&mk_circ("901", CircuitStatus::Extended, "GENERAL", 2, ""), t0 + Duration::from_millis(160)).is_none());
        let close_1 = eng.on_circuit_at(&mk_circ("901", CircuitStatus::Built, "GENERAL", 3, ""), t0 + Duration::from_millis(320));
        assert_eq!(close_1.as_deref(), Some("901"));
        assert_eq!(eng.wizard.probes[0].hop1_ms, Some(80));
        assert_eq!(eng.wizard.probes[0].hop2_ms, Some(160));
        assert_eq!(eng.wizard.probes[0].total_ms, Some(320));

        // Second probe launches automatically and completes the wizard.
        let t1 = t0 + Duration::from_millis(325);
        let cmd2 = eng.poll_wizard_probes_at(true, t1);
        let tx2 = cmd2.spawn_probe_tx.expect("probe 2 tx");
        tx2.try_send(Ok("902".into())).unwrap();
        let _ = eng.poll_wizard_probes_at(true, t1);
        let close_2 = eng.on_circuit_at(&mk_circ("902", CircuitStatus::Built, "GENERAL", 3, ""), t1 + Duration::from_millis(280));
        assert_eq!(close_2.as_deref(), Some("902"));
        // Official .onion probe spawns right after the 2 circuit probes finish.
        let cmd3 = eng.poll_wizard_probes_at(true, t1 + Duration::from_millis(285));
        assert_eq!(eng.wizard.last_ms, Some(300));
        let (iso1, otx1, _ocancel1) = cmd3.spawn_onion_probe.expect("onion probe 1");
        // The comparison through an exit relay is off.
        assert!(cmd3.spawn_web_probe.is_none());
        assert!(iso1.starts_with("tcp-diag-"));
        assert_eq!(eng.wizard.phase, WizardPhase::Probing);
        otx1.send(Ok(TtfbResult {
            host: tcp_core::metrics::OFFICIAL_ONION_PROBE_HOST.to_string(),
            connect_ms: 950,
            ttfb_ms: 1420,
            status_code: Some(200),
        }))
        .unwrap();
        let _ = eng.poll_wizard_probes_at(true, t1 + Duration::from_millis(1710));
        assert_eq!(eng.wizard.phase, WizardPhase::Done);
        assert_eq!(eng.wizard.last_onion_ttfb_ms, Some(1420));

        // Second run moves last -> before and restores baseline if cancelled mid-run.
        eng.start_wizard_probe(false);
        assert_eq!(eng.wizard.before_ms, Some(300));
        assert_eq!(eng.wizard.before_onion_ttfb_ms, Some(1420));
        assert_eq!(eng.wizard.last_ms, None);
        assert_eq!(eng.wizard.last_onion_ttfb_ms, None);
        let _ = eng.cancel_wizard_probe();
        assert_eq!(eng.wizard.phase, WizardPhase::Done);
        assert_eq!(eng.wizard.last_ms, Some(300));
        assert_eq!(eng.wizard.last_onion_ttfb_ms, Some(1420));
    }

    #[test]
    fn the_speed_test_compares_the_onion_site_with_the_same_site_through_an_exit() {
        let mut eng = DiagnosticsEngine::default();
        eng.start_wizard_probe(true);
        let t0 = Instant::now();
        for (i, id) in ["901", "902"].iter().enumerate() {
            let t = t0 + Duration::from_millis(400 * i as u64);
            let tx = eng.poll_wizard_probes_at(true, t).spawn_probe_tx.expect("probe tx");
            tx.try_send(Ok((*id).into())).unwrap();
            let _ = eng.poll_wizard_probes_at(true, t);
            let _ = eng.on_circuit_at(&mk_circ(id, CircuitStatus::Built, "GENERAL", 3, ""), t + Duration::from_millis(300));
        }
        let t1 = t0 + Duration::from_millis(900);
        let cmd = eng.poll_wizard_probes_at(true, t1);
        let (onion_user, onion_tx, _) = cmd.spawn_onion_probe.expect("onion probe");
        let (web_user, web_tx, web_cancel) = cmd.spawn_web_probe.expect("web probe");
        // Each on its own circuit.
        assert_ne!(onion_user, web_user);
        let res = |ms| TtfbResult { host: String::new(), connect_ms: ms / 2, ttfb_ms: ms, status_code: Some(200) };
        onion_tx.send(Ok(res(1400))).unwrap();
        let _ = eng.poll_wizard_probes_at(true, t1 + Duration::from_millis(1400));
        // Done only when both answered.
        assert_eq!(eng.wizard.phase, WizardPhase::Probing);
        web_tx.send(Ok(res(900))).unwrap();
        let _ = eng.poll_wizard_probes_at(true, t1 + Duration::from_millis(1500));
        assert_eq!(eng.wizard.phase, WizardPhase::Done);
        assert_eq!(eng.wizard.last_onion_ttfb_ms, Some(1400));
        assert_eq!(eng.wizard.last_web_ttfb_ms, Some(900));
        assert_eq!(eng.wizard.web_probe.as_ref().and_then(|p| p.connect_ms), Some(450));

        // The next run keeps the previous result for comparison; cancelling stops the
        // request and restores it.
        eng.start_wizard_probe(true);
        assert_eq!(eng.wizard.before_web_ttfb_ms, Some(900));
        assert!(!web_cancel.load(Ordering::Relaxed));
        let _ = eng.cancel_wizard_probe();
        assert_eq!(eng.wizard.last_web_ttfb_ms, Some(900));

        // A failed web request counts as a failed check.
        eng.wizard.web_probe = Some(OnionTtfbProbe {
            started_at: t0,
            connect_ms: None,
            ttfb_ms: None,
            status_code: None,
            error: Some("TIMEOUT".into()),
            finished: true,
        });
        assert!(eng.wizard.has_failed_check());
    }

    #[test]
    fn a_run_without_the_comparison_forgets_the_previous_comparison() {
        let mut eng = DiagnosticsEngine::default();
        eng.wizard.last_web_ttfb_ms = Some(900);
        eng.start_wizard_probe(false);
        assert_eq!(eng.wizard.before_web_ttfb_ms, None);
        let _ = eng.cancel_wizard_probe();
        assert_eq!(eng.wizard.last_web_ttfb_ms, None);
    }

    #[test]
    fn custom_thresholds_control_anomaly_detection() {
        let mut eng = DiagnosticsEngine::default();
        let t0 = Instant::now();
        eng.on_build_timeout("COMPUTED", 6_000, 12_000, 0.2);
        eng.on_circuit_at(&mk_circ("1", CircuitStatus::Launched, "GENERAL", 0, ""), t0);
        eng.on_circuit_at(&mk_circ("1", CircuitStatus::Failed, "GENERAL", 1, "TIMEOUT"), t0);
        eng.on_stream_at(&mk_stream("d1", "FAILED", "0", "RESOLVEFAILED"), t0);
        eng.on_guard_at("$AAAA", "DOWN", t0);

        let mut circs = HashMap::new();
        circs.insert("10".into(), mk_circ("10", CircuitStatus::Built, "GENERAL", 3, ""));
        eng.on_stream_at(&mk_stream("s1", "FAILED", "10", "TIMEOUT"), t0);

        // Under defaults, none of the single-event counts trip anomalies.
        assert!(eng
            .evaluate_anomalies_at(true, Some(true), false, &circs, t0)
            .is_empty());

        // Lowering custom thresholds makes all four categories fire as configured.
        eng.set_thresholds(tcp_core::config::DiagnosticsThresholds {
            cbt_warn_ms: 5_000,
            cbt_recovery_warn_ms: 5_000,
            build_timeout_fails_with_cbt: 1,
            build_timeout_fails_burst: 5,
            dns_fail_count: 1,
            stalled_stream_fails: 1,
            guard_issue_count: 1,
            probe_slow_ms: 3_000,
            onion_ttfb_slow_ms: 4_000,
        });
        let anoms = eng.evaluate_anomalies_at(true, Some(true), false, &circs, t0);
        assert!(anoms.iter().any(|a| a.kind == AnomalyKind::StaleBuildTimeout));
        assert!(anoms.iter().any(|a| a.kind == AnomalyKind::DnsResolveFailures));
        assert!(anoms.iter().any(|a| a.kind == AnomalyKind::StalledCircuits));
        assert!(anoms.iter().any(|a| a.kind == AnomalyKind::GuardOrBridgeUnhealthy));
    }

    /// Feeds control-port lines exactly as Tor 0.4.8 writes them.
    fn feed(eng: &mut DiagnosticsEngine, lines: &[&str], now: Instant) {
        use tcp_core::control::{parse_async_event, ControlEvent};
        for l in lines {
            match parse_async_event(l).unwrap_or_else(|| panic!("not parsed: {l}")) {
                ControlEvent::Circuit(c) => {
                    eng.on_circuit_at(&c, now);
                }
                ControlEvent::Stream(s) => eng.on_stream_at(&s, now),
                ControlEvent::Guard { relay, status } => eng.on_guard_at(&relay, &status, now),
                ControlEvent::NetworkLiveness(up) => eng.on_liveness_at(up, now),
                other => panic!("unexpected event: {other:?}"),
            }
        }
    }

    fn circuits_of(list: &[CircuitInfo]) -> HashMap<String, CircuitInfo> {
        list.iter().map(|c| (c.id.clone(), c.clone())).collect()
    }

    fn streams_of(list: &[StreamInfo]) -> HashMap<String, StreamInfo> {
        list.iter().map(|s| (s.id.clone(), s.clone())).collect()
    }

    fn kinds(eng: &DiagnosticsEngine, circs: &HashMap<String, CircuitInfo>, now: Instant) -> Vec<AnomalyKind> {
        eng.evaluate_anomalies_at(true, Some(true), false, circs, now).iter().map(|a| a.kind).collect()
    }

    #[test]
    fn dns_failures_reported_by_the_exit_are_counted() {
        let t0 = Instant::now();
        let mut eng = DiagnosticsEngine::default();
        for i in 0..3 {
            let l = format!("650 STREAM {i} FAILED 0 example.com:443 REASON=END REMOTE_REASON=RESOLVEFAILED");
            feed(&mut eng, &[&l], t0);
        }
        assert_eq!(kinds(&eng, &HashMap::new(), t0), [AnomalyKind::DnsResolveFailures]);
    }

    #[test]
    fn onion_and_internal_address_failures_are_not_dns_failures() {
        let t0 = Instant::now();
        let mut eng = DiagnosticsEngine::default();
        for i in 0..6 {
            let onion = format!("650 STREAM {i} FAILED 0 ab***.onion:80 REASON=RESOLVEFAILED");
            let internal = format!("650 STREAM 1{i} FAILED 0 example.com:80 REASON=TORPROTOCOL");
            feed(&mut eng, &[&onion, &internal], t0);
        }
        assert_eq!(kinds(&eng, &HashMap::new(), t0), []);
    }

    #[test]
    fn only_circuit_side_timeouts_mark_a_circuit_as_stalled() {
        let t0 = Instant::now();
        let circs = circuits_of(&[mk_circ("10", CircuitStatus::Built, "GENERAL", 3, "")]);

        // The site refused, reset or never answered the exit: the circuit works.
        let mut eng = DiagnosticsEngine::default();
        for (i, r) in ["CONNECTREFUSED", "CONNRESET", "TIMEOUT", "NOROUTE"].iter().enumerate() {
            let l = format!("650 STREAM {i} FAILED 10 example.com:443 REASON=END REMOTE_REASON={r}");
            feed(&mut eng, &[&l], t0);
        }
        assert_eq!(kinds(&eng, &circs, t0), []);

        // No answer through the circuit: Tor detaches the stream with a local TIMEOUT.
        feed(&mut eng, &["650 STREAM 21 DETACHED 10 example.com:443 REASON=TIMEOUT"], t0);
        feed(&mut eng, &["650 STREAM 22 DETACHED 10 example.com:443 REASON=TIMEOUT"], t0);
        assert_eq!(kinds(&eng, &circs, t0), [AnomalyKind::StalledCircuits]);
    }

    #[test]
    fn auto_cleanup_never_touches_a_circuit_with_an_open_stream() {
        let t0 = Instant::now();
        let circs = circuits_of(&[mk_circ("10", CircuitStatus::Built, "GENERAL", 3, "")]);
        let stalled = || {
            let mut eng = DiagnosticsEngine::default();
            feed(&mut eng, &["650 STREAM 21 DETACHED 10 a.com:443 REASON=TIMEOUT"], t0);
            feed(&mut eng, &["650 STREAM 22 DETACHED 10 a.com:443 REASON=TIMEOUT"], t0);
            eng
        };
        for st in [
            "SUCCEEDED", "SENTCONNECT", "SENTRESOLVE", "REMAP", "XOFF_SENT", "XOFF_RECV", "XON_SENT", "XON_RECV",
            "NEW", "SOME_FUTURE_STATE",
        ] {
            let streams = streams_of(&[mk_stream("1", st, "10", "")]);
            let acts = stalled().poll_auto_heal_at(true, true, Some(true), &circs, &streams, t0);
            assert!(acts.is_empty(), "closed a circuit with a {st} stream");
        }
        for st in ["CLOSED", "FAILED", "DETACHED"] {
            let streams = streams_of(&[mk_stream("1", st, "10", "")]);
            let acts = stalled().poll_auto_heal_at(true, true, Some(true), &circs, &streams, t0);
            assert_eq!(acts.len(), 1, "{st}");
        }
    }

    #[test]
    fn auto_cleanup_keeps_both_legs_of_a_conflux_set_in_use() {
        let t0 = Instant::now();
        let circs = circuits_of(&[
            mk_circ("10", CircuitStatus::Built, "CONFLUX_LINKED", 3, ""),
            mk_circ("11", CircuitStatus::Built, "CONFLUX_LINKED", 3, ""),
        ]);
        let mut eng = DiagnosticsEngine::default();
        feed(&mut eng, &["650 STREAM 21 DETACHED 10 a.com:443 REASON=TIMEOUT"], t0);
        feed(&mut eng, &["650 STREAM 22 DETACHED 10 a.com:443 REASON=TIMEOUT"], t0);
        assert_eq!(kinds(&eng, &circs, t0), [AnomalyKind::StalledCircuits]);
        // The other leg (same exit) carries a download.
        let busy = streams_of(&[mk_stream("1", "SUCCEEDED", "11", "")]);
        assert!(eng.poll_auto_heal_at(true, true, Some(true), &circs, &busy, t0).is_empty());
        assert_eq!(eng.poll_auto_heal_at(true, true, Some(true), &circs, &HashMap::new(), t0).len(), 1);
    }

    #[test]
    fn auto_cleanup_never_resets_timeouts_or_dns() {
        let t0 = Instant::now();
        let mut eng = DiagnosticsEngine::default();
        eng.on_build_timeout("COMPUTED", 30_000, 60_000, 0.5);
        for i in 0..8 {
            let c = format!("650 CIRC {i} FAILED $AAAA~G,$BBBB~M PURPOSE=GENERAL REASON=TIMEOUT");
            let s = format!("650 STREAM {i} FAILED 0 example.com:443 REASON=RESOLVEFAILED");
            feed(&mut eng, &[&c, &s], t0);
        }
        assert!(eng
            .poll_auto_heal_at(true, true, Some(true), &HashMap::new(), &HashMap::new(), t0)
            .is_empty());
    }

    #[test]
    fn failures_past_the_first_hop_do_not_blame_the_entry() {
        let t0 = Instant::now();
        let mut eng = DiagnosticsEngine::default();
        // Tor lists only the hops that were reached: the entry answered here.
        for i in 0..3 {
            feed(&mut eng, &[&format!("650 CIRC {i} FAILED $AAAA~G PURPOSE=GENERAL REASON=DESTROYED")], t0);
        }
        // Not the entry's fault either: no path to try, or closed by this program.
        for (i, r) in ["NOPATH", "REQUESTED", "NOPATH"].iter().enumerate() {
            feed(&mut eng, &[&format!("650 CIRC 1{i} FAILED PURPOSE=GENERAL REASON={r}")], t0);
        }
        assert_eq!(kinds(&eng, &HashMap::new(), t0), []);
        assert_eq!(eng.guard_issues_at(t0).total(), 0);
        for i in 0..3 {
            feed(&mut eng, &[&format!("650 CIRC 2{i} FAILED PURPOSE=GENERAL REASON=CHANNEL_CLOSED")], t0);
        }
        assert_eq!(kinds(&eng, &HashMap::new(), t0), [AnomalyKind::GuardOrBridgeUnhealthy]);
    }

    #[test]
    fn failures_from_a_network_outage_are_forgotten_when_it_returns() {
        let t0 = Instant::now();
        let mut eng = DiagnosticsEngine::default();
        let circs = circuits_of(&[mk_circ("10", CircuitStatus::Built, "GENERAL", 3, "")]);
        feed(&mut eng, &["650 NETWORK_LIVENESS DOWN"], t0);
        for i in 0..5 {
            let c = format!("650 CIRC {i} FAILED PURPOSE=GENERAL REASON=TIMEOUT");
            let s = format!("650 STREAM {i} FAILED 0 example.com:443 REASON=RESOLVEFAILED");
            let d = format!("650 STREAM 1{i} DETACHED 10 example.com:443 REASON=TIMEOUT");
            feed(&mut eng, &[&c, &s, &d, "650 GUARD ENTRY $AAAA~G DOWN"], t0);
        }
        for i in 50..54 {
            feed(&mut eng, &[&format!("650 CIRC {i} LAUNCHED PURPOSE=GENERAL")], t0);
        }
        let t1 = t0 + Duration::from_secs(5);
        feed(&mut eng, &["650 NETWORK_LIVENESS UP"], t1);
        assert_eq!(kinds(&eng, &circs, t1), []);
        // Circuits launched during the outage may still fail after it.
        for i in 50..54 {
            feed(&mut eng, &[&format!("650 CIRC {i} FAILED PURPOSE=GENERAL REASON=TIMEOUT")], t1);
        }
        assert_eq!(kinds(&eng, &circs, t1), []);
    }

    #[test]
    fn only_circuits_from_before_a_policy_change_are_old() {
        let mut eng = DiagnosticsEngine::default();
        let old = mk_circ("10", CircuitStatus::Built, "CONFLUX_LINKED", 3, "");
        let new = mk_circ("11", CircuitStatus::Built, "GENERAL", 3, "");
        eng.note_strategy_changed(&circuits_of(std::slice::from_ref(&old)));
        let anoms =
            eng.evaluate_anomalies_at(true, Some(true), false, &circuits_of(&[old, new.clone()]), Instant::now());
        assert_eq!(anoms.len(), 1);
        match &anoms[0].action {
            DiagAction::CloseCircuits(ids) => assert_eq!(ids, &["10"]),
            other => panic!("{other:?}"),
        }
        assert_eq!(kinds(&eng, &circuits_of(&[new]), Instant::now()), []);
    }

    #[test]
    fn timeouts_raise_an_alert_when_they_are_most_of_the_builds() {
        let t0 = Instant::now();
        let built = |eng: &mut DiagnosticsEngine, n: usize| {
            for i in 0..n {
                feed(eng, &[&format!("650 CIRC 1{i} LAUNCHED PURPOSE=GENERAL"), &format!("650 CIRC 1{i} BUILT $A~a,$B~b,$C~c PURPOSE=GENERAL")], t0);
            }
        };
        let timed_out = |eng: &mut DiagnosticsEngine, n: usize| {
            for i in 0..n {
                feed(eng, &[&format!("650 CIRC 5{i} LAUNCHED PURPOSE=GENERAL"), &format!("650 CIRC 5{i} FAILED $A~a PURPOSE=GENERAL REASON=TIMEOUT")], t0);
            }
        };
        // Tor lets about one build in five time out: four of twenty-four is normal.
        let mut eng = DiagnosticsEngine::default();
        built(&mut eng, 20);
        timed_out(&mut eng, 4);
        assert_eq!(kinds(&eng, &HashMap::new(), t0), []);
        // Four of seven: most builds time out.
        let mut eng = DiagnosticsEngine::default();
        built(&mut eng, 3);
        timed_out(&mut eng, 4);
        assert_eq!(kinds(&eng, &HashMap::new(), t0), [AnomalyKind::StaleBuildTimeout]);
    }

    #[test]
    fn only_tor_timeouts_of_ordinary_circuits_count_as_build_timeouts() {
        let t0 = Instant::now();
        let mut eng = DiagnosticsEngine::default();
        eng.thresholds.build_timeout_fails_burst = 1;
        // Failures for other reasons, or with none given.
        for (i, r) in ["", "REASON=DESTROYED", "REASON=FINISHED"].iter().enumerate() {
            feed(&mut eng, &[&format!("650 CIRC {i} LAUNCHED PURPOSE=GENERAL"), &format!("650 CIRC {i} FAILED $A~a PURPOSE=GENERAL {r}")], t0);
        }
        assert_eq!(kinds(&eng, &HashMap::new(), t0), []);
        // The wizard's own test circuit timing out.
        eng.start_wizard_probe(false);
        let tx = eng.poll_wizard_probes_at(true, t0).spawn_probe_tx.expect("probe");
        tx.try_send(Ok("901".into())).unwrap();
        let _ = eng.poll_wizard_probes_at(true, t0);
        feed(&mut eng, &["650 CIRC 901 LAUNCHED PURPOSE=GENERAL", "650 CIRC 901 FAILED $A~a PURPOSE=GENERAL REASON=TIMEOUT"], t0);
        assert_eq!(kinds(&eng, &HashMap::new(), t0), []);
    }

    #[test]
    fn the_wizard_judges_the_entry_as_the_alert_does() {
        let t0 = Instant::now();
        let mut eng = DiagnosticsEngine::default();
        // Two guards down and two failures before the first hop: each below 3.
        feed(&mut eng, &["650 GUARD ENTRY $AAAA~G DOWN", "650 GUARD ENTRY $BBBB~H DOWN"], t0);
        for i in 0..2 {
            feed(&mut eng, &[&format!("650 CIRC {i} FAILED PURPOSE=GENERAL REASON=CHANNEL_CLOSED")], t0);
        }
        let th = eng.thresholds.sanitized();
        assert_eq!(kinds(&eng, &HashMap::new(), t0), []);
        let g = eng.guard_issues_at(t0);
        assert_eq!((g.downs, g.entry_failures), (2, 2));
        assert!(!g.reached(th.guard_issue_count));
        // Guard reports older than five minutes are left out.
        let later = t0 + GUARD_DOWN_WINDOW + Duration::from_secs(1);
        assert_eq!(eng.guard_issues_at(later).downs, 0);
        feed(&mut eng, &["650 GUARD ENTRY $CCCC~I DOWN"], t0);
        assert!(eng.guard_issues_at(t0).reached(th.guard_issue_count));
    }

    #[test]
    fn a_wizard_run_with_failed_checks_is_reported() {
        let t0 = Instant::now();
        let mut eng = DiagnosticsEngine::default();
        assert!(!eng.wizard.has_failed_check());
        eng.start_wizard_probe(false);
        for _ in 0..PROBE_COUNT {
            let tx = eng.poll_wizard_probes_at(true, t0).spawn_probe_tx.expect("probe");
            tx.try_send(Err("551 Couldn't start circuit".into())).unwrap();
            let _ = tx;
        }
        let _ = eng.poll_wizard_probes_at(true, t0);
        assert!(eng.wizard.has_failed_check());
        // A new run starts clean; a failed onion request alone counts too.
        let _ = eng.cancel_wizard_probe();
        assert!(!eng.wizard.has_failed_check());
        eng.wizard.onion_probe = Some(OnionTtfbProbe {
            started_at: t0,
            connect_ms: None,
            ttfb_ms: None,
            status_code: None,
            error: Some("timeout".into()),
            finished: true,
        });
        assert!(eng.wizard.has_failed_check());
    }
}

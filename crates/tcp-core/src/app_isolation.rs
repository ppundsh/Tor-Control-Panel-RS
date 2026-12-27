//! Separate circuits per local program. With `__LeaveStreamsUnattached` set, every new
//! stream waits for the controller: streams without SOCKS credentials go to a circuit
//! of their own program (built with `EXTENDCIRCUIT 0`, so Tor still picks the path);
//! streams with credentials (Tor Browser isolates per site that way), `.onion` and
//! Tor's own streams are handed back to Tor (`ATTACHSTREAM <id> 0`).
//!
//! The same option names the program behind a refused connection: Tor refuses Tor
//! traffic right after it reports the stream, and the connection is gone before its
//! program can be looked up. After such a refusal new streams wait for a while, only
//! until the lookup is done ([`AppIsolation::on_refused`]).
//!
//! This is a state machine without I/O: the control connection feeds it Tor's events
//! and replies, and sends the [`IsoAction`]s it returns.
use crate::models::{CircuitStatus, StreamInfo};
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

/// Group for streams whose program could not be found.
pub const UNKNOWN_APP: &str = "?";
/// Programs with a circuit of their own at the same time.
pub const MAX_APPS: usize = 64;
/// Streams followed at the same time.
pub const MAX_STREAMS: usize = 4096;
/// Circuits a stream may be tried on before it is closed.
pub const MAX_ATTEMPTS: u8 = 3;
/// Failed builds in a row before a program's waiting streams are closed.
pub const MAX_BUILD_FAILURES: u8 = 3;
/// How long new streams wait for the lookup after the last refused one.
pub const HOLD_AFTER_REFUSAL: Duration = Duration::from_secs(600);
/// Streams set aside before Tor read the command that ends the hold are handed back.
const HOLD_GRACE: Duration = Duration::from_secs(5);
const MAX_RETIRED: usize = 512;
const MAX_HANDED_BACK: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IsoAction {
    /// `ATTACHSTREAM <stream> <circuit>`; circuit "0" hands the stream back to Tor.
    Attach { stream: String, circuit: String },
    /// `EXTENDCIRCUIT 0` for this program; the reply goes to [`AppIsolation::on_built`].
    Build { app: String },
    /// `GETINFO stream-status`: whether another stream got onto the new circuit before
    /// the program's streams; the answer goes to [`AppIsolation::on_checked`].
    Check { circuit: String },
    /// `CLOSESTREAM <stream> 1`: no usable circuit for it.
    Close { stream: String },
    /// `CLOSECIRCUIT <id> IfUnused`: a circuit no longer given new streams.
    CloseCircuitIfUnused(String),
    /// `SETCONF __LeaveStreamsUnattached=0|1`.
    LeaveUnattached(bool),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IsoOptions {
    /// `IsolateDestAddr` / `IsolateDestPort` from the settings, kept within a program.
    pub dest_addr: bool,
    pub dest_port: bool,
    /// `MaxCircuitDirtiness`: how long a circuit takes new streams after its first one.
    pub max_dirtiness: Duration,
}

impl Default for IsoOptions {
    fn default() -> Self {
        Self { dest_addr: false, dest_port: false, max_dirtiness: Duration::from_secs(600) }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Circ {
    /// `EXTENDCIRCUIT` sent, no id yet.
    Launching,
    Building(String),
    Checking(String),
    Ready { id: String, first_use: Option<Instant> },
}

#[derive(Debug)]
struct App {
    circ: Option<Circ>,
    waiting: VecDeque<String>,
    failures: u8,
    last_used: Instant,
}

#[derive(Debug)]
struct Tracked {
    app: String,
    attempts: u8,
}

#[derive(Debug, Default)]
pub struct AppIsolation {
    enabled: bool,
    synced: bool,
    opts: IsoOptions,
    apps: HashMap<String, App>,
    streams: HashMap<String, Tracked>,
    /// Circuit id -> program, for circuits being built, checked or in use.
    circ_owner: HashMap<String, String>,
    retired: HashSet<String>,
    handed_back: HashSet<String>,
    /// Without isolation, streams wait for the lookup until then.
    hold_until: Option<Instant>,
    grace_until: Option<Instant>,
    /// New streams seen before the first [`AppIsolation::set_enabled`].
    early: Vec<StreamInfo>,
}

fn is_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 16 && s.bytes().all(|b| b.is_ascii_digit())
}

fn split_target(target: &str) -> (&str, &str) {
    target.rsplit_once(':').unwrap_or((target, ""))
}

impl AppIsolation {
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// Turns the feature on or off (the first call always sets Tor's option).
    pub fn set_enabled(&mut self, on: bool, opts: IsoOptions) -> Vec<IsoAction> {
        let changed = on != self.enabled || !self.synced;
        self.synced = true;
        let early = std::mem::take(&mut self.early);
        self.opts = opts;
        if !changed {
            return Vec::new();
        }
        self.enabled = on;
        let mut out = Vec::new();
        if !on {
            let mut apps: Vec<_> = self.apps.drain().collect();
            apps.sort_by(|a, b| a.0.cmp(&b.0));
            for (_, app) in &apps {
                out.extend(app.waiting.iter().map(|s| IsoAction::Attach { stream: s.clone(), circuit: "0".into() }));
            }
            for (_, app) in apps {
                if let Some(id) = app.circ.and_then(|c| circ_id(&c).map(str::to_string)) {
                    out.push(IsoAction::CloseCircuitIfUnused(id));
                }
            }
            self.streams.clear();
            self.circ_owner.clear();
            self.retired.clear();
            self.handed_back.clear();
        }
        if self.hold_until.is_none() {
            out.push(IsoAction::LeaveUnattached(on));
        }
        // Tor may still set streams aside until it reads the command, also when the
        // option was left on by an earlier control connection.
        let now = Instant::now();
        self.grace_until = (!on).then_some(now + HOLD_GRACE);
        for st in early {
            out.extend(self.on_stream(&st, Some(st.source_app.as_str()), now));
        }
        out
    }

    /// Tor refused a stream as Tor traffic sent through Tor.
    pub fn on_refused(&mut self, now: Instant) -> Vec<IsoAction> {
        let holding = self.hold_until.replace(now + HOLD_AFTER_REFUSAL).is_some();
        if holding || self.enabled {
            return Vec::new();
        }
        vec![IsoAction::LeaveUnattached(true)]
    }

    /// Ends the hold when its time is over.
    pub fn tick(&mut self, now: Instant) -> Vec<IsoAction> {
        if self.hold_until.is_none_or(|t| now < t) {
            return Vec::new();
        }
        self.hold_until = None;
        if self.enabled {
            return Vec::new();
        }
        self.grace_until = Some(now + HOLD_GRACE);
        vec![IsoAction::LeaveUnattached(false)]
    }

    /// New identity: circuits in use take no new streams.
    pub fn new_identity(&mut self) -> Vec<IsoAction> {
        let mut out = Vec::new();
        let mut keys: Vec<String> = self.apps.keys().cloned().collect();
        keys.sort();
        for k in keys {
            let app = self.apps.get_mut(&k).expect("key exists");
            if let Some(Circ::Ready { id, .. }) | Some(Circ::Checking(id)) = app.circ.clone() {
                let rebuild = !app.waiting.is_empty();
                app.circ = rebuild.then_some(Circ::Launching);
                self.circ_owner.remove(&id);
                self.retire(&id, &mut out);
                if rebuild {
                    out.push(IsoAction::Build { app: k.clone() });
                }
            }
        }
        out
    }

    /// A STREAM event; `source` is the program at the application end (new streams).
    pub fn on_stream(&mut self, st: &StreamInfo, source: Option<&str>, now: Instant) -> Vec<IsoAction> {
        let mut out = Vec::new();
        if !is_id(&st.id) {
            return out;
        }
        if !self.synced {
            let new = matches!(st.status.as_str(), "NEW" | "NEWRESOLVE");
            if new && self.early.len() < MAX_STREAMS && self.early.iter().all(|e| e.id != st.id) {
                self.early.push(st.clone());
            } else if matches!(st.status.as_str(), "CLOSED" | "FAILED") {
                self.early.retain(|e| e.id != st.id);
            }
            return out;
        }
        if !self.enabled {
            let held = self.hold_until.is_some() || self.grace_until.is_some_and(|t| now < t);
            if held && matches!(st.status.as_str(), "NEW" | "NEWRESOLVE" | "DETACHED") {
                out.push(IsoAction::Attach { stream: st.id.clone(), circuit: "0".into() });
            }
            return out;
        }
        match st.status.as_str() {
            "NEW" | "NEWRESOLVE" => {
                if self.streams.contains_key(&st.id) {
                    return out;
                }
                let (host, port) = split_target(&st.target);
                let hand_back = !st.socks_username.is_empty()
                    || host.to_ascii_lowercase().ends_with(".onion")
                    || !matches!(st.purpose.as_str(), "" | "USER" | "DNS_REQUEST");
                if hand_back {
                    self.hand_back(&st.id, &mut out);
                    return out;
                }
                if self.streams.len() >= MAX_STREAMS {
                    out.push(IsoAction::Close { stream: st.id.clone() });
                    return out;
                }
                let mut key = source.map(str::to_lowercase).filter(|s| !s.is_empty()).unwrap_or_else(|| UNKNOWN_APP.into());
                if self.opts.dest_addr {
                    key = format!("{key}|{}", host.to_ascii_lowercase());
                }
                if self.opts.dest_port {
                    key = format!("{key}|{port}");
                }
                if !self.apps.contains_key(&key) && !self.make_room(&mut out) {
                    out.push(IsoAction::Close { stream: st.id.clone() });
                    return out;
                }
                self.streams.insert(st.id.clone(), Tracked { app: key.clone(), attempts: 0 });
                self.dispatch(&key, &st.id, now, &mut out);
            }
            "DETACHED" => {
                let Some(t) = self.streams.get_mut(&st.id) else {
                    // Tor's own or a handed-back stream: it waits for us now as well.
                    self.hand_back(&st.id, &mut out);
                    return out;
                };
                t.attempts += 1;
                let (app, attempts) = (t.app.clone(), t.attempts);
                self.drop_app_circuit(&app, &st.circuit_id, &mut out);
                if attempts >= MAX_ATTEMPTS {
                    self.forget_stream(&st.id);
                    out.push(IsoAction::Close { stream: st.id.clone() });
                } else {
                    self.dispatch(&app, &st.id, now, &mut out);
                }
            }
            "CLOSED" | "FAILED" => {
                self.handed_back.remove(&st.id);
                self.forget_stream(&st.id);
                if self.retired.contains(&st.circuit_id) {
                    out.push(IsoAction::CloseCircuitIfUnused(st.circuit_id.clone()));
                }
            }
            _ => {
                // A stream we did not put there on a program's circuit: Tor attached it
                // (a handed-back stream), so the circuit is shared and takes no more.
                if let Some(owner) = self.circ_owner.get(&st.circuit_id).cloned() {
                    let ours = self.streams.get(&st.id).is_some_and(|t| t.app == owner);
                    if !ours {
                        self.drop_app_circuit(&owner, &st.circuit_id.clone(), &mut out);
                    }
                }
            }
        }
        out
    }

    /// Reply to a [`IsoAction::Build`]: the new circuit's id, or the error.
    pub fn on_built(&mut self, app: &str, res: Result<String, ()>) -> Vec<IsoAction> {
        let mut out = Vec::new();
        if !self.enabled {
            if let Ok(id) = res.ok().filter(|id| is_id(id)).ok_or(()) {
                out.push(IsoAction::CloseCircuitIfUnused(id));
            }
            return out;
        }
        let Some(a) = self.apps.get_mut(app) else {
            return out;
        };
        if a.circ != Some(Circ::Launching) {
            return out;
        }
        match res {
            Ok(id) if is_id(&id) => {
                a.circ = Some(Circ::Building(id.clone()));
                self.circ_owner.insert(id, app.to_string());
            }
            _ => self.build_failed(app, &mut out),
        }
        out
    }

    /// A CIRC event.
    pub fn on_circuit(&mut self, id: &str, status: CircuitStatus) -> Vec<IsoAction> {
        let mut out = Vec::new();
        if matches!(status, CircuitStatus::Closed | CircuitStatus::Failed) {
            self.retired.remove(id);
        }
        let Some(owner) = self.circ_owner.get(id).cloned() else {
            return out;
        };
        let Some(app) = self.apps.get_mut(&owner) else {
            return out;
        };
        match status {
            CircuitStatus::Built if app.circ == Some(Circ::Building(id.to_string())) => {
                app.circ = Some(Circ::Checking(id.to_string()));
                out.push(IsoAction::Check { circuit: id.to_string() });
            }
            CircuitStatus::Closed | CircuitStatus::Failed => {
                self.circ_owner.remove(id);
                let building = matches!(&app.circ, Some(Circ::Building(c)) | Some(Circ::Checking(c)) if c == id);
                let ready = matches!(&app.circ, Some(Circ::Ready { id: c, .. }) if c == id);
                if building {
                    self.build_failed(&owner, &mut out);
                } else if ready {
                    app.circ = None;
                    if !app.waiting.is_empty() {
                        app.circ = Some(Circ::Launching);
                        out.push(IsoAction::Build { app: owner });
                    }
                }
            }
            _ => {}
        }
        out
    }

    /// Reply to a [`IsoAction::Check`]: whether a stream was already on the circuit.
    pub fn on_checked(&mut self, id: &str, foreign: bool, now: Instant) -> Vec<IsoAction> {
        let mut out = Vec::new();
        let Some(owner) = self.circ_owner.get(id).cloned() else {
            return out;
        };
        let Some(app) = self.apps.get_mut(&owner) else {
            return out;
        };
        if app.circ != Some(Circ::Checking(id.to_string())) {
            return out;
        }
        if foreign {
            app.circ = Some(Circ::Launching);
            self.circ_owner.remove(id);
            self.retire(id, &mut out);
            out.push(IsoAction::Build { app: owner });
            return out;
        }
        app.failures = 0;
        let waiting: Vec<String> = app.waiting.drain(..).collect();
        app.circ = Some(Circ::Ready { id: id.to_string(), first_use: (!waiting.is_empty()).then_some(now) });
        out.extend(waiting.into_iter().map(|s| IsoAction::Attach { stream: s, circuit: id.to_string() }));
        out
    }

    /// An `ATTACHSTREAM` was refused (`code` is Tor's reply code).
    pub fn on_attach_failed(&mut self, stream: &str, circuit: &str, code: &str) -> Vec<IsoAction> {
        let mut out = Vec::new();
        if circuit == "0" {
            self.handed_back.remove(stream);
            return out;
        }
        // 552: no such stream; 555: not waiting for the controller.
        if matches!(code, "552" | "555") {
            self.forget_stream(stream);
            return out;
        }
        let Some(t) = self.streams.get_mut(stream) else {
            return out;
        };
        t.attempts += 1;
        let (app, attempts) = (t.app.clone(), t.attempts);
        self.drop_app_circuit(&app, circuit, &mut out);
        if attempts >= MAX_ATTEMPTS {
            self.forget_stream(stream);
            out.push(IsoAction::Close { stream: stream.to_string() });
        } else {
            self.dispatch(&app, stream, Instant::now(), &mut out);
        }
        out
    }

    fn forget_stream(&mut self, id: &str) {
        if let Some(t) = self.streams.remove(id) {
            if let Some(app) = self.apps.get_mut(&t.app) {
                app.waiting.retain(|s| s != id);
            }
        }
    }

    fn hand_back(&mut self, stream: &str, out: &mut Vec<IsoAction>) {
        if self.handed_back.len() >= MAX_HANDED_BACK {
            self.handed_back.clear();
        }
        self.handed_back.insert(stream.to_string());
        out.push(IsoAction::Attach { stream: stream.to_string(), circuit: "0".into() });
    }

    fn retire(&mut self, id: &str, out: &mut Vec<IsoAction>) {
        if self.retired.len() >= MAX_RETIRED {
            self.retired.clear();
        }
        self.retired.insert(id.to_string());
        out.push(IsoAction::CloseCircuitIfUnused(id.to_string()));
    }

    /// The program's circuit `id` takes no new streams.
    fn drop_app_circuit(&mut self, app: &str, id: &str, out: &mut Vec<IsoAction>) {
        let Some(a) = self.apps.get_mut(app) else {
            return;
        };
        if a.circ.as_ref().and_then(circ_id) == Some(id) {
            a.circ = None;
            self.circ_owner.remove(id);
            self.retire(id, out);
        }
    }

    fn dispatch(&mut self, key: &str, stream: &str, now: Instant, out: &mut Vec<IsoAction>) {
        let max = self.opts.max_dirtiness;
        let app = self.apps.entry(key.to_string()).or_insert_with(|| App {
            circ: None,
            waiting: VecDeque::new(),
            failures: 0,
            last_used: now,
        });
        app.last_used = now;
        if let Some(Circ::Ready { id, first_use }) = &mut app.circ {
            let fresh = first_use.is_none_or(|t| now.saturating_duration_since(t) < max);
            if fresh {
                first_use.get_or_insert(now);
                out.push(IsoAction::Attach { stream: stream.to_string(), circuit: id.clone() });
                return;
            }
            let id = id.clone();
            app.circ = None;
            self.circ_owner.remove(&id);
            self.retire(&id, out);
        }
        let app = self.apps.get_mut(key).expect("inserted above");
        if !app.waiting.iter().any(|s| s == stream) {
            app.waiting.push_back(stream.to_string());
        }
        if app.circ.is_none() {
            app.circ = Some(Circ::Launching);
            out.push(IsoAction::Build { app: key.to_string() });
        }
    }

    fn build_failed(&mut self, key: &str, out: &mut Vec<IsoAction>) {
        let Some(app) = self.apps.get_mut(key) else {
            return;
        };
        if let Some(id) = app.circ.as_ref().and_then(circ_id) {
            self.circ_owner.remove(id);
        }
        app.failures += 1;
        if app.failures >= MAX_BUILD_FAILURES || app.waiting.is_empty() {
            app.circ = None;
            app.failures = 0;
            for s in app.waiting.drain(..) {
                self.streams.remove(&s);
                out.push(IsoAction::Close { stream: s });
            }
        } else {
            app.circ = Some(Circ::Launching);
            out.push(IsoAction::Build { app: key.to_string() });
        }
    }

    /// Frees a program slot (the least recently used one with nothing waiting).
    fn make_room(&mut self, out: &mut Vec<IsoAction>) -> bool {
        if self.apps.len() < MAX_APPS {
            return true;
        }
        let victim = self
            .apps
            .iter()
            .filter(|(_, a)| a.waiting.is_empty() && !matches!(a.circ, Some(Circ::Launching | Circ::Building(_) | Circ::Checking(_))))
            .min_by_key(|(_, a)| a.last_used)
            .map(|(k, _)| k.clone());
        let Some(k) = victim else {
            return false;
        };
        if let Some(Circ::Ready { id, .. }) = self.apps.remove(&k).and_then(|a| a.circ) {
            self.circ_owner.remove(&id);
            self.retire(&id, out);
        }
        self.streams.retain(|_, t| t.app != k);
        true
    }
}

fn circ_id(c: &Circ) -> Option<&str> {
    match c {
        Circ::Launching => None,
        Circ::Building(id) | Circ::Checking(id) | Circ::Ready { id, .. } => Some(id),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{CircuitStatus, StreamInfo};

    fn opts() -> IsoOptions {
        IsoOptions { dest_addr: false, dest_port: false, max_dirtiness: Duration::from_secs(600) }
    }
    fn st(id: &str, status: &str, circ: &str, target: &str, user: &str) -> StreamInfo {
        StreamInfo {
            id: id.into(),
            circuit_id: circ.into(),
            status: status.into(),
            target: target.into(),
            purpose: "USER".into(),
            source_addr: String::new(),
            protocol: "SOCKS5".into(),
            bytes_read: 0,
            bytes_written: 0,
            socks_username: user.into(),
            reason: String::new(),
            remote_reason: String::new(),
            source_app: String::new(),
        }
    }
    fn attach(s: &str, c: &str) -> IsoAction {
        IsoAction::Attach { stream: s.into(), circuit: c.into() }
    }
    /// Enabled, one app circuit "10" ready for app A.
    fn ready(now: Instant) -> AppIsolation {
        let mut iso = AppIsolation::default();
        assert_eq!(iso.set_enabled(true, opts()), vec![IsoAction::LeaveUnattached(true)]);
        assert_eq!(iso.on_stream(&st("1", "NEW", "0", "a.com:443", ""), Some("C:\\A.exe"), now), vec![IsoAction::Build { app: "c:\\a.exe".into() }]);
        assert_eq!(iso.on_built("c:\\a.exe", Ok("10".into())), vec![]);
        assert_eq!(iso.on_circuit("10", CircuitStatus::Built), vec![IsoAction::Check { circuit: "10".into() }]);
        assert_eq!(iso.on_checked("10", false, now), vec![attach("1", "10")]);
        iso
    }

    #[test]
    fn off_does_nothing() {
        let mut iso = AppIsolation::default();
        let now = Instant::now();
        assert!(iso.on_stream(&st("1", "NEW", "0", "a.com:443", ""), Some("C:\\A.exe"), now).is_empty());
        assert!(iso.on_stream(&st("1", "DETACHED", "5", "a.com:443", ""), None, now).is_empty());
        assert!(iso.on_circuit("5", CircuitStatus::Built).is_empty());
    }

    #[test]
    fn each_program_gets_its_own_circuit_and_keeps_it() {
        let now = Instant::now();
        let mut iso = ready(now);
        assert_eq!(iso.on_stream(&st("2", "NEW", "0", "b.com:80", ""), Some("c:\\a.exe"), now), vec![attach("2", "10")]);
        assert_eq!(iso.on_stream(&st("3", "NEW", "0", "b.com:80", ""), Some("C:\\B.exe"), now), vec![IsoAction::Build { app: "c:\\b.exe".into() }]);
        // Unknown source: a group of its own, never another program's circuit.
        assert_eq!(iso.on_stream(&st("4", "NEWRESOLVE", "0", "b.com:0", ""), None, now), vec![IsoAction::Build { app: UNKNOWN_APP.into() }]);
        // A second stream of B waits for B's circuit instead of building another.
        assert!(iso.on_stream(&st("5", "NEW", "0", "c.com:80", ""), Some("C:\\B.exe"), now).is_empty());
        iso.on_built("c:\\b.exe", Ok("11".into()));
        iso.on_circuit("11", CircuitStatus::Built);
        assert_eq!(iso.on_checked("11", false, now), vec![attach("3", "11"), attach("5", "11")]);
    }

    #[test]
    fn credentials_onion_and_tor_internal_streams_go_back_to_tor() {
        let now = Instant::now();
        let mut iso = ready(now);
        assert_eq!(iso.on_stream(&st("7", "NEW", "0", "a.com:443", "a.com"), Some("c:\\tb\\firefox.exe"), now), vec![attach("7", "0")]);
        assert_eq!(iso.on_stream(&st("8", "NEW", "0", "abc.onion:80", ""), Some("c:\\a.exe"), now), vec![attach("8", "0")]);
        let mut dir = st("9", "NEW", "0", "x:1", "");
        dir.purpose = "DIR_FETCH".into();
        assert_eq!(iso.on_stream(&dir, None, now), vec![attach("9", "0")]);
        // A handed-back stream that Tor detaches waits for the controller again.
        assert_eq!(iso.on_stream(&st("7", "DETACHED", "12", "a.com:443", ""), None, now), vec![attach("7", "0")]);
    }

    #[test]
    fn a_circuit_someone_else_got_first_is_not_used() {
        let now = Instant::now();
        let mut iso = AppIsolation::default();
        iso.set_enabled(true, opts());
        iso.on_stream(&st("1", "NEW", "0", "a.com:443", ""), Some("a"), now);
        iso.on_built("a", Ok("10".into()));
        iso.on_circuit("10", CircuitStatus::Built);
        assert_eq!(
            iso.on_checked("10", true, now),
            vec![IsoAction::CloseCircuitIfUnused("10".into()), IsoAction::Build { app: "a".into() }]
        );
        // Seen after attaching: the circuit is not used for new streams.
        let mut iso = ready(now);
        assert!(iso.on_stream(&st("1", "SENTCONNECT", "10", "a.com:443", ""), None, now).is_empty());
        assert_eq!(iso.on_stream(&st("50", "SENTCONNECT", "10", "z.com:443", ""), None, now), vec![IsoAction::CloseCircuitIfUnused("10".into())]);
        assert_eq!(iso.on_stream(&st("2", "NEW", "0", "b.com:80", ""), Some("a"), now), vec![IsoAction::Build { app: "a".into() }]);
    }

    #[test]
    fn a_detached_stream_moves_to_a_new_circuit_and_gives_up_after_three_tries() {
        let now = Instant::now();
        let mut iso = ready(now);
        let mut c = 10;
        for _ in 1..MAX_ATTEMPTS {
            assert_eq!(
                iso.on_stream(&st("1", "DETACHED", &c.to_string(), "a.com:25", ""), None, now),
                vec![IsoAction::CloseCircuitIfUnused(c.to_string()), IsoAction::Build { app: "c:\\a.exe".into() }]
            );
            c += 1;
            iso.on_built("c:\\a.exe", Ok(c.to_string()));
            iso.on_circuit(&c.to_string(), CircuitStatus::Built);
            assert_eq!(iso.on_checked(&c.to_string(), false, now), vec![attach("1", &c.to_string())]);
        }
        let last = iso.on_stream(&st("1", "DETACHED", &c.to_string(), "a.com:25", ""), None, now);
        assert_eq!(last.last(), Some(&IsoAction::Close { stream: "1".into() }));
    }

    #[test]
    fn failed_builds_retry_then_close_the_waiting_streams() {
        let now = Instant::now();
        let mut iso = AppIsolation::default();
        iso.set_enabled(true, opts());
        iso.on_stream(&st("1", "NEW", "0", "a.com:443", ""), Some("a"), now);
        for i in 1..MAX_BUILD_FAILURES {
            assert_eq!(iso.on_built("a", Err(())), vec![IsoAction::Build { app: "a".into() }], "try {i}");
        }
        iso.on_built("a", Ok("10".into()));
        assert_eq!(iso.on_circuit("10", CircuitStatus::Failed), vec![IsoAction::Close { stream: "1".into() }]);
        // The program can try again later.
        assert_eq!(iso.on_stream(&st("2", "NEW", "0", "a.com:443", ""), Some("a"), now), vec![IsoAction::Build { app: "a".into() }]);
    }

    #[test]
    fn circuits_age_out_and_new_identity_drops_them() {
        let now = Instant::now();
        let mut iso = ready(now);
        let later = now + Duration::from_secs(601);
        assert_eq!(
            iso.on_stream(&st("2", "NEW", "0", "b.com:80", ""), Some("c:\\a.exe"), later),
            vec![IsoAction::CloseCircuitIfUnused("10".into()), IsoAction::Build { app: "c:\\a.exe".into() }]
        );
        let mut iso = ready(now);
        assert_eq!(iso.new_identity(), vec![IsoAction::CloseCircuitIfUnused("10".into())]);
        assert_eq!(iso.on_stream(&st("2", "NEW", "0", "b.com:80", ""), Some("c:\\a.exe"), now), vec![IsoAction::Build { app: "c:\\a.exe".into() }]);
        // A retired circuit is closed once its last stream ends.
        assert_eq!(iso.on_stream(&st("1", "CLOSED", "10", "a.com:443", ""), None, now), vec![IsoAction::CloseCircuitIfUnused("10".into())]);
    }

    #[test]
    fn destination_isolation_settings_split_a_program_further() {
        let now = Instant::now();
        let mut iso = AppIsolation::default();
        iso.set_enabled(true, IsoOptions { dest_addr: true, dest_port: true, ..opts() });
        assert_eq!(iso.on_stream(&st("1", "NEW", "0", "a.com:443", ""), Some("a"), now), vec![IsoAction::Build { app: "a|a.com|443".into() }]);
        assert_eq!(iso.on_stream(&st("2", "NEW", "0", "a.com:80", ""), Some("a"), now), vec![IsoAction::Build { app: "a|a.com|80".into() }]);
    }

    #[test]
    fn after_a_refusal_new_streams_wait_only_for_their_source() {
        let t0 = Instant::now();
        let mut iso = AppIsolation::default();
        iso.set_enabled(false, opts());
        assert_eq!(iso.on_refused(t0), vec![IsoAction::LeaveUnattached(true)]);
        // Every kind of stream goes straight back to Tor, also after Tor detached it.
        for (id, status, target, user) in
            [("1", "NEW", "a.com:443", ""), ("2", "NEW", "b.com:443", "u"), ("3", "NEWRESOLVE", "c.com:0", ""), ("1", "DETACHED", "a.com:443", "")]
        {
            assert_eq!(iso.on_stream(&st(id, status, "0", target, user), Some("C:\\A.exe"), t0), vec![attach(id, "0")]);
        }
        assert_eq!(iso.on_stream(&st("1", "SUCCEEDED", "4", "a.com:443", ""), None, t0), vec![]);
        // Another refusal extends the time without a second command.
        let t1 = t0 + HOLD_AFTER_REFUSAL - Duration::from_secs(1);
        assert_eq!(iso.on_refused(t1), vec![]);
        assert_eq!(iso.tick(t0 + HOLD_AFTER_REFUSAL), vec![]);
        let end = t1 + HOLD_AFTER_REFUSAL;
        assert_eq!(iso.tick(end), vec![IsoAction::LeaveUnattached(false)]);
        assert_eq!(iso.tick(end), vec![]);
        // A stream Tor set aside before it read the command is still handed back.
        assert_eq!(iso.on_stream(&st("8", "NEW", "0", "a.com:443", ""), None, end), vec![attach("8", "0")]);
        assert_eq!(iso.on_stream(&st("9", "NEW", "0", "a.com:443", ""), None, end + Duration::from_secs(60)), vec![]);
    }

    #[test]
    fn a_stream_set_aside_while_isolation_is_turned_off_goes_back_to_tor() {
        let now = Instant::now();
        let mut iso = ready(now);
        iso.set_enabled(false, opts());
        // Tor reported it before it read the command.
        assert_eq!(iso.on_stream(&st("7", "NEW", "0", "a.com:443", ""), None, now), vec![attach("7", "0")]);
    }

    #[test]
    fn holding_after_a_refusal_and_isolation_share_the_option() {
        let t0 = Instant::now();
        // With isolation on, streams wait anyway and keep going to their program's circuit.
        let mut iso = ready(t0);
        assert_eq!(iso.on_refused(t0), vec![]);
        assert_eq!(iso.on_stream(&st("2", "NEW", "0", "b.com:443", ""), Some("C:\\A.exe"), t0), vec![attach("2", "10")]);
        // Turned off during the hold: the option stays until the hold ends.
        assert!(!iso.set_enabled(false, opts()).contains(&IsoAction::LeaveUnattached(false)));
        assert_eq!(iso.on_stream(&st("3", "NEW", "0", "b.com:443", ""), None, t0), vec![attach("3", "0")]);
        assert_eq!(iso.tick(t0 + HOLD_AFTER_REFUSAL), vec![IsoAction::LeaveUnattached(false)]);
        // The end of a hold leaves the option to isolation.
        let mut iso = ready(t0);
        iso.on_refused(t0);
        assert_eq!(iso.tick(t0 + HOLD_AFTER_REFUSAL), vec![]);
    }

    #[test]
    fn turning_off_hands_every_waiting_stream_back_to_tor() {
        let now = Instant::now();
        let mut iso = ready(now);
        iso.on_stream(&st("2", "NEW", "0", "b.com:80", ""), Some("b"), now);
        assert_eq!(
            iso.set_enabled(false, opts()),
            vec![attach("2", "0"), IsoAction::CloseCircuitIfUnused("10".into()), IsoAction::LeaveUnattached(false)]
        );
        let later = Instant::now() + HOLD_GRACE;
        assert!(iso.on_stream(&st("3", "NEW", "0", "b.com:80", ""), Some("b"), later).is_empty());
        // Unchanged state: nothing to send.
        assert!(iso.set_enabled(false, opts()).is_empty());
    }

    #[test]
    fn failed_attach_commands() {
        let now = Instant::now();
        let mut iso = ready(now);
        // Stream already gone.
        assert!(iso.on_attach_failed("1", "10", "552").is_empty());
        assert!(iso.on_attach_failed("99", "0", "551").is_empty());
    }

    #[test]
    fn non_numeric_ids_from_tor_are_ignored() {
        let now = Instant::now();
        let mut iso = AppIsolation::default();
        iso.set_enabled(true, opts());
        assert!(iso.on_stream(&st("1 x", "NEW", "0", "a:1", ""), Some("a"), now).is_empty());
        assert!(iso.on_stream(&st("", "NEW", "0", "a:1", ""), Some("a"), now).is_empty());
        assert!(iso.on_built("a", Ok("1\r\nSIGNAL HALT".into())).is_empty());
    }

    #[test]
    fn random_event_sequences_keep_programs_apart() {
        let mut seed = 0x9e37_79b9u32;
        let mut rnd = |n: u32| {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed % n
        };
        let start = Instant::now();
        let statuses = ["NEW", "NEWRESOLVE", "DETACHED", "SENTCONNECT", "SUCCEEDED", "CLOSED", "FAILED"];
        let cstat = [CircuitStatus::Built, CircuitStatus::Failed, CircuitStatus::Closed, CircuitStatus::Launched];
        for _round in 0..200 {
            let mut iso = AppIsolation::default();
            iso.set_enabled(true, opts());
            let mut stream_app: std::collections::HashMap<String, String> = Default::default();
            for step in 0u64..300 {
                let now = start + Duration::from_secs(step * 7);
                let sid = (1 + rnd(30)).to_string();
                let cid = (1 + rnd(12)).to_string();
                let app = format!("p{}", rnd(4));
                let acts = match rnd(8) {
                    0..=2 => {
                        let s = st(&sid, statuses[rnd(7) as usize], if rnd(2) == 0 { "0" } else { &cid }, "h.com:80", if rnd(6) == 0 { "u" } else { "" });
                        if s.status.starts_with("NEW") && s.socks_username.is_empty() && !iso.streams.contains_key(&sid) {
                            stream_app.insert(sid.clone(), app.clone());
                        }
                        iso.on_stream(&s, Some(&app), now)
                    }
                    3 => iso.on_circuit(&cid, cstat[rnd(4) as usize]),
                    4 => iso.on_built(&app, if rnd(3) == 0 { Err(()) } else { Ok(cid.clone()) }),
                    5 => iso.on_checked(&cid, rnd(4) == 0, now),
                    6 => iso.on_attach_failed(&sid, &cid, ["551", "552", "555"][rnd(3) as usize]),
                    _ => if rnd(10) == 0 { iso.new_identity() } else { iso.set_enabled(true, opts()) },
                };
                assert!(iso.streams.len() <= MAX_STREAMS && iso.apps.len() <= MAX_APPS);
                for a in acts {
                    if let IsoAction::Attach { stream, circuit } = a {
                        if circuit == "0" {
                            continue;
                        }
                        let owner = iso.circ_owner.get(&circuit).expect("attached to an app circuit");
                        let tracked = &iso.streams.get(&stream).expect("tracked").app;
                        assert_eq!(owner, tracked, "stream {stream} on circuit {circuit}");
                        if let Some(a) = stream_app.get(&stream) {
                            assert!(tracked.starts_with(a.as_str()));
                        }
                    }
                }
            }
        }
    }
}

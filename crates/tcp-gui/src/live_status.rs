//! Live status reported by tor over the control port: warnings (status events),
//! network liveness, guard changes and the relay's own state (server mode).


/// How long a warning waits for its refused connection to be reported, and the other way round.
const REFUSED_WAIT: std::time::Duration = std::time::Duration::from_secs(3);

/// Pairs Tor's warnings about Tor traffic sent through Tor with the refused connections
/// the control port reports, so every warning gets a line about its source. Both carry
/// the destination port; which one arrives first is open.
#[derive(Default)]
pub struct RefusedSources {
    warned: Vec<(u16, std::time::Instant)>,
    reported: Vec<(u16, std::time::Instant)>,
}

fn take_port(list: &mut Vec<(u16, std::time::Instant)>, port: u16) -> bool {
    let at = list.iter().position(|(p, _)| *p == port);
    at.map(|i| list.remove(i)).is_some()
}

impl RefusedSources {
    /// Tor wrote its warning about a connection to `port`.
    pub fn on_warning(&mut self, port: u16, now: std::time::Instant) {
        self.reported.retain(|(_, at)| now.saturating_duration_since(*at) < REFUSED_WAIT);
        if !take_port(&mut self.reported, port) {
            self.warned.push((port, now));
        }
    }

    /// Log line for a refused connection. `program`: its shown name, empty when unknown;
    /// `addr`: the application's end of the connection.
    pub fn on_refused(&mut self, port: u16, program: &str, addr: &str, now: std::time::Instant) -> String {
        self.reported.retain(|(_, at)| now.saturating_duration_since(*at) < REFUSED_WAIT);
        if !take_port(&mut self.warned, port) {
            self.reported.push((port, now));
        }
        let text = if program.is_empty() {
            crate::trf!("log.tor_over_tor.unknown", port = port, addr = addr)
        } else {
            crate::trf!("log.tor_over_tor.source", port = port, app = program, addr = addr)
        };
        // Shown with the level of Tor's own warning, so both pass the same filter.
        format!("[warn] {text}")
    }

    /// Lines for the warnings whose connection was never reported.
    pub fn overdue(&mut self, now: std::time::Instant) -> Vec<String> {
        let mut out = Vec::new();
        self.warned.retain(|(port, at)| {
            let wait = now.saturating_duration_since(*at) < REFUSED_WAIT;
            if !wait {
                out.push(format!("[warn] {}", crate::trf!("log.tor_over_tor.not_reported", port = port)));
            }
            wait
        });
        out
    }
}

/// How serious an alert is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertLevel {
    Info,
    Warn,
    Error,
}

/// Where an alert matters (decides which notification setting applies).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertGroup {
    /// Leaks and unsafe use by applications (plaintext ports, DNS, SOCKS misuse).
    Security,
    /// Tor itself or the network (clock, version, connections, liveness).
    Tor,
    /// The relay or bridge run by this panel.
    Server,
}

#[derive(Debug, Clone)]
pub struct TorAlert {
    /// Same key = same alert (counted instead of repeated).
    pub key: String,
    pub level: AlertLevel,
    pub title: String,
    pub body: String,
    pub last: time::OffsetDateTime,
    pub count: u32,
}

/// The relay's own state from STATUS_SERVER events.
#[derive(Debug, Clone, Default)]
pub struct ServerLive {
    pub external_address: Option<String>,
    /// ORPort reachability: Some(true) reachable, Some(false) failed, None checking/unknown.
    pub or_reachable: Option<bool>,
    pub checking: bool,
    /// AWAKE, SOFT or HARD (accounting).
    pub hibernation: Option<String>,
    /// Descriptor accepted (true) or rejected with a reason (false).
    pub descriptor: Option<(bool, String)>,
    /// Name server problems (hijacked, useless, all down).
    pub dns_problem: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct TorLiveStatus {
    pub alerts: Vec<TorAlert>,
    pub network_up: Option<bool>,
    pub server: ServerLive,
}

const MAX_ALERTS: usize = 30;

fn arg<'a>(args: &'a [(String, String)], k: &str) -> &'a str {
    args.iter().find(|(key, _)| key == k).map(|(_, v)| v.as_str()).unwrap_or("")
}

fn port_of(addr: &str) -> String {
    addr.rsplit(':').next().filter(|p| p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty()).unwrap_or("?").to_string()
}

/// What a status event becomes: an alert to show (and maybe notify).
pub struct NewAlert {
    pub key: String,
    pub level: AlertLevel,
    pub group: AlertGroup,
    pub title: String,
    pub body: String,
}

impl NewAlert {
    /// The text of its system notification. Windows keeps notifications, so it does not
    /// name the destination of a connection as the alert in the window does.
    pub fn notification_body(&self) -> &str {
        if self.key == "socks_bad_host" {
            crate::i18n::tr("live.socks_bad_host_notice")
        } else {
            &self.body
        }
    }
}

impl TorLiveStatus {
    /// Applies a STATUS_* event; returns an alert when the event deserves one.
    pub fn on_status(&mut self, kind: &str, severity: &str, action: &str, args: &[(String, String)]) -> Option<NewAlert> {
        let tr = crate::i18n::tr;
        let mk = |key: String, level, group, title: &str, body: String| {
            Some(NewAlert { key, level, group, title: title.to_string(), body })
        };
        match (kind, action) {
            ("CLIENT", "DANGEROUS_PORT") => {
                let port = arg(args, "PORT").to_string();
                let rejected = arg(args, "RESULT") == "REJECT";
                let body = if rejected {
                    crate::trf!("app.security_warning.plaintext_rejected_body", port = port)
                } else {
                    crate::trf!("app.security_warning.plaintext_body", port = port)
                };
                mk(format!("plaintext:{port}"), AlertLevel::Warn, AlertGroup::Security, tr("app.security_warning.plaintext_title"), body)
            }
            ("CLIENT", "DANGEROUS_SOCKS") => {
                let port = port_of(arg(args, "ADDRESS"));
                mk(
                    format!("dns_leak:{port}"),
                    AlertLevel::Warn,
                    AlertGroup::Security,
                    tr("app.security_warning.dns_leak_title"),
                    crate::trf!("app.security_warning.dns_leak_body", port = port),
                )
            }
            ("CLIENT", "SOCKS_UNKNOWN_PROTOCOL") => mk(
                "socks_unknown".into(),
                AlertLevel::Warn,
                AlertGroup::Security,
                tr("live.socks_unknown_title"),
                tr("live.socks_unknown_body").to_string(),
            ),
            ("CLIENT", "SOCKS_BAD_HOSTNAME") => {
                let host: String = arg(args, "HOSTNAME").chars().take(80).collect();
                mk(
                    "socks_bad_host".into(),
                    AlertLevel::Warn,
                    AlertGroup::Security,
                    tr("live.socks_bad_host_title"),
                    crate::trf!("live.socks_bad_host_body", host = host),
                )
            }
            ("GENERAL", "CLOCK_SKEW") => {
                let skew: i64 = arg(args, "SKEW").parse().or_else(|_| arg(args, "MIN_SKEW").parse()).unwrap_or(0);
                mk(
                    "clock_skew".into(),
                    AlertLevel::Warn,
                    AlertGroup::Tor,
                    tr("live.clock_skew_title"),
                    crate::trf!("live.clock_skew_body", secs = skew.abs(), dir = if skew < 0 { tr("live.behind") } else { tr("live.ahead") }),
                )
            }
            ("GENERAL", "DANGEROUS_VERSION") => mk(
                "dangerous_version".into(),
                AlertLevel::Warn,
                AlertGroup::Tor,
                tr("live.version_title"),
                crate::trf!("live.version_body", cur = arg(args, "CURRENT"), reason = arg(args, "REASON")),
            ),
            ("GENERAL", "TOO_MANY_CONNECTIONS") => mk(
                "too_many_conns".into(),
                AlertLevel::Warn,
                AlertGroup::Tor,
                tr("live.conns_title"),
                crate::trf!("live.conns_body", n = arg(args, "CURRENT")),
            ),
            ("GENERAL", "BUG") => mk(
                "bug".into(),
                AlertLevel::Error,
                AlertGroup::Tor,
                tr("live.bug_title"),
                arg(args, "REASON").chars().take(200).collect(),
            ),
            ("GENERAL", "DIR_ALL_UNREACHABLE") => mk(
                "dir_unreachable".into(),
                AlertLevel::Error,
                AlertGroup::Tor,
                tr("live.dir_unreachable_title"),
                tr("live.dir_unreachable_body").to_string(),
            ),
            ("SERVER", "EXTERNAL_ADDRESS") => {
                self.server.external_address = Some(arg(args, "ADDRESS").to_string()).filter(|a| !a.is_empty());
                None
            }
            ("SERVER", "CHECKING_REACHABILITY") => {
                self.server.checking = true;
                None
            }
            ("SERVER", "REACHABILITY_SUCCEEDED") => {
                self.server.checking = false;
                self.server.or_reachable = Some(true);
                None
            }
            ("SERVER", "REACHABILITY_FAILED") => {
                self.server.checking = false;
                self.server.or_reachable = Some(false);
                mk(
                    "reach_failed".into(),
                    AlertLevel::Error,
                    AlertGroup::Server,
                    tr("live.reach_failed_title"),
                    crate::trf!("live.reach_failed_body", addr = arg(args, "ORADDRESS")),
                )
            }
            ("SERVER", "ACCEPTED_SERVER_DESCRIPTOR") | ("SERVER", "GOOD_SERVER_DESCRIPTOR") => {
                self.server.descriptor = Some((true, String::new()));
                None
            }
            ("SERVER", "BAD_SERVER_DESCRIPTOR") => {
                let reason: String = arg(args, "REASON").chars().take(200).collect();
                self.server.descriptor = Some((false, reason.clone()));
                mk("bad_descriptor".into(), AlertLevel::Error, AlertGroup::Server, tr("live.bad_desc_title"), reason)
            }
            ("SERVER", "HIBERNATION_STATUS") => {
                let st = arg(args, "STATUS").to_string();
                self.server.hibernation = Some(st.clone());
                (st != "AWAKE").then_some(()).and(mk(
                    "hibernation".into(),
                    AlertLevel::Info,
                    AlertGroup::Server,
                    tr("live.hibernation_title"),
                    tr("live.hibernation_body").to_string(),
                ))
            }
            ("SERVER", a @ ("DNS_HIJACKED" | "DNS_USELESS" | "NAMESERVER_ALL_DOWN")) => {
                self.server.dns_problem = Some(a.to_string());
                mk("dns_server".into(), AlertLevel::Error, AlertGroup::Server, tr("live.dns_title"), tr("live.dns_body").to_string())
            }
            _ => {
                let _ = severity;
                None
            }
        }
    }

    /// Network went down (alert) or came back (the alert is cleared).
    pub fn on_liveness(&mut self, up: bool) -> Option<NewAlert> {
        let was = self.network_up.replace(up);
        if up {
            self.alerts.retain(|a| a.key != "network_down");
            return None;
        }
        (was != Some(false)).then(|| NewAlert {
            key: "network_down".into(),
            level: AlertLevel::Error,
            group: AlertGroup::Tor,
            title: crate::i18n::tr("live.network_down_title").to_string(),
            body: crate::i18n::tr("live.network_down_body").to_string(),
        })
    }

    /// Log line for a guard change: `[GUARD] nickname  status  ($fingerprint)`.
    pub fn guard_log_line(relay: &str, status: &str) -> String {
        let (fp, nick) = relay.split_once(['~', '=']).unwrap_or((relay, ""));
        let st = match status {
            "NEW" => crate::i18n::tr("live.guard_new"),
            "UP" => crate::i18n::tr("live.guard_up"),
            "DOWN" => crate::i18n::tr("live.guard_down"),
            "BAD" | "BAD_L2" => crate::i18n::tr("live.guard_bad"),
            "GOOD" | "GOOD_L2" => crate::i18n::tr("live.guard_good"),
            "DROPPED" => crate::i18n::tr("live.guard_dropped"),
            other => other,
        };
        if nick.is_empty() {
            format!("[GUARD] {fp}  {st}")
        } else {
            format!("[GUARD] {nick}  {st}  ({fp})")
        }
    }

    /// Adds an alert (or counts a repeat); returns true when it is new.
    pub fn push(&mut self, a: NewAlert) -> bool {
        let now = tcp_core::clock::now_local();
        if let Some(x) = self.alerts.iter_mut().find(|x| x.key == a.key) {
            x.count = x.count.saturating_add(1);
            x.last = now;
            x.body = a.body;
            return false;
        }
        self.alerts.insert(
            0,
            TorAlert { key: a.key, level: a.level, title: a.title, body: a.body, last: now, count: 1 },
        );
        self.alerts.truncate(MAX_ALERTS);
        true
    }

    /// Tor stopped: connection state starts over (alerts stay until cleared).
    pub fn reset_connection(&mut self) {
        self.network_up = None;
        self.server = ServerLive::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_refusal_warning_gets_one_line_about_its_source() {
        use std::time::{Duration, Instant};
        let (mut r, t0) = (RefusedSources::default(), Instant::now());
        // Warning first, then the report; the same program again at once.
        for _ in 0..2 {
            r.on_warning(9001, t0);
            let line = r.on_refused(9001, "a.exe", "127.0.0.1:5000", t0);
            assert!(line.starts_with("[warn] ") && line.contains("a.exe") && line.contains("127.0.0.1:5000"), "{line}");
        }
        // Report first.
        let unknown = r.on_refused(443, "", "127.0.0.1:5003", t0);
        assert!(unknown.contains("127.0.0.1:5003") && !unknown.contains('{'), "{unknown}");
        r.on_warning(443, t0);
        assert!(r.overdue(t0 + Duration::from_secs(60)).is_empty());
        // Never reported: said once, after a moment.
        r.on_warning(9001, t0);
        r.on_refused(443, "a.exe", "127.0.0.1:5004", t0);
        assert!(r.overdue(t0 + Duration::from_secs(1)).is_empty());
        let late = r.overdue(t0 + Duration::from_secs(4));
        assert!(late.len() == 1 && late[0].starts_with("[warn] ") && late[0].contains("9001"), "{late:?}");
        assert!(r.overdue(t0 + Duration::from_secs(60)).is_empty());
    }

    fn a(k: &str, v: &str) -> (String, String) {
        (k.to_string(), v.to_string())
    }

    #[test]
    fn a_notification_does_not_name_an_invalid_host() {
        let al = TorLiveStatus::default().on_status("CLIENT", "WARN", "SOCKS_BAD_HOSTNAME", &[a("HOSTNAME", "secret host")]).unwrap();
        assert!(al.body.contains("secret host"));
        assert!(!al.notification_body().contains("secret") && !al.notification_body().is_empty());
    }

    #[test]
    fn status_events_make_alerts() {
        let mut s = TorLiveStatus::default();
        let al = s.on_status("CLIENT", "WARN", "DANGEROUS_SOCKS", &[a("PROTOCOL", "SOCKS4"), a("ADDRESS", "1.2.3.4:443")]).unwrap();
        assert_eq!(al.key, "dns_leak:443");
        assert!(s.push(al));
        let al = s.on_status("CLIENT", "WARN", "DANGEROUS_SOCKS", &[a("PROTOCOL", "SOCKS4"), a("ADDRESS", "1.2.3.4:443")]).unwrap();
        assert!(!s.push(al));
        assert_eq!(s.alerts[0].count, 2);
        assert!(s.on_status("SERVER", "NOTICE", "REACHABILITY_SUCCEEDED", &[a("ORADDRESS", "1.2.3.4:9001")]).is_none());
        assert_eq!(s.server.or_reachable, Some(true));
        assert!(s.on_status("SERVER", "NOTICE", "HIBERNATION_STATUS", &[a("STATUS", "AWAKE")]).is_none());
        assert!(s.on_status("SERVER", "NOTICE", "HIBERNATION_STATUS", &[a("STATUS", "SOFT")]).is_some());
        assert!(s.on_status("GENERAL", "NOTICE", "CLOCK_JUMPED", &[a("TIME", "120")]).is_none());
    }

    #[test]
    fn liveness() {
        let mut s = TorLiveStatus::default();
        let al = s.on_liveness(false).unwrap();
        s.push(al);
        assert!(s.on_liveness(false).is_none());
        assert!(s.on_liveness(true).is_none());
        assert!(s.alerts.is_empty());
    }
}

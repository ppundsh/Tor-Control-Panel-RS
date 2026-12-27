//! Restart after the graphics driver was reset or replaced.
//!
//! The window's OpenGL context and everything uploaded to it are gone then. eframe cannot
//! make a new one: it panics when it cannot use the context, or ends when it cannot show a
//! frame. The program therefore starts itself again, waits for the driver, and goes on as
//! it was: Tor running or not, window hidden or not (the app itself keeps the window's place).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// `--after-display-reset=<attempt>[,tor]`: started by [`restart`].
const ARG: &str = "--after-display-reset=";

/// How long each attempt waits before it opens the window. Replacing a driver takes a
/// minute or two; after the last attempt the error is shown.
const WAIT_SECS: [u64; 7] = [3, 5, 10, 20, 30, 30, 30];

/// A run this long means the display worked again: the next reset starts from the first attempt.
const STABLE: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resumed {
    attempt: usize,
    /// Tor was running and is started again.
    pub start_tor: bool,
}

impl Resumed {
    pub fn wait(&self) -> Duration {
        Duration::from_secs(WAIT_SECS[self.attempt.clamp(1, WAIT_SECS.len()) - 1])
    }
}

fn parse(arg: &str) -> Option<Resumed> {
    let v = arg.strip_prefix(ARG)?;
    let (n, start_tor) = match v.strip_suffix(",tor") {
        Some(n) => (n, true),
        None => (v, false),
    };
    let attempt = n.parse::<usize>().ok().filter(|n| (1..=WAIT_SECS.len()).contains(n))?;
    Some(Resumed { attempt, start_tor })
}

/// Set when this process was started by [`restart`].
pub fn resumed() -> Option<Resumed> {
    std::env::args().skip(1).find_map(|a| parse(&a))
}

/// What the restarted program needs to know; kept up to date by the app every frame.
#[derive(Debug, Clone, Copy)]
pub struct Running {
    pub since: Instant,
    pub tor: bool,
    pub hidden: bool,
}

static RUNNING: Mutex<Option<Running>> = Mutex::new(None);

pub fn note(now: Running) {
    if let Ok(mut r) = RUNNING.lock() {
        *r = Some(now);
    }
}

/// Whether a panic at `file` is eframe failing to use the OpenGL context.
pub fn is_display_failure(file: &str) -> bool {
    file.replace('\\', "/").ends_with("/native/glow_integration.rs")
}

/// The same for a failure eframe reports instead of panicking.
pub fn is_display_error(e: &eframe::Error) -> bool {
    matches!(e, eframe::Error::Glutin(_) | eframe::Error::NoGlutinConfigs(..) | eframe::Error::OpenGL(_))
}

/// The attempt to make now, or `None` when the error is to be shown: the window never
/// opened (and this is no restart), or every attempt failed.
fn next_attempt(resumed: Option<usize>, ran: Option<Duration>) -> Option<usize> {
    match (resumed, ran) {
        (_, Some(d)) if d >= STABLE => Some(1),
        (None, Some(_)) => Some(1),
        (None, None) => None,
        (Some(n), _) => (n < WAIT_SECS.len()).then_some(n + 1),
    }
}

/// The arguments of the new process: this one's, with the state to go back to.
fn arguments(own: impl Iterator<Item = String>, attempt: usize, tor: bool, hidden: bool) -> Vec<String> {
    let autostart = crate::platform::autostart::AUTOSTART_ARG;
    let mut args: Vec<String> =
        own.filter(|a| !a.starts_with(ARG) && a != autostart && a != crate::self_update::AFTER_UPDATE_ARG).collect();
    args.push(format!("{ARG}{attempt}{}", if tor { ",tor" } else { "" }));
    if hidden {
        args.push(autostart.to_string());
    }
    args
}

/// Starts the program again; the caller then exits. False when the error is to be shown.
pub fn restart() -> bool {
    // A second failure while closing must not start a second program.
    static STARTED: AtomicBool = AtomicBool::new(false);
    if STARTED.load(Ordering::SeqCst) {
        return true;
    }
    // Called from the panic hook: a lock held further up must not block it.
    let running = RUNNING.try_lock().ok().and_then(|r| *r);
    let before = resumed();
    let ran = running.as_ref().map(|r| r.since.elapsed());
    let Some(attempt) = next_attempt(before.map(|b| b.attempt), ran) else {
        return false;
    };
    let hidden_arg = std::env::args().any(|a| a == crate::platform::autostart::AUTOSTART_ARG);
    // Without a frame drawn, what the previous process asked for still stands.
    let (tor, hidden) = match &running {
        Some(r) => (r.tor, r.hidden),
        None => (before.is_some_and(|b| b.start_tor), hidden_arg),
    };
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let started = std::process::Command::new(exe).args(arguments(std::env::args().skip(1), attempt, tor, hidden)).spawn().is_ok();
    STARTED.store(started, Ordering::SeqCst);
    started
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_failures_of_the_drawing_code_restart_the_program() {
        assert!(is_display_failure(r"C:\x\registry\src\i\eframe-0.31.1\src\native\glow_integration.rs"));
        assert!(is_display_failure("/x/eframe-0.31.1/src/native/glow_integration.rs"));
        for other in ["", "crates/tcp-gui/src/app.rs", r"C:\x\eframe-0.31.1\src\native\run.rs", "glow_integration.rs.txt"] {
            assert!(!is_display_failure(other), "{other}");
        }
    }

    #[test]
    fn it_tries_a_limited_number_of_times() {
        let s = Duration::from_secs;
        // The window never opened: a computer without usable graphics gets the error.
        assert_eq!(next_attempt(None, None), None);
        assert_eq!(next_attempt(None, Some(s(5))), Some(1));
        // The driver is not back yet.
        let mut n = 1;
        let mut waited = 0;
        while let Some(next) = next_attempt(Some(n), None) {
            waited += WAIT_SECS[n - 1];
            assert!(next > n);
            n = next;
        }
        assert_eq!(n, WAIT_SECS.len());
        assert!(waited >= 90);
        assert_eq!(next_attempt(Some(n), Some(s(5))), None);
        // It worked for a while: a new reset.
        assert_eq!(next_attempt(Some(n), Some(STABLE)), Some(1));
    }

    #[test]
    fn the_state_goes_through_the_arguments_and_back() {
        let auto = crate::platform::autostart::AUTOSTART_ARG;
        let own = ["-profile=Work", auto, "--after-update", "--after-display-reset=2,tor"].map(String::from);
        let args = arguments(own.into_iter(), 3, false, false);
        assert_eq!(args, ["-profile=Work", "--after-display-reset=3"]);
        let args = arguments(args.into_iter(), 4, true, true);
        assert_eq!(args, ["-profile=Work", "--after-display-reset=4,tor", auto]);
        assert_eq!(args.iter().find_map(|a| parse(a)), Some(Resumed { attempt: 4, start_tor: true }));
    }

    #[test]
    fn odd_arguments_are_ignored() {
        let long = format!("{ARG}{}", "9".repeat(100_000));
        for bad in ["", ARG, "--after-display-reset", "--after-display-reset=0", "--after-display-reset=8", "--after-display-reset=-1", "--after-display-reset=,tor", "--after-display-reset=1,TOR", "--after-display-reset=１", long.as_str()] {
            assert_eq!(parse(bad), None);
        }
        for n in 0..=20 {
            let _ = Resumed { attempt: n, start_tor: false }.wait();
        }
    }
}

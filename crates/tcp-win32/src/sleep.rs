//! No drawing while the computer goes to sleep. The graphics card is switched off before
//! the programs are stopped, so a frame drawn in between fails, and eframe answers a
//! failed `wglMakeCurrent` with a panic. From the sleep message to the wake message
//! the window's paint messages are therefore dropped and its last size is kept for later.

use windows::Win32::UI::WindowsAndMessaging::{WM_PAINT, WM_POWERBROADCAST, WM_SIZE};

const PBT_APMSUSPEND: usize = 0x4;
const PBT_APMRESUMESUSPEND: usize = 0x7;
const PBT_APMRESUMEAUTOMATIC: usize = 0x12;

/// Going to sleep takes seconds. If the computer is still running after this long, it did
/// not go to sleep and no wake message will come.
const GIVE_UP_MS: u64 = 30_000;

/// What the window does with a message.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Step {
    Pass,
    Drop,
    /// Awake again: handle the size that was held back, draw, then pass the message on.
    Wake(Option<(usize, isize)>),
}

/// Whether the computer is on its way to sleep. Times are in milliseconds the computer was
/// running, without the time asleep.
#[derive(Debug)]
pub(crate) struct Sleep {
    since: Option<u64>,
    size: Option<(usize, isize)>,
}

impl Sleep {
    pub(crate) const fn new() -> Self {
        Self { since: None, size: None }
    }

    pub(crate) fn step(&mut self, msg: u32, wparam: usize, lparam: isize, now: u64) -> Step {
        if msg == WM_POWERBROADCAST && wparam == PBT_APMSUSPEND {
            self.since = Some(now);
            return Step::Pass;
        }
        let Some(since) = self.since else {
            return Step::Pass;
        };
        let woke = msg == WM_POWERBROADCAST && matches!(wparam, PBT_APMRESUMESUSPEND | PBT_APMRESUMEAUTOMATIC);
        if woke || now.saturating_sub(since) >= GIVE_UP_MS {
            self.since = None;
            return Step::Wake(self.size.take());
        }
        match msg {
            WM_PAINT => Step::Drop,
            WM_SIZE => {
                self.size = Some((wparam, lparam));
                Step::Drop
            }
            _ => Step::Pass,
        }
    }
}

/// Milliseconds the computer has been running, without the time asleep.
pub(crate) fn running_ms() -> u64 {
    let mut t = 0u64;
    // SAFETY: writes one u64.
    let _ = unsafe { windows::Win32::System::WindowsProgramming::QueryUnbiasedInterruptTime(&mut t) };
    t / 10_000
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drawing_stops_at_the_sleep_message_and_returns_with_either_wake_message() {
        for wake in [PBT_APMRESUMESUSPEND, PBT_APMRESUMEAUTOMATIC] {
            let mut s = Sleep::new();
            assert_eq!(s.step(WM_PAINT, 0, 0, 0), Step::Pass);
            assert_eq!(s.step(WM_POWERBROADCAST, PBT_APMSUSPEND, 0, 10), Step::Pass);
            assert_eq!(s.step(WM_PAINT, 0, 0, 11), Step::Drop);
            assert_eq!(s.step(WM_SIZE, 0, 5, 12), Step::Drop);
            assert_eq!(s.step(WM_SIZE, 2, 6, 13), Step::Drop);
            // Other messages, and power messages that are no wake, change nothing.
            assert_eq!(s.step(0x0200, 0, 0, 14), Step::Pass);
            assert_eq!(s.step(WM_POWERBROADCAST, 0xA, 0, 15), Step::Pass);
            assert_eq!(s.step(WM_PAINT, 0, 0, 16), Step::Drop);
            // Only the last size counts, once.
            assert_eq!(s.step(WM_POWERBROADCAST, wake, 0, 17), Step::Wake(Some((2, 6))));
            assert_eq!(s.step(WM_PAINT, 0, 0, 18), Step::Pass);
            assert_eq!(s.step(WM_POWERBROADCAST, wake, 0, 19), Step::Pass);
        }
    }

    #[test]
    fn a_sleep_that_did_not_happen_does_not_stop_the_drawing_for_good() {
        let mut s = Sleep::new();
        s.step(WM_POWERBROADCAST, PBT_APMSUSPEND, 0, 1_000);
        assert_eq!(s.step(WM_PAINT, 0, 0, 1_000 + GIVE_UP_MS - 1), Step::Drop);
        assert_eq!(s.step(WM_PAINT, 0, 0, 1_000 + GIVE_UP_MS), Step::Wake(None));
        assert_eq!(s.step(WM_PAINT, 0, 0, 1_001 + GIVE_UP_MS), Step::Pass);
        // A clock that runs backwards must not matter.
        s.step(WM_POWERBROADCAST, PBT_APMSUSPEND, 0, u64::MAX);
        assert_eq!(s.step(WM_PAINT, 0, 0, 0), Step::Drop);
    }

    #[test]
    fn the_clock_runs() {
        let a = running_ms();
        std::thread::sleep(std::time::Duration::from_millis(40));
        assert!(running_ms() > a && a > 0);
    }
}

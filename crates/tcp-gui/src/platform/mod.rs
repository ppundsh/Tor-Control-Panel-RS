//! Platform interface: everything the GUI needs from the operating system, in one
//! place. The rest of the program calls only `crate::platform::…`, never an OS crate.
//!
//! * Windows: `windows.rs`, a thin layer over the `tcp-win32` crate.
//! * Other systems: `fallback.rs`, portable implementations where the standard
//!   library is enough (starting tor, reading its version) and safe "not available"
//!   answers elsewhere, until a native implementation (macOS) replaces them.
//!
//! Each submodule has the same items with the same signatures on every system.
//! A native window handle is passed as `isize` (`0` = none).

#[cfg(windows)]
#[path = "windows.rs"]
mod imp;

#[cfg(not(windows))]
#[path = "fallback.rs"]
mod imp;

pub use imp::{autostart, clipboard, fonts, fs_security, identity, locale, net, notify, power, process, profile, secrets, theme, tor_binary, window};

/// Colours and mode of the system theme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemTheme {
    pub dark_mode: bool,
    pub accent_rgb: [u8; 3],
}

impl Default for SystemTheme {
    fn default() -> Self {
        Self {
            dark_mode: true,
            // Windows 11 default accent (Fluent blue).
            accent_rgb: [0, 120, 212],
        }
    }
}

/// File name of the tor executable in the tor folder.
pub const TOR_EXE_NAME: &str = if cfg!(windows) { "tor.exe" } else { "tor" };

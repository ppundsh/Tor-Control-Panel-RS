//! Platform interface on systems without a native implementation yet.
//!
//! Portable implementations where the standard library is enough (starting tor and
//! reading its output, its version, the profile lock, folder permissions on Unix);
//! everything else answers "not available" or does nothing, so the program builds and
//! runs with those features missing. A native implementation (macOS) replaces this
//! module piece by piece.

const NOT_AVAILABLE: &str = "not available on this system yet";

pub mod autostart {
    /// Argument added to the start-up command, so the program knows it was started at sign-in.
    pub const AUTOSTART_ARG: &str = "--autostart";

    pub fn command_line(exe: &std::path::Path, extra_args: &[String]) -> String {
        let mut cmd = format!("\"{}\" {AUTOSTART_ARG}", exe.display());
        for a in extra_args {
            cmd.push(' ');
            cmd.push_str(a);
        }
        cmd
    }

    pub fn current(_name: &str) -> Option<String> {
        None
    }

    pub fn set(_name: &str, command: Option<&str>) -> Result<(), String> {
        match command {
            Some(_) => Err(super::NOT_AVAILABLE.to_string()),
            None => Ok(()),
        }
    }

    pub fn disabled_by_user(_name: &str) -> bool {
        false
    }
}

pub mod secrets {
    //! No protection bound to the user account yet: saving a secret fails, so nothing
    //! is ever written in plain text.
    pub fn protect(_data: &[u8]) -> Result<Vec<u8>, String> {
        Err(super::NOT_AVAILABLE.to_string())
    }

    pub fn unprotect(_data: &[u8]) -> Result<Vec<u8>, String> {
        Err(super::NOT_AVAILABLE.to_string())
    }
}

pub mod clipboard {
    /// Not available: the caller falls back to the ordinary clipboard.
    pub fn copy_private(_hwnd: isize, _text: &str) -> Result<(), String> {
        Err(super::NOT_AVAILABLE.to_string())
    }
}

pub mod identity {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Verification {
        Verified,
        Canceled,
        Unavailable,
        Failed(String),
    }

    pub fn verify(_hwnd: isize, _message: &str) -> Verification {
        Verification::Unavailable
    }

    pub fn keys_supported() -> bool {
        false
    }

    pub fn register_key(_hwnd: isize) -> Result<Vec<u8>, String> {
        Err(super::NOT_AVAILABLE.to_string())
    }

    pub fn hmac_secret(_hwnd: isize, _credentials: &[Vec<u8>], _salt: &[u8; 32]) -> Result<(Vec<u8>, [u8; 32]), String> {
        Err(super::NOT_AVAILABLE.to_string())
    }
}

pub mod fs_security {
    use std::path::Path;

    /// The folder is readable and writable by its owner only.
    pub fn restrict_to_current_user(dir: &Path) -> Result<(), String> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())
        }
        #[cfg(not(unix))]
        {
            let _ = dir;
            Err(super::NOT_AVAILABLE.to_string())
        }
    }
}

pub mod net {
    /// Which process listens on a port cannot be checked here yet; the check passes.
    pub fn verify_listener_owner(_port: u16, _expected_pid: u32) -> Result<(), String> {
        Ok(())
    }

    /// The program behind a connection cannot be found here yet.
    pub fn source_program(_src: &str) -> Option<String> {
        None
    }

    /// Program icons are not read here yet.
    pub fn program_icon(_path: &str) -> Option<(u32, u32, Vec<u8>)> {
        None
    }
}

pub mod notify {
    pub fn show_notification(_title: &str, _message: &str) {}
}

pub mod fonts {
    pub fn map_file(_path: &str) -> Option<&'static [u8]> {
        None
    }
}

pub mod locale {
    pub fn display_language_is_chinese() -> bool {
        false
    }
}

pub mod power {
    pub fn window_shown(_hwnd: isize) -> bool {
        true
    }

    pub fn set_efficiency_mode(_on: bool) {}

    pub fn trim_working_set() {}
}

pub mod process {
    use std::io::{BufRead, BufReader};
    use std::path::Path;
    use std::process::{Child, Command, Stdio};
    use std::sync::mpsc::Sender;
    use std::thread;
    use tcp_core::sanitize::validate_safe_local_path;

    const MAX_LOG_LINE_LEN: usize = 4096;

    #[derive(Debug)]
    pub enum ProcessError {
        UnsafePath(tcp_core::sanitize::SanitizeError),
        Io(std::io::Error),
    }

    impl std::fmt::Display for ProcessError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::UnsafePath(e) => write!(f, "Unsafe path rejected: {e}"),
                Self::Io(e) => write!(f, "IO error: {e}"),
            }
        }
    }

    impl std::error::Error for ProcessError {}

    /// The running tor process: stopped when this handle is dropped.
    pub struct TorProcessHandle {
        child: Child,
    }

    impl TorProcessHandle {
        /// Starts `tor --defaults-torrc <empty> -f <torrc>` with a cleared environment
        /// in the tor folder; its output lines go to `log_tx`.
        pub fn spawn(tor_exe: &Path, torrc_path: &Path, log_tx: Sender<String>) -> Result<Self, ProcessError> {
            let safe_exe = validate_safe_local_path(tor_exe, true).map_err(ProcessError::UnsafePath)?;
            let safe_torrc = validate_safe_local_path(torrc_path, false).map_err(ProcessError::UnsafePath)?;
            let work_dir = safe_exe.parent().unwrap_or_else(|| Path::new("."));
            // tor must not read a defaults file left by another tor installation.
            let defaults = safe_torrc.with_file_name("torrc-defaults");
            std::fs::write(&defaults, b"# Intentionally empty: tor must not read another defaults file.\n")
                .map_err(ProcessError::Io)?;
            let mut child = Command::new(&safe_exe)
                .arg("--defaults-torrc")
                .arg(&defaults)
                .arg("-f")
                .arg(&safe_torrc)
                .current_dir(work_dir)
                .env_clear()
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(ProcessError::Io)?;
            if let Some(stdout) = child.stdout.take() {
                let tx = log_tx.clone();
                thread::spawn(move || forward_lines(stdout, &tx, ""));
            }
            if let Some(stderr) = child.stderr.take() {
                thread::spawn(move || forward_lines(stderr, &log_tx, "[stderr] "));
            }
            Ok(Self { child })
        }

        pub fn pid(&self) -> u32 {
            self.child.id()
        }

        pub fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
            self.child.try_wait()
        }

        /// Waits up to `limit` for tor to exit by itself; `false` when it is still running.
        pub fn wait_exit(&mut self, limit: std::time::Duration) -> bool {
            let end = std::time::Instant::now() + limit;
            loop {
                if !matches!(self.child.try_wait(), Ok(None)) {
                    return true;
                }
                if std::time::Instant::now() >= end {
                    return false;
                }
                std::thread::sleep(std::time::Duration::from_millis(15));
            }
        }

        pub fn kill(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    impl Drop for TorProcessHandle {
        fn drop(&mut self) {
            self.kill();
        }
    }

    fn forward_lines(src: impl std::io::Read, tx: &Sender<String>, prefix: &str) {
        for line in BufReader::new(src).lines().map_while(Result::ok) {
            let bounded: String = line.chars().take(MAX_LOG_LINE_LEN).collect();
            if tx.send(format!("{prefix}{bounded}")).is_err() {
                break;
            }
        }
    }
}

pub mod profile {
    use std::fs::{self, File, OpenOptions};
    use std::path::Path;

    pub use tcp_core::profile::{parse_profile_arg, resolve_profile_paths, ProfilePaths};

    /// Exclusive lock on the profile: a second instance on the same profile fails to
    /// take it while this one lives.
    pub struct ProfileLock {
        _file: File,
    }

    impl ProfileLock {
        pub fn acquire(profile_dir: &Path) -> std::io::Result<Self> {
            fs::create_dir_all(profile_dir)?;
            let file = OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(profile_dir.join("lock.tcp"))?;
            file.try_lock().map_err(|e| match e {
                fs::TryLockError::WouldBlock => std::io::Error::from(std::io::ErrorKind::WouldBlock),
                fs::TryLockError::Error(e) => e,
            })?;
            Ok(Self { _file: file })
        }
    }

    /// Error shown before the main window exists.
    pub fn error_box(title: &str, text: &str) {
        eprintln!("{title}: {text}");
    }
}

pub mod theme {
    use crate::platform::SystemTheme;

    pub fn query_system_theme() -> SystemTheme {
        SystemTheme::default()
    }

    pub fn set_native_menu_theme(_dark_mode: bool) {}

    pub fn popup_menu_open() -> bool {
        false
    }
}

pub mod tor_binary {
    use std::path::Path;
    use std::process::Command;
    use tcp_core::models::TorVersion;
    use tcp_core::sanitize::validate_safe_local_path;

    /// `tor --version`, run with a cleared environment.
    pub fn detect_tor_version(tor_exe: &Path) -> Option<TorVersion> {
        let safe = validate_safe_local_path(tor_exe, true).ok()?;
        let output = Command::new(&safe)
            .arg("--version")
            .current_dir(safe.parent()?)
            .env_clear()
            .output()
            .ok()?;
        String::from_utf8_lossy(&output.stdout).lines().find_map(|line| {
            let idx = line.find("Tor version ")?;
            TorVersion::parse(&line[idx + "Tor version ".len()..])
        })
    }

    /// `tor --keygen-family <name>` in `key_dir`; returns the family id. An existing
    /// key with the same name is reused.
    pub fn keygen_family(tor_exe: &Path, key_dir: &Path, name: &str) -> Result<String, String> {
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
            return Err("invalid key name".into());
        }
        let id_path = key_dir.join(format!("{name}.public_family_id"));
        let read_id = |p: &Path| -> Option<String> {
            let t = std::fs::read_to_string(p).ok()?;
            let id = t.lines().map(str::trim).find(|l| !l.is_empty() && !l.starts_with('#'))?.to_string();
            (id.len() <= 128 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '='))
                .then_some(id)
        };
        if key_dir.join(format!("{name}.secret_family_key")).exists() {
            return read_id(&id_path).ok_or_else(|| "existing key has no readable public id".to_string());
        }
        let safe = validate_safe_local_path(tor_exe, true).map_err(|e| e.to_string())?;
        std::fs::create_dir_all(key_dir).map_err(|e| e.to_string())?;
        let output = Command::new(&safe)
            .arg("--keygen-family")
            .arg(name)
            .current_dir(key_dir)
            .env_clear()
            .output()
            .map_err(|e| e.to_string())?;
        if let Some(id) = read_id(&id_path) {
            return Ok(id);
        }
        let msg = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let msg = if msg.is_empty() { String::from_utf8_lossy(&output.stdout).trim().to_string() } else { msg };
        Err(msg.chars().take(300).collect())
    }
}

pub mod window {
    //! No native window handle yet: `0` everywhere; the window is managed by eframe.
    pub fn find_main_window() -> isize {
        0
    }

    pub fn find_window_by_title(_title: &str) -> isize {
        0
    }

    pub fn ensure_borderless_window_style(_hwnd: isize) {}

    pub fn hide_window_to_tray(_hwnd: isize) {}

    pub fn restore_window_from_tray(_hwnd: isize) {}

    pub fn wake_hidden_window(_hwnd: isize) {}

    pub fn apply_backdrop(_hwnd: isize, _dark_mode: bool) {}

    pub fn keep_maximized_in_work_area(_hwnd: isize) {}

    pub fn tray_icon_size() -> u32 {
        32
    }

    pub fn window_icon_sizes(_hwnd: isize) -> (u32, u32) {
        (16, 32)
    }

    pub fn set_window_icons(_hwnd: isize, _small: (u32, &[u8]), _big: (u32, &[u8])) -> bool {
        false
    }
}

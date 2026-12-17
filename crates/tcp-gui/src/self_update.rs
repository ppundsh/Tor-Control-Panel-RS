//! Program self-update (portable build).
//!
//! `latest.json` of the newest published release names the new program file; it is fetched
//! through Tor's SocksPort (never directly), checked by [`tcp_core::update::verify_installer`]
//! (Windows executable, minisign signature with the key compiled into this build, maintainer
//! YubiKey approval) and only then swapped in next to the running program:
//!
//! 1. the verified file is written as `<exe>.new`;
//! 2. the running program is renamed to `<exe>.old` (Windows allows renaming a running exe);
//! 3. `<exe>.new` is renamed to `<exe>` (step 2 is undone if this fails).
//!
//! The user then restarts; the new program removes `<exe>.old` at start-up.

use std::path::{Path, PathBuf};
use std::time::Duration;
use tcp_core::update::{
    http_get_via_socks, info_from_manifest, signing_configured, verify_installer, UpdateInfo, MANIFEST_URL, MAX_INSTALLER_BYTES,
    MAX_MANIFEST_BYTES,
};

/// Command-line flag of a program started by "restart to finish the update".
pub const AFTER_UPDATE_ARG: &str = "--after-update";

/// What the settings page shows about program updates (published by the app every frame).
#[derive(Clone, Debug, Default)]
pub enum UpdateState {
    #[default]
    Idle,
    Checking,
    /// This build has no update signing key: updates are disabled.
    NoKey,
    /// Checks go through Tor only.
    NeedTor,
    UpToDate(String),
    Available(UpdateInfo),
    Downloading(String),
    /// The new program is in place; a restart finishes the update.
    Ready(String),
    Failed(String),
}

pub const UPDATE_STATE_ID: &str = "tcp_app_update_state";

pub fn state(ctx: &egui::Context) -> UpdateState {
    ctx.data(|d| d.get_temp::<UpdateState>(egui::Id::new(UPDATE_STATE_ID))).unwrap_or_default()
}

fn manifest(socks_port: u16) -> Result<(UpdateInfo, tcp_core::update_core::Manifest), String> {
    if !signing_configured() {
        return Err(crate::i18n::tr("update.no_key").to_string());
    }
    let body = http_get_via_socks(MANIFEST_URL, socks_port, Duration::from_secs(60), MAX_MANIFEST_BYTES)?
        .ok_or_else(|| crate::i18n::tr("update.no_release").to_string())?;
    let text = String::from_utf8(body).map_err(|_| "latest.json is not UTF-8".to_string())?;
    info_from_manifest(&text, env!("CARGO_PKG_VERSION"))
}

/// Reads the newest release (through Tor).
pub fn check(socks_port: u16) -> UpdateState {
    if !signing_configured() {
        return UpdateState::NoKey;
    }
    match manifest(socks_port) {
        Ok((i, _)) if i.newer => UpdateState::Available(i),
        Ok((i, _)) => UpdateState::UpToDate(i.latest),
        Err(e) => UpdateState::Failed(e),
    }
}

fn with_suffix(exe: &Path, suffix: &str) -> PathBuf {
    let mut s = exe.as_os_str().to_os_string();
    s.push(suffix);
    PathBuf::from(s)
}

/// Downloads, verifies and swaps in the new program (through Tor).
pub fn download_and_install(socks_port: u16) -> UpdateState {
    let run = || -> Result<String, String> {
        let (info, m) = manifest(socks_port)?;
        if !info.newer {
            return Err(crate::trf!("update.already_latest", v = info.current));
        }
        let data = http_get_via_socks(&m.url, socks_port, Duration::from_secs(900), MAX_INSTALLER_BYTES)?.ok_or_else(|| "HTTP 404".to_string())?;
        verify_installer(&data, &m)?;
        install(&data)?;
        Ok(info.latest)
    };
    match run() {
        Ok(v) => UpdateState::Ready(v),
        Err(e) => UpdateState::Failed(e),
    }
}

/// Puts a verified program file in place of the running one.
fn install(data: &[u8]) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let new = with_suffix(&exe, ".new");
    let old = with_suffix(&exe, ".old");
    let _ = std::fs::remove_file(&new);
    let _ = std::fs::remove_file(&old);
    std::fs::write(&new, data).map_err(|e| crate::trf!("update.write_failed", e = e))?;
    if let Err(e) = std::fs::rename(&exe, &old) {
        let _ = std::fs::remove_file(&new);
        return Err(crate::trf!("update.write_failed", e = e));
    }
    if let Err(e) = std::fs::rename(&new, &exe) {
        // Put the running program back under its own name.
        let _ = std::fs::rename(&old, &exe);
        let _ = std::fs::remove_file(&new);
        return Err(crate::trf!("update.write_failed", e = e));
    }
    Ok(())
}

/// Removes what an earlier update left behind (the previous program, a partial file).
pub fn cleanup_after_update() {
    if let Ok(exe) = std::env::current_exe() {
        let _ = std::fs::remove_file(with_suffix(&exe, ".old"));
        let _ = std::fs::remove_file(with_suffix(&exe, ".new"));
    }
}

/// Starts the (updated) program with the same arguments; the caller then exits.
pub fn relaunch() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let args: Vec<String> = std::env::args().skip(1).filter(|a| a != AFTER_UPDATE_ARG).collect();
    std::process::Command::new(exe)
        .args(args)
        .arg(AFTER_UPDATE_ARG)
        .spawn()
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// True when this process was started by [`relaunch`].
pub fn started_after_update() -> bool {
    std::env::args().any(|a| a == AFTER_UPDATE_ARG)
}

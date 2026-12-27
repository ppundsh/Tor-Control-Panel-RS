//! Profile folders (portable): `<program folder>/Data/<profile>`.

use crate::sanitize::strip_dangerous_chars;
use std::fs;
use std::path::{Path, PathBuf};

/// Files and folders inside a profile folder.
pub const SETTINGS_FILE: &str = "settings.toml";
pub const TOR_DATA_DIR: &str = "tor_data";
/// Spare bridges (encrypted with the secrets codec).
pub const BRIDGE_CACHE_FILE: &str = "bridge_cache.toml";
/// Built-in bridges fetched from Moat.
pub const BUILTIN_BRIDGES_FILE: &str = "builtin_bridges.json";
/// Fallback directories fetched from the Tor Project.
pub const FALLBACK_DIRS_FILE: &str = "fallback_dirs.json";
/// Relay details from Onionoo (encrypted with the secrets codec).
pub const ONIONOO_CACHE_FILE: &str = "onionoo_cache.json";
/// Node list templates of the node selection strategy.
pub const FILTER_TEMPLATES_FILE: &str = "filter_templates.json";
/// Encrypted site icons of the address book.
pub const FAVICON_DIR: &str = "favicons";

pub struct ProfilePaths {
    pub profile_name: String,
    pub profile_dir: PathBuf,
    pub settings_file: PathBuf,
    pub tor_data_dir: PathBuf,
    pub torrc_file: PathBuf,
    /// Window position and size (eframe's state file).
    pub window_state_file: PathBuf,
}

pub fn parse_profile_arg() -> String {
    for arg in std::env::args().skip(1) {
        if let Some(val) = arg.strip_prefix("-profile=") {
            let clean: String = strip_dangerous_chars(val)
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .take(48)
                .collect();
            if !clean.is_empty() {
                return clean;
            }
        }
    }
    "User".to_string()
}

/// Profile folders: always `<program folder>\Data\<profile>` (portable), so the
/// program leaves nothing in the user's folders.
pub fn resolve_profile_paths(exe_dir: &Path, profile_name: &str) -> Result<ProfilePaths, String> {
    let profile_dir = exe_dir.join("Data").join(profile_name);
    fs::create_dir_all(&profile_dir).map_err(|e| format!("{}: {e}", profile_dir.display()))?;
    let tor_data_dir = profile_dir.join(TOR_DATA_DIR);
    let _ = fs::create_dir_all(&tor_data_dir);
    let _ = fs::create_dir_all(tor_data_dir.join("onion-auth"));

    Ok(ProfilePaths {
        profile_name: profile_name.to_string(),
        settings_file: profile_dir.join(SETTINGS_FILE),
        torrc_file: profile_dir.join("torrc"),
        window_state_file: profile_dir.join("window.ron"),
        tor_data_dir,
        profile_dir,
    })
}

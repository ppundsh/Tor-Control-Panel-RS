use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;
use tcp_core::models::TorVersion;
use tcp_core::sanitize::validate_safe_local_path;

const CREATE_NO_WINDOW: u32 = 0x08000000;

/// Detects `tor.exe` version via `tor.exe --version` in a sandboxed, env-cleared call.
pub fn detect_tor_version(tor_exe: &Path) -> Option<TorVersion> {
    let safe = validate_safe_local_path(tor_exe, true).ok()?;
    let work_dir = safe.parent()?;
    let mut cmd = Command::new(&safe);
    cmd.arg("--version")
        .current_dir(work_dir)
        .env_clear()
        .creation_flags(CREATE_NO_WINDOW);
    if let Ok(sys_root) = std::env::var("SystemRoot") {
        cmd.env("SystemRoot", &sys_root);
        cmd.env("WINDIR", &sys_root);
    }
    let output = cmd.output().ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        if let Some(idx) = line.find("Tor version ") {
            let rest = &line[idx + "Tor version ".len()..];
            if let Some(v) = TorVersion::parse(rest) {
                return Some(v);
            }
        }
    }
    None
}

/// Happy Families (Tor 0.4.9+): runs `tor.exe --keygen-family <name>` inside
/// `key_dir`, which writes `<name>.secret_family_key` and `<name>.public_family_id`
/// there, and returns the family id (the value for `FamilyId`). An existing key with
/// the same name is reused instead of being overwritten.
pub fn keygen_family(tor_exe: &Path, key_dir: &Path, name: &str) -> Result<String, String> {
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
        return Err("invalid key name".into());
    }
    let id_path = key_dir.join(format!("{name}.public_family_id"));
    let read_id = |p: &Path| -> Option<String> {
        let t = std::fs::read_to_string(p).ok()?;
        let id = t.lines().map(str::trim).find(|l| !l.is_empty() && !l.starts_with('#'))?.to_string();
        (id.len() <= 128 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=')).then_some(id)
    };
    if key_dir.join(format!("{name}.secret_family_key")).exists() {
        return read_id(&id_path).ok_or_else(|| "existing key has no readable public id".to_string());
    }
    let safe = validate_safe_local_path(tor_exe, true).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(key_dir).map_err(|e| e.to_string())?;
    let mut cmd = Command::new(&safe);
    cmd.arg("--keygen-family")
        .arg(name)
        .current_dir(key_dir)
        .env_clear()
        .creation_flags(CREATE_NO_WINDOW);
    if let Ok(sys_root) = std::env::var("SystemRoot") {
        cmd.env("SystemRoot", &sys_root);
        cmd.env("WINDIR", &sys_root);
    }
    let output = cmd.output().map_err(|e| e.to_string())?;
    if let Some(id) = read_id(&id_path) {
        return Ok(id);
    }
    let msg = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let msg = if msg.is_empty() { String::from_utf8_lossy(&output.stdout).trim().to_string() } else { msg };
    Err(msg.chars().take(300).collect())
}

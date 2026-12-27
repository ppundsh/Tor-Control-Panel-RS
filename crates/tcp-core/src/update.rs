//! Program updates (same release standard as CBXShell-RS and NasLanManager): every release
//! carries `latest.json` with the program URL, a minisign (Ed25519) signature made by CI, and a
//! maintainer YubiKey approval of `version + sha256`. The public keys are compiled in
//! (`assets/updater.pub`, `assets/release-approvers.pub`); only release assets of [`REPO`] are
//! accepted, and only newer versions. The program is portable: the update is the new
//! `TorControlPanel-RS.exe` itself, swapped in by the GUI (see `tcp-gui/src/self_update.rs`).

use crate::update_core::{self, Manifest};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct UpdateConfig {
    /// Check once a day (through Tor) and say when a new version is out. Off by default.
    pub daily: bool,
    /// Unix time of the last automatic check.
    pub last_check_unix: u64,
}


impl UpdateConfig {
    pub fn issue(&self) -> Option<&'static str> {
        None
    }
}

/// The repository releases come from. Fixed at build time: a configurable repository would let
/// anyone who can edit the configuration point the updater elsewhere.
pub const REPO: &str = "ppundsh/tor-control-panel-rs";
pub const RELEASES_PAGE: &str = "https://github.com/ppundsh/tor-control-panel-rs/releases";
/// `latest.json` of the newest published (non-draft) release.
pub const MANIFEST_URL: &str = "https://github.com/ppundsh/tor-control-panel-rs/releases/latest/download/latest.json";
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;
/// The program is about 10 MB; anything far larger is not it.
pub const MAX_INSTALLER_BYTES: usize = 64 * 1024 * 1024;

/// minisign public key that verifies installers (CI signs every release with its secret key).
pub const PUBLIC_KEY_FILE: &str = include_str!("../../../assets/updater.pub");
/// Maintainer YubiKey keys; once one is listed, every update also needs their approval.
pub const APPROVERS_FILE: &str = include_str!("../../../assets/release-approvers.pub");

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct UpdateInfo {
    pub current: String,
    pub latest: String,
    pub newer: bool,
    pub page: String,
    /// Installer URL (always a release asset of [`REPO`]).
    pub url: String,
    pub notes: String,
    pub pub_date: String,
    /// The release carries a maintainer approval (checked again after the download).
    pub approved: bool,
    /// This build requires that approval.
    pub approval_required: bool,
}

/// HTTP GET through a local SOCKS5 proxy (Tor's SocksPort) with a size cap; `Ok(None)` for
/// 404. Hostnames are handed to the proxy unresolved, so DNS goes through Tor too; there is
/// no direct fallback.
pub fn http_get_via_socks(
    url: &str,
    socks_port: u16,
    timeout: std::time::Duration,
    max: usize,
) -> Result<Option<Vec<u8>>, String> {
    use std::io::Read;
    let proxy = ureq::Proxy::new(format!("socks5://127.0.0.1:{socks_port}")).map_err(|e| e.to_string())?;
    let agent = ureq::AgentBuilder::new()
        .proxy(proxy)
        .timeout(timeout)
        .user_agent(concat!("tor-control-panel-rs/", env!("CARGO_PKG_VERSION")))
        .build();
    let resp = match agent.get(url).call() {
        Ok(r) => r,
        Err(ureq::Error::Status(404, _)) => return Ok(None),
        Err(ureq::Error::Status(code, _)) => return Err(format!("HTTP {code}")),
        Err(e) => return Err(e.to_string()),
    };
    let mut buf = Vec::new();
    resp.into_reader()
        .take(max as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if buf.len() > max {
        return Err(format!("the download is larger than {} MB", max / (1024 * 1024)));
    }
    Ok(Some(buf))
}

/// "x64" (the installer's file name suffix).
pub fn arch() -> &'static str {
    "x64"
}

/// True when this build has an update signing key (without one, updates are disabled).
pub fn signing_configured() -> bool {
    update_core::normalize_public_key(PUBLIC_KEY_FILE).is_some()
}

/// True when this build requires a YubiKey approval for updates.
pub fn approval_required() -> bool {
    approval_required_with(APPROVERS_FILE)
}

fn approval_required_with(approvers: &str) -> bool {
    !update_core::parse_approver_keys(approvers).is_empty()
        || !update_core::parse_openpgp_approver_keys(approvers).is_empty()
}

/// Compares versions; a pre-release counts as older than the release.
pub fn newer(latest: &str, current: &str) -> bool {
    update_core::is_newer(latest, current)
}

/// Parses `latest.json` into what the control center shows.
pub fn info_from_manifest(text: &str, current: &str) -> Result<(UpdateInfo, Manifest), String> {
    let m = update_core::parse_manifest(text)?;
    let latest = m.version.trim_start_matches(['v', 'V']).to_string();
    let info = UpdateInfo {
        current: current.to_string(),
        newer: newer(&latest, current),
        page: format!(
            "{RELEASES_PAGE}/tag/v{}",
            update_core::sanitize_version_for_file(&latest)
        ),
        latest,
        url: m.url.clone(),
        notes: m.notes.clone(),
        pub_date: m.pub_date.clone(),
        approved: !m.approval.trim().is_empty(),
        approval_required: approval_required(),
    };
    Ok((info, m))
}

/// Checks a downloaded installer: a Windows executable, signed with the release key, and (when
/// this build lists approvers) approved by a maintainer YubiKey over `version + sha256`.
pub fn verify_installer(data: &[u8], m: &Manifest) -> Result<(), String> {
    verify_installer_with(data, m, PUBLIC_KEY_FILE, APPROVERS_FILE)
}

pub fn verify_installer_with(data: &[u8], m: &Manifest, public_key: &str, approvers: &str) -> Result<(), String> {
    verify_signature(data, m, public_key)?;
    verify_approval(data, m, approvers)
}

/// The release workflow's own check of a signed program file, made before the maintainer's
/// approval exists: `latest.json` parses, and the program file next to it (the last part
/// of the address) carries a signature of the key in this build. Never used to install.
pub fn verify_release_folder(manifest: &std::path::Path) -> Result<String, String> {
    verify_release_folder_with(manifest, PUBLIC_KEY_FILE)
}

fn verify_release_folder_with(manifest: &std::path::Path, public_key: &str) -> Result<String, String> {
    let text = std::fs::read_to_string(manifest).map_err(|e| format!("{}: {e}", manifest.display()))?;
    let m = update_core::parse_manifest(&text)?;
    let name = m.url.rsplit('/').next().unwrap_or_default();
    let file = manifest.with_file_name(name);
    let data = std::fs::read(&file).map_err(|e| format!("{}: {e}", file.display()))?;
    verify_signature(&data, &m, public_key)?;
    Ok(name.to_string())
}

fn verify_signature(data: &[u8], m: &Manifest, public_key: &str) -> Result<(), String> {
    if data.len() < 2 || &data[..2] != b"MZ" {
        return Err("the download is not a Windows executable".into());
    }
    let key = update_core::normalize_public_key(public_key).ok_or("this build has no update signing key")?;
    let pk = minisign_verify::PublicKey::from_base64(&key).map_err(|e| format!("public key: {e}"))?;
    let sig = minisign_verify::Signature::decode(&m.signature).map_err(|e| format!("signature: {e}"))?;
    pk.verify(data, &sig, true)
        .map_err(|e| format!("installer signature verification failed: {e}"))
}

fn verify_approval(data: &[u8], m: &Manifest, approvers: &str) -> Result<(), String> {
    use update_core::*;
    let sk_keys = parse_approver_keys(approvers);
    let pgp_keys = parse_openpgp_approver_keys(approvers);
    if sk_keys.is_empty() && pgp_keys.is_empty() {
        return Ok(()); // approval not configured for this build
    }
    let fail = |e: &str| format!("maintainer YubiKey approval missing or invalid: {e}");
    if m.approval.trim().is_empty() {
        return Err(fail("no approval in latest.json"));
    }
    let version = m.version.trim_start_matches(['v', 'V']);
    let statement = approval_statement(version, &hex(&sha256(data)));
    let checks: Vec<Ed25519Check> = if is_openpgp_approval(&m.approval) {
        prepare_openpgp_approval_checks(&m.approval, statement.as_bytes(), &pgp_keys).map_err(|e| fail(&e))?
    } else {
        vec![prepare_approval_check(&m.approval, statement.as_bytes(), &sk_keys).map_err(|e| fail(&e))?]
    };
    let ok = checks.iter().any(|c| {
        match (
            ed25519_compact::PublicKey::from_slice(&c.public_key),
            ed25519_compact::Signature::from_slice(&c.signature),
        ) {
            (Ok(pk), Ok(sig)) => pk.verify(&c.message, &sig).is_ok(),
            _ => false,
        }
    });
    if ok {
        Ok(())
    } else {
        Err(fail("signature does not match an approver key"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_compact::{KeyPair, Seed};

    fn b64(b: &[u8]) -> String {
        const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for c in b.chunks(3) {
            let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
            out.push(A[(n >> 18) as usize & 63] as char);
            out.push(A[(n >> 12) as usize & 63] as char);
            out.push(if c.len() > 1 {
                A[(n >> 6) as usize & 63] as char
            } else {
                '='
            });
            out.push(if c.len() > 2 { A[n as usize & 63] as char } else { '=' });
        }
        out
    }

    /// A legacy ("Ed") minisign key and signature made with ed25519-compact.
    fn minisign(seed: u8, data: &[u8]) -> (String, String) {
        let kp = KeyPair::from_seed(Seed::new([seed; 32]));
        let id = [7u8; 8];
        let mut pk = b"Ed".to_vec();
        pk.extend_from_slice(&id);
        pk.extend_from_slice(kp.pk.as_ref());
        let sig = kp.sk.sign(data, None);
        let mut line = b"Ed".to_vec();
        line.extend_from_slice(&id);
        line.extend_from_slice(sig.as_ref());
        let trusted = "timestamp:1700000000\tfile:TorControlPanel-RS-x64.exe";
        let mut g = sig.as_ref().to_vec();
        g.extend_from_slice(trusted.as_bytes());
        let global = kp.sk.sign(&g, None);
        let text = format!(
            "untrusted comment: test\n{}\ntrusted comment: {trusted}\n{}",
            b64(&line),
            b64(global.as_ref())
        );
        (format!("untrusted comment: minisign public key\n{}", b64(&pk)), text)
    }

    fn manifest(sig: &str, version: &str) -> String {
        format!(
            r#"{{"version":"{version}","notes":"n","pub_date":"2026-11-22T00:00:00Z",
            "platforms":{{"windows-x86_64":{{"url":"https://github.com/ppundsh/tor-control-panel-rs/releases/download/v{version}/TorControlPanel-RS-{version}-x64.exe","signature":"{}"}}}}}}"#,
            b64(sig.as_bytes())
        )
    }

    #[test]
    fn versions() {
        assert!(newer("v0.2.0", "0.1.9"));
        assert!(newer("1.2.10", "1.2.9"));
        assert!(!newer("1.2", "1.2.0"));
        assert!(!newer("0.1.0", "0.2.0"));
        assert!(newer("0.2.0", "0.2.0-rc1"));
        assert!(!newer("0.2.0-rc2", "0.2.0"));
        assert!(UpdateConfig::default().issue().is_none());
    }

    #[test]
    fn signed_installer_verifies() {
        let data = b"MZ installer bytes".to_vec();
        let (pk, sig) = minisign(1, &data);
        let (info, m) = info_from_manifest(&manifest(&sig, "0.9.0"), "0.1.0").unwrap();
        assert!(info.newer && info.latest == "0.9.0" && !info.approved);
        assert!(info.page.ends_with("/tag/v0.9.0"));
        verify_installer_with(&data, &m, &pk, "").unwrap();
        // Tampered data, another key, a non-executable, no key at all.
        let mut bad = data.clone();
        bad[5] ^= 1;
        assert!(verify_installer_with(&bad, &m, &pk, "").is_err());
        let (other, _) = minisign(2, &data);
        assert!(verify_installer_with(&data, &m, &other, "").is_err());
        assert!(verify_installer_with(b"PK zip", &m, &pk, "").is_err());
        assert!(verify_installer_with(&data, &m, "# none\n", "").is_err());
        // Approvers listed but no approval in the manifest.
        assert!(verify_installer_with(&data, &m, &pk, APPROVERS_FILE).is_err() || !approval_required());
    }

    /// `latest.json` as `ds approve` writes it: another file name, a `sha256` field and the
    /// base64 of the whole .sig file, line end included.
    #[test]
    fn a_manifest_of_the_shared_release_tools_is_accepted() {
        let data = b"MZ program".to_vec();
        let (pk, sig) = minisign(1, &data);
        let name = "tor-control-panel-rs-0.2.0-windows-x64-setup.exe";
        let text = format!(
            r#"{{"version":"0.2.0","notes":"- a\n- b","pub_date":"2026-12-27T00:00:00Z","platforms":{{"windows-x86_64":{{
            "url":"https://github.com/ppundsh/tor-control-panel-rs/releases/download/v0.2.0/{name}",
            "signature":"{}","sha256":"{}","approval":"-----BEGIN PGP SIGNATURE-----"}}}}}}"#,
            b64(format!("{sig}\n").as_bytes()),
            update_core::hex(&update_core::sha256(&data)),
        );
        let (info, m) = info_from_manifest(&text, "0.1.1").unwrap();
        assert!(info.newer && info.approved);
        verify_installer_with(&data, &m, &pk, "").unwrap();
        // The approval is read from the same place and still has to be valid.
        assert!(verify_installer_with(&data, &m, &pk, APPROVERS_FILE).unwrap_err().contains("approval"));

        let dir = std::env::temp_dir().join(format!("tcp-release-folder-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (json, exe) = (dir.join("latest.json"), dir.join(name));
        std::fs::write(&json, &text).unwrap();
        let missing = verify_release_folder_with(&json, &pk);
        std::fs::write(&exe, &data).unwrap();
        let good = verify_release_folder_with(&json, &pk);
        std::fs::write(&exe, b"MZ another program").unwrap();
        let changed = verify_release_folder_with(&json, &pk);
        let _ = std::fs::remove_file(&exe);
        let _ = std::fs::remove_file(&json);
        let _ = std::fs::remove_dir(&dir);
        assert_eq!(good.as_deref(), Ok(name));
        assert!(missing.is_err() && changed.is_err());
    }

    /// `ds release` and `ds approve` accept only the bare key file.
    #[test]
    fn the_key_file_has_no_comments_of_its_own() {
        assert_eq!(PUBLIC_KEY_FILE.lines().count(), 2);
        assert!(update_core::normalize_public_key(PUBLIC_KEY_FILE).is_some());
    }

    #[test]
    fn foreign_urls_are_refused() {
        let (_, sig) = minisign(1, b"MZ");
        let ok = manifest(&sig, "0.9.0");
        let evil = ok.replace("ppundsh/tor-control-panel-rs", "someone/else");
        assert!(info_from_manifest(&evil, "0.1.0").is_err());
        let dots = ok.replace("download/v0.9.0", "download/../../x");
        assert!(info_from_manifest(&dots, "0.1.0").is_err());
        let plain = ok.replace("https://github.com", "http://github.com");
        assert!(info_from_manifest(&plain, "0.1.0").is_err());
    }
}

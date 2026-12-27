//! Secret settings kept apart from `settings.toml`.
//!
//! `secrets.dat` (next to `settings.toml`) holds the control port password, the upstream
//! proxy credentials, the custom bridge lines and the address book. The GUI registers a
//! codec backed by Windows DPAPI, so the file can only be decrypted by the same Windows
//! account on the same computer. A copied file that cannot be decrypted is set aside and
//! its contents are cleared (see [`SecretsStatus`]).
//!
//! A settings export bundles both files, encrypted with a password of the user's choice
//! (Argon2id + AES-256-GCM), so settings can be moved to another computer.

use crate::config::{AppConfig, Bookmark};
use crate::vault::BookLock;
use ring::aead;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use zeroize::{Zeroize, Zeroizing};

/// Encrypts / decrypts the secrets file (DPAPI on Windows).
#[derive(Clone, Copy)]
pub struct SecretCodec {
    pub protect: fn(&[u8]) -> Result<Vec<u8>, String>,
    pub unprotect: fn(&[u8]) -> Result<Vec<u8>, String>,
}

static CODEC: OnceLock<SecretCodec> = OnceLock::new();

/// Registers the codec once at start-up (before the configuration is loaded).
pub fn set_codec(codec: SecretCodec) {
    let _ = CODEC.set(codec);
}

/// `TCPS1` = codec-protected; `TCPS0` = no codec available (tests, non-Windows builds).
const MAGIC_PROTECTED: &[u8] = b"TCPS1\n";
const MAGIC_PLAIN: &[u8] = b"TCPS0\n";

/// What happened to the secrets when the configuration was loaded.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum SecretsStatus {
    /// Loaded from `secrets.dat`, or there were none.
    #[default]
    Ok,
    /// `secrets.dat` exists but cannot be decrypted (copied from another computer or
    /// Windows account). The secret settings were cleared; the file was renamed to `kept`.
    Unreadable { reason: String, kept: PathBuf },
    /// `settings.toml` says secrets were saved, but `secrets.dat` is missing.
    Missing,
    /// `secrets.dat` exists but could not be read (held by another program, access
    /// denied). The file is left alone: nothing is written over it in this session.
    ReadFailed { reason: String },
}

/// The secret part of the configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct SecretStore {
    pub control_password: String,
    pub proxy_username: String,
    pub proxy_password: String,
    pub bridges: Vec<String>,
    pub pinned_bridges: Vec<String>,
    pub bookmarks: Vec<Bookmark>,
    pub onion_auth: Vec<crate::onion_auth::OnionAuthKey>,
    /// Key of the site icon cache (only while the address book has no master password).
    pub icon_key: String,
}

impl SecretStore {
    pub fn from_config(cfg: &AppConfig) -> Self {
        let n = &cfg.network;
        Self {
            control_password: if n.control_password_fixed { n.control_password.to_string() } else { String::new() },
            proxy_username: n.proxy_username.clone(),
            proxy_password: n.proxy_password.to_string(),
            bridges: n.bridges.clone(),
            pinned_bridges: n.pinned_bridges.clone(),
            bookmarks: cfg.bookmarks.clone(),
            onion_auth: cfg.onion_auth_keys.clone(),
            icon_key: cfg.icon_key.to_string(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.control_password.is_empty()
            && self.proxy_username.is_empty()
            && self.proxy_password.is_empty()
            && self.bridges.is_empty()
            && self.pinned_bridges.is_empty()
            && self.bookmarks.is_empty()
            && self.onion_auth.is_empty()
            && self.icon_key.is_empty()
    }

    pub fn apply_to(&self, cfg: &mut AppConfig) {
        let n = &mut cfg.network;
        if n.control_password_fixed {
            n.control_password = Zeroizing::new(self.control_password.clone());
        }
        n.proxy_username = self.proxy_username.clone();
        n.proxy_password = Zeroizing::new(self.proxy_password.clone());
        n.bridges = self.bridges.clone();
        n.pinned_bridges = self.pinned_bridges.clone();
        cfg.bookmarks = self.bookmarks.clone();
        cfg.onion_auth_keys = self.onion_auth.clone();
        cfg.icon_key = Zeroizing::new(self.icon_key.clone());
    }

    /// Clears the secret fields of a configuration.
    pub fn clear_in(cfg: &mut AppConfig) {
        Self::default().apply_to(cfg);
        cfg.network.control_password = Zeroizing::new(String::new());
    }
}

/// Reads a file, waiting out a short lock by another program (virus scanner, sync).
pub(crate) fn read_patiently(path: &Path) -> std::io::Result<Vec<u8>> {
    let mut tries = 0;
    loop {
        match std::fs::read(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound && tries < 10 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            other => return other,
        }
    }
}

/// Writes a file through a temporary one that is flushed to disk before it replaces the
/// old file, so a crash or power loss leaves either the old or the new contents.
pub fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".tmp");
    let tmp = path.with_file_name(name);
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)
}

/// A name beside `path` that no file has yet (`secrets.dat.unreadable`,
/// `secrets.dat.2.unreadable`, …).
fn unused_name(path: &Path, suffix: &str) -> PathBuf {
    let base = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
    (1..)
        .map(|n| path.with_file_name(if n == 1 { format!("{base}.{suffix}") } else { format!("{base}.{n}.{suffix}") }))
        .find(|p| !p.exists())
        .unwrap_or_else(|| path.with_extension(suffix))
}

/// `secrets.dat` beside a `settings.toml`.
pub fn secrets_path(settings_file: &Path) -> PathBuf {
    settings_file.with_file_name("secrets.dat")
}

pub fn encode(store: &SecretStore) -> Result<Vec<u8>, String> {
    let json = Zeroizing::new(serde_json::to_vec(store).map_err(|e| e.to_string())?);
    match CODEC.get() {
        Some(c) => {
            let mut out = MAGIC_PROTECTED.to_vec();
            out.extend((c.protect)(&json)?);
            Ok(out)
        }
        None => {
            let mut out = MAGIC_PLAIN.to_vec();
            out.extend_from_slice(&json);
            Ok(out)
        }
    }
}

pub fn decode(data: &[u8]) -> Result<SecretStore, String> {
    let json: Zeroizing<Vec<u8>> = if let Some(body) = data.strip_prefix(MAGIC_PROTECTED) {
        let c = CODEC.get().ok_or_else(|| "no decryption available".to_string())?;
        Zeroizing::new((c.unprotect)(body)?)
    } else if let Some(body) = data.strip_prefix(MAGIC_PLAIN) {
        // With a codec registered every file this program writes is protected; a plain
        // file can only have been planted (it would bypass the encryption).
        if CODEC.get().is_some() {
            return Err("unprotected secrets file refused".to_string());
        }
        Zeroizing::new(body.to_vec())
    } else {
        return Err("unknown format".to_string());
    };
    serde_json::from_slice(&json).map_err(|e| e.to_string())
}

/// Protects a cache file's contents the same way as `secrets.dat` (DPAPI on Windows:
/// readable only by this Windows account on this computer).
pub fn protect_blob(plain: &[u8]) -> Result<Vec<u8>, String> {
    match CODEC.get() {
        Some(c) => {
            let mut out = MAGIC_PROTECTED.to_vec();
            out.extend((c.protect)(plain)?);
            Ok(out)
        }
        None => {
            let mut out = MAGIC_PLAIN.to_vec();
            out.extend_from_slice(plain);
            Ok(out)
        }
    }
}

/// Opens a file written by [`protect_blob`].
pub fn unprotect_blob(data: &[u8]) -> Result<Vec<u8>, String> {
    if let Some(body) = data.strip_prefix(MAGIC_PROTECTED) {
        let c = CODEC.get().ok_or_else(|| "no decryption available".to_string())?;
        (c.unprotect)(body)
    } else if let Some(body) = data.strip_prefix(MAGIC_PLAIN) {
        // As in `decode`: with a codec registered a plain file was not written by us.
        if CODEC.get().is_some() {
            return Err("unprotected file refused".to_string());
        }
        Ok(body.to_vec())
    } else {
        Err("unknown format".to_string())
    }
}

/// Reads `secrets.dat` into `cfg`; returns what happened.
pub fn load_into(cfg: &mut AppConfig, settings_file: &Path) -> SecretsStatus {
    let path = secrets_path(settings_file);
    cfg.secrets_checked = true;
    // Secrets come from secrets.dat only: any left in settings.toml are not used.
    SecretStore::clear_in(cfg);
    let status = match read_patiently(&path) {
        Ok(data) => match decode(&data) {
            Ok(store) => {
                store.apply_to(cfg);
                SecretsStatus::Ok
            }
            Err(reason) => {
                SecretStore::clear_in(cfg);
                let kept = unused_name(&path, "unreadable");
                // In use by another program it cannot be renamed, but often copied. With
                // neither, the file must stay as it is.
                match std::fs::rename(&path, &kept).or_else(|_| std::fs::copy(&path, &kept).map(|_| ())) {
                    Ok(()) => SecretsStatus::Unreadable { reason, kept },
                    Err(e) => {
                        let _ = std::fs::remove_file(&kept);
                        SecretsStatus::ReadFailed { reason: format!("{reason}; {e}") }
                    }
                }
            }
        },
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => SecretsStatus::ReadFailed { reason: e.to_string() },
        Err(_) if cfg.secrets_in_file => SecretsStatus::Missing,
        Err(_) => SecretsStatus::Ok,
    };
    // With a master password the address book is in `addressbook.dat`, opened later.
    if cfg.address_book_locked || crate::vault::path(settings_file).exists() {
        cfg.book_lock = BookLock::Locked;
        cfg.bookmarks.clear();
        cfg.icon_key = Zeroizing::new(String::new());
    } else {
        cfg.book_lock = BookLock::Off;
    }
    status
}

/// Removes the address book from copies of `secrets.dat` kept earlier (`.bak`,
/// `.unreadable`), once it has a master password. Copies that cannot be decrypted here
/// are left as they are. Returns the names of the copies that could not be read or
/// changed and may still hold it.
pub fn strip_address_book_copies(settings_file: &Path) -> Vec<String> {
    let mut left = Vec::new();
    let Some(dir) = settings_file.parent() else { return left };
    let Ok(rd) = std::fs::read_dir(dir) else { return left };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if !name.starts_with("secrets.dat.") || name.ends_with(".tmp") {
            continue;
        }
        let Ok(data) = std::fs::read(e.path()) else {
            left.push(name);
            continue;
        };
        let Ok(mut store) = decode(&data) else { continue };
        if store.bookmarks.is_empty() && store.icon_key.is_empty() {
            continue;
        }
        store.bookmarks.clear();
        store.icon_key.zeroize();
        if !encode(&store).is_ok_and(|out| write_atomic(&e.path(), &out).is_ok()) {
            left.push(name);
        }
    }
    left
}

/// Keeps a file that could not be read as `<name>.broken`, before a new one replaces it.
pub fn keep_broken(path: &Path) -> std::io::Result<()> {
    std::fs::copy(path, broken_path(path)).map(|_| ())
}

/// The name [`keep_broken`] uses.
pub fn broken_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".broken");
    path.with_file_name(name)
}

/// Writes (or removes) `secrets.dat`; sets `cfg.secrets_in_file`.
pub fn save_from(cfg: &mut AppConfig, settings_file: &Path) -> Result<(), String> {
    let path = secrets_path(settings_file);
    let read_failed = matches!(cfg.secrets_status, SecretsStatus::ReadFailed { .. });
    // The address book first: with a master password it goes to `addressbook.dat`.
    // Switching it off waits for a `secrets.dat` that can be written.
    let removing = matches!(cfg.book_lock, BookLock::Removing) && !read_failed;
    let mut first_vault = false;
    if let BookLock::Open(v) = &cfg.book_lock {
        first_vault = !crate::vault::path(settings_file).exists();
        let contents = crate::vault::Contents { bookmarks: cfg.bookmarks.clone(), icon_key: cfg.icon_key.to_string() };
        v.save(settings_file, &contents).map_err(|e| e.to_string())?;
    }
    cfg.address_book_locked = cfg.book_lock.is_on() && !removing;
    // The file is there but was never read: its contents are not in `cfg`.
    if read_failed {
        cfg.secrets_in_file = true;
        return Ok(());
    }
    let mut store = SecretStore::from_config(cfg);
    if cfg.address_book_locked {
        store.bookmarks.clear();
        store.icon_key.zeroize();
    }
    // A configuration that never read the existing file (e.g. one imported or built from
    // defaults) must not destroy it: keep a copy before replacing it.
    if !cfg.secrets_checked && path.exists() {
        let stamp = crate::clock::unix_now();
        std::fs::rename(&path, unused_name(&path, &format!("{stamp}.bak"))).map_err(|e| e.to_string())?;
    }
    cfg.secrets_checked = true;
    if store.is_empty() {
        let _ = std::fs::remove_file(&path);
        cfg.secrets_in_file = false;
    } else {
        let data = encode(&store)?;
        write_atomic(&path, &data).map_err(|e| e.to_string())?;
        cfg.secrets_in_file = true;
    }
    if removing {
        std::fs::remove_file(crate::vault::path(settings_file)).or_else(|e| match e.kind() {
            std::io::ErrorKind::NotFound => Ok(()),
            _ => Err(e.to_string()),
        })?;
        cfg.book_lock = BookLock::Off;
    }
    if first_vault {
        cfg.book_copies_left = strip_address_book_copies(settings_file);
    }
    Ok(())
}

// ---- Password-protected backups ----------------------------------------------------------

use base64::Engine as _;

#[derive(Serialize, Deserialize)]
struct ExportEnvelope {
    format: String,
    kdf: crate::password::KdfParams,
    salt: String,
    nonce: String,
    ciphertext: String,
}

/// Encrypts `plain` with `password` (Argon2id + AES-256-GCM), labelled with `format` (checked again on opening).
pub fn seal_with_password(format: &str, password: &str, plain: &[u8]) -> Result<String, String> {
    let rng = SystemRandom::new();
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    rng.fill(&mut salt).map_err(|_| "rng".to_string())?;
    rng.fill(&mut nonce).map_err(|_| "rng".to_string())?;
    let key = crate::password::derive_key(password, &salt)?;
    let unbound = aead::UnboundKey::new(&aead::AES_256_GCM, &key[..]).map_err(|_| "key".to_string())?;
    let sealing = aead::LessSafeKey::new(unbound);
    let mut data = plain.to_vec();
    sealing
        .seal_in_place_append_tag(aead::Nonce::assume_unique_for_key(nonce), aead::Aad::from(format.as_bytes()), &mut data)
        .map_err(|_| "encrypt".to_string())?;
    let env = ExportEnvelope {
        format: format.to_string(),
        kdf: crate::password::KdfParams::current(),
        salt: hex::encode(salt),
        nonce: hex::encode(nonce),
        ciphertext: base64::engine::general_purpose::STANDARD.encode(&data),
    };
    data.zeroize();
    serde_json::to_string_pretty(&env).map_err(|e| e.to_string())
}

/// Opens what [`seal_with_password`] made with the same `format`.
pub fn open_with_password(format: &str, text: &str, password: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let env: ExportEnvelope = serde_json::from_str(text).map_err(|_| "not an encrypted backup".to_string())?;
    if env.format != format {
        return Err("unsupported backup format".to_string());
    }
    if !env.kdf.is_current() {
        return Err("unsupported backup parameters".to_string());
    }
    let salt: [u8; crate::password::SALT_LEN] = hex::decode(&env.salt)
        .map_err(|e| e.to_string())?
        .try_into()
        .map_err(|_| "bad salt".to_string())?;
    let nonce: [u8; 12] = hex::decode(&env.nonce)
        .map_err(|e| e.to_string())?
        .try_into()
        .map_err(|_| "bad nonce".to_string())?;
    let mut data = Zeroizing::new(
        base64::engine::general_purpose::STANDARD.decode(env.ciphertext.as_bytes()).map_err(|e| e.to_string())?,
    );
    let key = crate::password::derive_key(password, &salt)?;
    let unbound = aead::UnboundKey::new(&aead::AES_256_GCM, &key[..]).map_err(|_| "key".to_string())?;
    let opening = aead::LessSafeKey::new(unbound);
    let plain = opening
        .open_in_place(aead::Nonce::assume_unique_for_key(nonce), aead::Aad::from(format.as_bytes()), &mut data)
        .map_err(|_| "wrong password or damaged file".to_string())?;
    Ok(Zeroizing::new(plain.to_vec()))
}

/// Settings that name programs, folders or service endpoints on this computer. An
/// export from someone else (or from a tampered file) must not be able to point them
/// elsewhere — e.g. `tor_browser_path = \\attacker\share\firefox.exe` — so an import
/// keeps the local values.
pub fn keep_local_programs(imported: &mut AppConfig, local: &AppConfig) {
    // The master password and the icon cache belong to this computer as well. A locked
    // address book cannot take the imported entries (the GUI asks to open it first).
    imported.book_lock = local.book_lock.clone();
    imported.address_book_locked = local.address_book_locked;
    imported.icon_key = local.icon_key.clone();
    if matches!(local.book_lock, BookLock::Locked) {
        imported.bookmarks.clear();
    }
    imported.tor_browser_path = local.tor_browser_path.clone();
    imported.transports = local.transports.clone();
    imported.network.bridges_file_path = local.network.bridges_file_path.clone();
    imported.network.moat_meek_reflector = local.network.moat_meek_reflector.clone();
    imported.network.moat_meek_front = local.network.moat_meek_front.clone();
    imported.server.server_dns_resolv_conf_file = local.server.server_dns_resolv_conf_file.clone();
    for hs in &mut imported.hidden_services.services {
        hs.dir = local
            .hidden_services
            .services
            .iter()
            .find(|l| l.name == hs.name)
            .map(|l| l.dir.clone())
            .unwrap_or_default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_file_split_and_unreadable() {
        let dir = std::env::temp_dir().join(format!("tcp_secrets_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let settings = dir.join("settings.toml");
        let mut cfg = AppConfig::default();
        cfg.network.proxy_password = Zeroizing::new("hunter2".into());
        cfg.network.bridges = vec!["obfs4 1.2.3.4:443 AAAA cert=x iat-mode=0".into()];
        cfg.save_atomic(&settings).unwrap();
        let toml_text = std::fs::read_to_string(&settings).unwrap();
        assert!(!toml_text.contains("hunter2") && !toml_text.contains("1.2.3.4"));
        let loaded = AppConfig::load_or_default(&settings).unwrap();
        assert_eq!(loaded.network.proxy_password.as_str(), "hunter2");
        assert_eq!(loaded.secrets_status, SecretsStatus::Ok);
        // A file that cannot be decrypted is set aside and the secrets are cleared.
        std::fs::write(secrets_path(&settings), b"TCPS1\ngarbage").unwrap();
        let loaded = AppConfig::load_or_default(&settings).unwrap();
        assert!(matches!(loaded.secrets_status, SecretsStatus::Unreadable { .. }));
        assert!(loaded.network.proxy_password.is_empty() && loaded.network.bridges.is_empty());
        assert!(!secrets_path(&settings).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod blob_tests {
    #[test]
    fn blob_roundtrip() {
        let b = super::protect_blob(b"{\"a\":1}").unwrap();
        assert_eq!(super::unprotect_blob(&b).unwrap(), b"{\"a\":1}");
        // Unprotected JSON is not accepted.
        assert!(super::unprotect_blob(b"{\"x\":2}").is_err());
        assert!(super::unprotect_blob(b"garbage").is_err());
    }
}

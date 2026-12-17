//! Address book master password (`addressbook.dat` beside `settings.toml`).
//!
//! The address book and the key of the icon cache are sealed with a random data key
//! (AES-256-GCM). The data key itself is stored wrapped once per way in, each of which
//! opens it on its own; there is always at least one:
//!
//! * by a key derived from the master password (Argon2id, 64 MiB, 3 passes), if one is set;
//! * by a key derived from a security key's `hmac-secret` output (FIDO2, e.g. YubiKey),
//!   one wrap per registered key.
//!
//! The file is in addition protected with the secrets codec (DPAPI on Windows), so it
//! cannot be opened on another computer or Windows account either. Windows identity
//! verification before opening with the password is done by the GUI; it is a gate, not
//! part of the key.

use crate::config::Bookmark;
use ring::aead;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

const FORMAT: &str = "tcp-address-book-v1";
/// A file this big was not written here (a few thousand entries are far smaller).
const MAX_FILE: u64 = 16 * 1024 * 1024;
const MAX_KEYS: usize = 16;
/// Longest name of a security key, in characters.
pub const MAX_KEY_NAME: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultError {
    /// Wrong password, or the security key's answer does not open the file.
    WrongSecret,
    /// The security key used is not one registered for this address book.
    UnknownKey,
    /// `addressbook.dat` is not there.
    Missing,
    Damaged(String),
    Io(String),
    /// A new master password that is too easy to guess.
    WeakPassword(crate::password::Weakness),
    /// The change would leave neither a password nor a security key to open the file.
    LastWayIn,
}

impl std::fmt::Display for VaultError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WrongSecret => f.write_str("wrong password or security key"),
            Self::UnknownKey => f.write_str("this security key is not registered"),
            Self::Missing => f.write_str("addressbook.dat not found"),
            Self::Damaged(e) => write!(f, "damaged file: {e}"),
            Self::Io(e) => f.write_str(e),
            Self::WeakPassword(w) => write!(f, "password too weak ({w:?})"),
            Self::LastWayIn => f.write_str("the last way to open bookmarks cannot be removed"),
        }
    }
}

/// State of the address book lock, kept with the configuration (not saved in it).
#[derive(Debug, Clone, Default)]
pub enum BookLock {
    /// No master password: the address book is in `secrets.dat`.
    #[default]
    Off,
    /// Master password set, address book not opened: `bookmarks` is empty and saving
    /// leaves `addressbook.dat` as it is.
    Locked,
    /// Opened: saving writes `addressbook.dat`.
    Open(Box<OpenVault>),
    /// Being switched off: the next save moves the entries to `secrets.dat` and removes
    /// `addressbook.dat`.
    Removing,
}

impl BookLock {
    pub fn is_on(&self) -> bool {
        !matches!(self, Self::Off)
    }
}

/// What the address book file holds.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Contents {
    pub bookmarks: Vec<Bookmark>,
    /// Key of the icon cache (hex), see [`crate::icon_store`].
    pub icon_key: String,
}

#[derive(Clone, Serialize, Deserialize)]
struct Sealed {
    nonce: String,
    ciphertext: String,
}

#[derive(Clone, Serialize, Deserialize)]
struct KeyWrap {
    /// FIDO2 credential id (hex).
    credential: String,
    /// The name the user gave the key.
    #[serde(default)]
    name: String,
    wrap: Sealed,
}

/// The data key wrapped by the key derived from the master password.
#[derive(Clone, Serialize, Deserialize)]
struct PasswordWrap {
    kdf: crate::password::KdfParams,
    /// Password key salt (hex).
    salt: String,
    wrap: Sealed,
}

#[derive(Clone, Serialize, Deserialize)]
struct Envelope {
    format: String,
    /// Absent when only security keys open the file.
    password: Option<PasswordWrap>,
    /// `hmac-secret` salt sent to the security keys (hex, 32 bytes).
    key_salt: String,
    keys: Vec<KeyWrap>,
    data: Sealed,
}

/// Credentials and salt to ask a security key with (FIDO2 `hmac-secret`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRequest {
    pub credentials: Vec<Vec<u8>>,
    pub salt: [u8; 32],
}

/// A registered security key: its credential id (hex) and name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInfo {
    pub id: String,
    pub name: String,
}

/// A key name as stored: trimmed, not empty, no control characters, not too long.
fn key_name(name: &str) -> Result<String, VaultError> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > MAX_KEY_NAME || name.chars().any(char::is_control) {
        return Err(VaultError::Damaged("bad key name".into()));
    }
    Ok(name.to_string())
}

fn key_infos(keys: &[KeyWrap]) -> Vec<KeyInfo> {
    keys.iter().map(|k| KeyInfo { id: k.credential.clone(), name: k.name.clone() }).collect()
}

/// An opened address book file: its data key and the wraps to write back.
#[derive(Clone)]
pub struct OpenVault {
    data_key: Zeroizing<[u8; 32]>,
    password: Option<PasswordWrap>,
    key_salt: [u8; 32],
    keys: Vec<KeyWrap>,
}

impl std::fmt::Debug for OpenVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenVault").field("keys", &self.keys.len()).finish_non_exhaustive()
    }
}

/// `addressbook.dat` beside a `settings.toml`.
pub fn path(settings_file: &Path) -> PathBuf {
    settings_file.with_file_name("addressbook.dat")
}

fn rand_bytes<const N: usize>() -> Result<[u8; N], VaultError> {
    let mut b = [0u8; N];
    SystemRandom::new().fill(&mut b).map_err(|_| VaultError::Io("random numbers unavailable".into()))?;
    Ok(b)
}

fn hex_n<const N: usize>(s: &str, what: &str) -> Result<[u8; N], VaultError> {
    if s.len() != N * 2 {
        return Err(VaultError::Damaged(format!("bad {what}")));
    }
    let v = hex::decode(s).map_err(|_| VaultError::Damaged(format!("bad {what}")))?;
    v.try_into().map_err(|_| VaultError::Damaged(format!("bad {what}")))
}

fn seal(key: &[u8; 32], label: &str, plain: &[u8]) -> Result<Sealed, VaultError> {
    let nonce = rand_bytes::<12>()?;
    let k = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, key).map_err(|_| VaultError::Io("key".into()))?);
    let mut data = plain.to_vec();
    k.seal_in_place_append_tag(aead::Nonce::assume_unique_for_key(nonce), aead::Aad::from(aad(label).as_bytes()), &mut data)
        .map_err(|_| VaultError::Io("encrypt".into()))?;
    let out = Sealed { nonce: hex::encode(nonce), ciphertext: hex::encode(&data) };
    data.zeroize();
    Ok(out)
}

/// `Err(WrongSecret)` when the tag does not match.
fn open(key: &[u8; 32], label: &str, s: &Sealed) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let nonce = hex_n::<12>(&s.nonce, "nonce")?;
    let mut data = Zeroizing::new(hex::decode(&s.ciphertext).map_err(|_| VaultError::Damaged("bad ciphertext".into()))?);
    if data.len() < aead::AES_256_GCM.tag_len() {
        return Err(VaultError::Damaged("ciphertext too short".into()));
    }
    let k = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, key).map_err(|_| VaultError::Io("key".into()))?);
    let n = k
        .open_in_place(aead::Nonce::assume_unique_for_key(nonce), aead::Aad::from(aad(label).as_bytes()), &mut data)
        .map_err(|_| VaultError::WrongSecret)?
        .len();
    data.truncate(n);
    Ok(data)
}

fn aad(label: &str) -> String {
    format!("{FORMAT}/{label}")
}

fn password_key(password: &str, salt: &[u8; 16]) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    crate::password::derive_key(password, salt).map_err(VaultError::Io)
}

/// Wrapping key from a security key's `hmac-secret` output, bound to its credential.
fn security_key_key(credential: &[u8], secret: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let k = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
    let mut ctx = ring::hmac::Context::with_key(&k);
    ctx.update(b"tcp-address-book-key:");
    ctx.update(credential);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(ctx.sign().as_ref());
    out
}

fn as_key(v: &[u8]) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let mut k = Zeroizing::new([0u8; 32]);
    if v.len() != 32 {
        return Err(VaultError::Damaged("bad data key".into()));
    }
    k.copy_from_slice(v);
    Ok(k)
}

fn check_sealed(s: &Sealed) -> Result<(), VaultError> {
    hex_n::<12>(&s.nonce, "nonce")?;
    let ok = s.ciphertext.len() >= aead::AES_256_GCM.tag_len() * 2
        && s.ciphertext.len().is_multiple_of(2)
        && s.ciphertext.bytes().all(|b| b.is_ascii_hexdigit());
    if ok {
        Ok(())
    } else {
        Err(VaultError::Damaged("bad ciphertext".into()))
    }
}

fn parse(data: &[u8]) -> Result<Envelope, VaultError> {
    if data.len() as u64 > MAX_FILE {
        return Err(VaultError::Damaged("file too large".into()));
    }
    let env: Envelope = serde_json::from_slice(data).map_err(|e| VaultError::Damaged(e.to_string()))?;
    if env.format != FORMAT {
        return Err(VaultError::Damaged("unknown format".into()));
    }
    if env.password.is_none() && env.keys.is_empty() {
        return Err(VaultError::Damaged("no way in".into()));
    }
    if let Some(p) = &env.password {
        if !p.kdf.is_current() {
            return Err(VaultError::Damaged("unsupported parameters".into()));
        }
        hex_n::<16>(&p.salt, "salt")?;
    }
    hex_n::<32>(&env.key_salt, "key salt")?;
    if env.keys.len() > MAX_KEYS {
        return Err(VaultError::Damaged("too many keys".into()));
    }
    for k in &env.keys {
        // Names written before names were asked for are empty.
        if !k.name.is_empty() && key_name(&k.name)? != k.name {
            return Err(VaultError::Damaged("bad key name".into()));
        }
    }
    // Every sealed part is checked before the (slow) key derivation runs.
    for sealed in env.password.iter().map(|p| &p.wrap).chain([&env.data]).chain(env.keys.iter().map(|k| &k.wrap)) {
        check_sealed(sealed)?;
    }
    Ok(env)
}

fn finish(env: Envelope, data_key: Zeroizing<[u8; 32]>) -> Result<(OpenVault, Contents), VaultError> {
    let plain = open(&data_key, "data", &env.data).map_err(|e| match e {
        // The data key opened, so a failing tag means the contents were altered.
        VaultError::WrongSecret => VaultError::Damaged("contents do not match".into()),
        other => other,
    })?;
    let contents: Contents = serde_json::from_slice(&plain).map_err(|e| VaultError::Damaged(e.to_string()))?;
    let key_salt = hex_n::<32>(&env.key_salt, "key salt")?;
    Ok((
        OpenVault { data_key, password: env.password, key_salt, keys: env.keys },
        contents,
    ))
}

/// Opens with the master password.
pub fn open_with_password(data: &[u8], password: &str) -> Result<(OpenVault, Contents), VaultError> {
    let env = parse(data)?;
    let Some(p) = &env.password else { return Err(VaultError::WrongSecret) };
    let salt = hex_n::<16>(&p.salt, "salt")?;
    let key = password_key(password, &salt)?;
    let data_key = as_key(&open(&key, "password", &p.wrap)?)?;
    finish(env, data_key)
}

/// Whether a master password opens the file (readable while the address book is locked).
pub fn has_password(data: &[u8]) -> Result<bool, VaultError> {
    Ok(parse(data)?.password.is_some())
}

/// What to ask the security keys for.
pub fn key_request(data: &[u8]) -> Result<KeyRequest, VaultError> {
    let env = parse(data)?;
    let mut credentials = Vec::new();
    for k in &env.keys {
        credentials.push(hex::decode(&k.credential).map_err(|_| VaultError::Damaged("bad credential".into()))?);
    }
    Ok(KeyRequest { credentials, salt: hex_n::<32>(&env.key_salt, "key salt")? })
}

/// The registered security keys (readable while the address book is locked).
pub fn key_list(data: &[u8]) -> Result<Vec<KeyInfo>, VaultError> {
    Ok(key_infos(&parse(data)?.keys))
}

/// Opens with a security key's `hmac-secret` output for `credential`.
pub fn open_with_key(data: &[u8], credential: &[u8], secret: &[u8; 32]) -> Result<(OpenVault, Contents), VaultError> {
    let env = parse(data)?;
    let id = hex::encode(credential);
    let wrap = env.keys.iter().find(|k| k.credential == id).ok_or(VaultError::UnknownKey)?.wrap.clone();
    let data_key = as_key(&open(&security_key_key(credential, secret), "key", &wrap)?)?;
    finish(env, data_key)
}

/// Reads `addressbook.dat` (codec removed).
pub fn read(settings_file: &Path) -> Result<Vec<u8>, VaultError> {
    let p = path(settings_file);
    match std::fs::metadata(&p) {
        Ok(m) if m.len() > MAX_FILE => return Err(VaultError::Damaged("file too large".into())),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(VaultError::Missing),
        Err(e) => return Err(VaultError::Io(e.to_string())),
    }
    let raw = crate::secrets::read_patiently(&p).map_err(|e| VaultError::Io(e.to_string()))?;
    crate::secrets::unprotect_blob(&raw).map_err(VaultError::Damaged)
}

impl OpenVault {
    /// A new address book file protected by `password`.
    pub fn create(password: &str) -> Result<Self, VaultError> {
        let mut v = Self::create_for_key()?;
        v.change_password(password)?;
        Ok(v)
    }

    /// A new address book file for security keys: it cannot be sealed until
    /// [`Self::add_key`] has registered one.
    pub fn create_for_key() -> Result<Self, VaultError> {
        Ok(Self { data_key: Zeroizing::new(rand_bytes::<32>()?), password: None, key_salt: rand_bytes::<32>()?, keys: Vec::new() })
    }

    pub fn has_password(&self) -> bool {
        self.password.is_some()
    }

    /// Sets (or replaces) the master password; one that is easy to guess is refused.
    pub fn change_password(&mut self, password: &str) -> Result<(), VaultError> {
        crate::password::check_new(password).map_err(VaultError::WeakPassword)?;
        let salt = rand_bytes::<16>()?;
        let key = password_key(password, &salt)?;
        self.password = Some(PasswordWrap {
            kdf: crate::password::KdfParams::current(),
            salt: hex::encode(salt),
            wrap: seal(&key, "password", &self.data_key[..])?,
        });
        Ok(())
    }

    /// Removes the master password, leaving the security keys as the way in.
    pub fn remove_password(&mut self) -> Result<(), VaultError> {
        if self.keys.is_empty() {
            return Err(VaultError::LastWayIn);
        }
        self.password = None;
        Ok(())
    }

    /// Salt to send with the `hmac-secret` request when registering a key.
    pub fn key_salt(&self) -> [u8; 32] {
        self.key_salt
    }

    pub fn keys(&self) -> Vec<KeyInfo> {
        key_infos(&self.keys)
    }

    /// Registers a security key named `name`: `secret` is its `hmac-secret` output for
    /// [`Self::key_salt`].
    pub fn add_key(&mut self, credential: &[u8], secret: &[u8; 32], name: &str) -> Result<(), VaultError> {
        if credential.is_empty() || credential.len() > 1024 {
            return Err(VaultError::Damaged("bad credential".into()));
        }
        let name = key_name(name)?;
        let id = hex::encode(credential);
        self.keys.retain(|k| k.credential != id);
        if self.keys.len() >= MAX_KEYS {
            return Err(VaultError::Damaged("too many keys".into()));
        }
        let wrap = seal(&security_key_key(credential, secret), "key", &self.data_key[..])?;
        self.keys.push(KeyWrap { credential: id, name, wrap });
        Ok(())
    }

    /// Removes the key with credential id `id` (hex).
    pub fn remove_key(&mut self, id: &str) -> Result<(), VaultError> {
        if !self.keys.iter().any(|k| k.credential == id) {
            return Err(VaultError::UnknownKey);
        }
        if self.password.is_none() && self.keys.len() == 1 {
            return Err(VaultError::LastWayIn);
        }
        self.keys.retain(|k| k.credential != id);
        Ok(())
    }

    pub fn rename_key(&mut self, id: &str, name: &str) -> Result<(), VaultError> {
        let name = key_name(name)?;
        let key = self.keys.iter_mut().find(|k| k.credential == id).ok_or(VaultError::UnknownKey)?;
        key.name = name;
        Ok(())
    }

    /// The file contents for `contents` (before the codec).
    pub fn seal(&self, contents: &Contents) -> Result<Vec<u8>, VaultError> {
        if self.password.is_none() && self.keys.is_empty() {
            return Err(VaultError::LastWayIn);
        }
        let plain = Zeroizing::new(serde_json::to_vec(contents).map_err(|e| VaultError::Io(e.to_string()))?);
        let env = Envelope {
            format: FORMAT.to_string(),
            password: self.password.clone(),
            key_salt: hex::encode(self.key_salt),
            keys: self.keys.clone(),
            data: seal(&self.data_key, "data", &plain)?,
        };
        serde_json::to_vec_pretty(&env).map_err(|e| VaultError::Io(e.to_string()))
    }

    /// Writes `addressbook.dat`.
    pub fn save(&self, settings_file: &Path, contents: &Contents) -> Result<(), VaultError> {
        let sealed = crate::secrets::protect_blob(&self.seal(contents)?).map_err(VaultError::Io)?;
        crate::secrets::write_atomic(&path(settings_file), &sealed).map_err(|e| VaultError::Io(e.to_string()))
    }
}

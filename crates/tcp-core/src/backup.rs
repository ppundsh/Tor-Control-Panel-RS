//! The single backup of a profile: the items the user picks, compressed and encrypted
//! with a password (Argon2id + AES-256-GCM, `secrets::seal_with_password`).
//!
//! On import the user picks again which of the file's items to apply. Settings keep this
//! computer's program paths and secrets. The address book and client authorization keys
//! are merged or replaced ([`Mode`]); everything else is replaced. Keys that are
//! replaced (onion services, relay identity, family) are moved to a `replaced-<time>`
//! folder, never deleted. An address book with a master password travels as it is in
//! `addressbook.dat` (still sealed by its master password and security keys).

use crate::bridges::BridgeCache;
use crate::config::{AppConfig, Bookmark, FilterTemplateStore};
use crate::hs_keys::HsKeys;
use crate::icon_store::IconStore;
use crate::metrics::OnionooDiskCache;
use crate::moat::BuiltinBridgesCache;
use crate::onion_auth::OnionAuthKey;
use crate::profile::{
    BRIDGE_CACHE_FILE, BUILTIN_BRIDGES_FILE, FAVICON_DIR, FILTER_TEMPLATES_FILE, ONIONOO_CACHE_FILE, SETTINGS_FILE,
    TOR_DATA_DIR,
};
use crate::vault::BookLock;
use base64::Engine as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::io::Read as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

/// Label of the encrypted file (checked when opening it).
pub const FORMAT: &str = "tcp-backup-v1";
/// File name extension of a backup.
pub const EXTENSION: &str = "tcpbackup";
/// Largest backup file read.
pub const MAX_FILE: u64 = 128 * 1024 * 1024;
/// Largest payload after decompression.
const MAX_PLAIN: u64 = 512 * 1024 * 1024;
const MAX_KEY_FILES: usize = 32;
const MAX_KEY_FILE: u64 = 64 * 1024;
const MAX_ICONS: usize = 10_000;
const MAX_ICON: u64 = 1024 * 1024;
const MAX_TEMPLATES: usize = 200;
const MAX_TEMPLATE_NODES: usize = 4096;
const MAX_BUILTIN_PER_KIND: usize = 500;
const MAX_CONSENSUS_FILE: u64 = 128 * 1024 * 1024;
/// Key files of a relay or bridge in tor's `keys` folder (family keys are separate).
const RELAY_KEY_PREFIXES: &[&str] = &["secret_id_key", "secret_onion_key", "ed25519_"];
/// Happy Families key files: `<name>.secret_family_key` and its public id.
const FAMILY_KEY_SUFFIXES: &[&str] = &[".secret_family_key", ".public_family_id"];
/// Tor's directory cache of a client (the consensus first: its age decides).
const CONSENSUS_FILES: &[&str] = &["cached-microdesc-consensus", "cached-certs", "cached-microdescs", "cached-microdescs.new"];
/// A consensus older than this cannot be used by tor any more.
const CONSENSUS_MAX_AGE_SECS: u64 = 24 * 3600;
/// Where icons of a merged backup are opened, inside the profile folder.
const ICON_WORK_DIR: &str = "favicons-restore";

/// One thing a backup can hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    /// Settings (`settings.toml`) without secrets.
    Settings,
    /// Node list templates of the node selection strategy.
    FilterTemplates,
    Bridges,
    /// Upstream proxy user name and password.
    Proxy,
    /// The fixed control port password.
    ControlPassword,
    /// Client authorization keys for onion services.
    ClientAuth,
    /// Address keys of the onion service with this name.
    OnionService(String),
    /// Identity keys of the relay or bridge (`tor_data\keys`).
    RelayKeys,
    /// Happy Families keys (`tor_data\keys\*.secret_family_key`).
    FamilyKeys,
    /// Address book with its site icons (sealed by its master password when it has one).
    AddressBook,
    /// Spare bridges waiting in the queue.
    BridgeQueue,
    /// Built-in bridges fetched from Moat.
    BuiltinBridges,
    /// Relay details from Onionoo.
    NodeDetails,
    /// Tor's consensus and relay descriptors (offered while under 24 hours old).
    Consensus,
}

/// Groups of items, in display order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Group {
    Settings,
    Connection,
    Keys,
    AddressBook,
    Downloads,
}

impl Group {
    pub const ALL: [Group; 5] = [Group::Settings, Group::Connection, Group::Keys, Group::AddressBook, Group::Downloads];
}

impl Item {
    pub fn group(&self) -> Group {
        match self {
            Item::Settings | Item::FilterTemplates => Group::Settings,
            Item::Bridges | Item::Proxy | Item::ControlPassword | Item::ClientAuth => Group::Connection,
            Item::OnionService(_) | Item::RelayKeys | Item::FamilyKeys => Group::Keys,
            Item::AddressBook => Group::AddressBook,
            Item::BridgeQueue | Item::BuiltinBridges | Item::NodeDetails | Item::Consensus => Group::Downloads,
        }
    }

    /// Files tor reads and writes itself: restored only while tor is stopped.
    pub fn needs_tor_stopped(&self) -> bool {
        matches!(self, Item::OnionService(_) | Item::RelayKeys | Item::FamilyKeys | Item::Consensus)
    }

    /// Restored by merging or replacing; every other item is replaced.
    pub fn can_merge(&self) -> bool {
        matches!(self, Item::AddressBook | Item::ClientAuth)
    }
}

/// How the address book and client authorization keys are restored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Add what is missing here; keep everything that is here.
    Merge,
    /// Make them the same as in the backup.
    Replace,
}

/// Bytes kept as base64 in the payload, wiped when dropped.
#[derive(Default)]
struct Bytes(Vec<u8>);

impl Drop for Bytes {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl Serialize for Bytes {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let text = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(&self.0));
        s.serialize_str(&text)
    }
}

impl<'de> Deserialize<'de> for Bytes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = Zeroizing::new(String::deserialize(d)?);
        base64::engine::general_purpose::STANDARD.decode(text.as_bytes()).map(Bytes).map_err(serde::de::Error::custom)
    }
}

#[derive(Serialize, Deserialize)]
struct BridgesPart {
    bridges: Vec<String>,
    pinned: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct ProxyPart {
    username: String,
    password: String,
}

#[derive(Serialize, Deserialize)]
struct ServicePart {
    name: String,
    hostname: String,
    secret: Bytes,
    public: Bytes,
}

#[derive(Serialize, Deserialize)]
struct FilePart {
    name: String,
    data: Bytes,
}

#[derive(Serialize, Deserialize)]
struct TextPart {
    name: String,
    text: String,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct BookPart {
    /// Entries of a book without a master password.
    #[serde(skip_serializing_if = "Option::is_none")]
    bookmarks: Option<Vec<Bookmark>>,
    /// Their icon key (hex).
    #[serde(skip_serializing_if = "String::is_empty")]
    icon_key: String,
    /// `addressbook.dat` without the computer's codec (sealed by the master password).
    #[serde(skip_serializing_if = "Option::is_none")]
    vault: Option<Bytes>,
    /// Icon cache files (sealed by the icon key).
    icons: Vec<FilePart>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Payload {
    #[serde(skip_serializing_if = "Option::is_none")]
    settings_toml: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    filter_templates: Option<FilterTemplateStore>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bridges: Option<BridgesPart>,
    #[serde(skip_serializing_if = "Option::is_none")]
    proxy: Option<ProxyPart>,
    #[serde(skip_serializing_if = "Option::is_none")]
    control_password: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_auth: Option<Vec<OnionAuthKey>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    onion_services: Vec<ServicePart>,
    #[serde(skip_serializing_if = "Option::is_none")]
    relay_keys: Option<Vec<FilePart>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    family_keys: Option<Vec<FilePart>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    address_book: Option<BookPart>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bridge_queue: Option<BridgeCache>,
    #[serde(skip_serializing_if = "Option::is_none")]
    builtin_bridges: Option<BuiltinBridgesCache>,
    /// `onionoo_cache.json` without the computer's codec.
    #[serde(skip_serializing_if = "Option::is_none")]
    node_details: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    consensus: Option<Vec<TextPart>>,
}

impl Payload {
    /// Overwrites the secrets held as text (`Bytes` wipe themselves).
    fn wipe(&mut self) {
        if let Some(p) = &mut self.proxy {
            p.password.zeroize();
        }
        if let Some(p) = &mut self.control_password {
            p.zeroize();
        }
        for k in self.client_auth.iter_mut().flatten() {
            k.key.zeroize();
        }
        if let Some(b) = &mut self.address_book {
            b.icon_key.zeroize();
        }
    }
}

/// An opened backup file.
pub struct Backup(Payload);

impl Drop for Backup {
    fn drop(&mut self) {
        self.0.wipe();
    }
}

impl Backup {
    /// The items the file holds, in display order.
    pub fn items(&self) -> Vec<Item> {
        let p = &self.0;
        let mut out = Vec::new();
        let mut add = |on: bool, i: Item| {
            if on {
                out.push(i);
            }
        };
        add(p.settings_toml.is_some(), Item::Settings);
        add(p.filter_templates.is_some(), Item::FilterTemplates);
        add(p.bridges.is_some(), Item::Bridges);
        add(p.proxy.is_some(), Item::Proxy);
        add(p.control_password.is_some(), Item::ControlPassword);
        add(p.client_auth.is_some(), Item::ClientAuth);
        let mut names: Vec<&str> = Vec::new();
        for s in &p.onion_services {
            if !names.contains(&s.name.as_str()) {
                names.push(&s.name);
                out.push(Item::OnionService(s.name.clone()));
            }
        }
        let mut add = |on: bool, i: Item| {
            if on {
                out.push(i);
            }
        };
        add(p.relay_keys.is_some(), Item::RelayKeys);
        add(p.family_keys.is_some(), Item::FamilyKeys);
        add(p.address_book.is_some(), Item::AddressBook);
        add(p.bridge_queue.is_some(), Item::BridgeQueue);
        add(p.builtin_bridges.is_some(), Item::BuiltinBridges);
        add(p.node_details.is_some(), Item::NodeDetails);
        add(p.consensus.is_some(), Item::Consensus);
        out
    }

    /// The address book in this file has a master password: it can only replace the
    /// one here, since its entries cannot be read without that password.
    pub fn book_is_sealed(&self) -> bool {
        self.0.address_book.as_ref().is_some_and(|b| b.vault.is_some())
    }
}

fn tor_data(profile_dir: &Path) -> PathBuf {
    profile_dir.join(TOR_DATA_DIR)
}

fn service_dir(cfg: &AppConfig, profile_dir: &Path, name: &str) -> Option<PathBuf> {
    cfg.hidden_services.services.iter().find(|s| s.name == name).map(|s| s.resolved_dir(&tor_data(profile_dir)))
}

fn plain_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 80
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-')
        && !name.starts_with('.')
}

fn is_relay_key_name(name: &str) -> bool {
    plain_name(name) && !name.contains("family") && RELAY_KEY_PREFIXES.iter().any(|p| name.starts_with(p))
}

fn is_family_key_name(name: &str) -> bool {
    FAMILY_KEY_SUFFIXES.iter().any(|s| {
        name.strip_suffix(s).is_some_and(|stem| {
            !stem.is_empty() && stem.len() <= 64 && stem.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        })
    })
}

/// Files of `dir` whose names pass `accept` (name, path), sorted.
fn files_named(dir: &Path, accept: fn(&str) -> bool) -> Vec<(String, PathBuf)> {
    let mut out: Vec<(String, PathBuf)> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter_map(|e| {
            let name = e.file_name().to_str()?.to_string();
            accept(&name).then(|| (name, e.path()))
        })
        .collect();
    out.sort();
    out
}

fn read_parts(files: Vec<(String, PathBuf)>, max_files: usize, max_size: u64) -> Result<Vec<FilePart>, String> {
    if files.is_empty() || files.len() > max_files {
        return Err("nothing to back up".to_string());
    }
    let mut parts = Vec::new();
    for (name, path) in files {
        if std::fs::metadata(&path).map_err(|e| e.to_string())?.len() > max_size {
            return Err(format!("{name}: too large"));
        }
        let data = Bytes(std::fs::read(&path).map_err(|e| format!("{name}: {e}"))?);
        parts.push(FilePart { name, data });
    }
    Ok(parts)
}

/// The consensus files in `tor_data` while the consensus is under 24 hours old.
fn fresh_consensus(tor_data: &Path) -> Option<Vec<(String, PathBuf)>> {
    let age = std::fs::metadata(tor_data.join(CONSENSUS_FILES[0])).ok()?.modified().ok()?.elapsed().ok()?;
    if age.as_secs() >= CONSENSUS_MAX_AGE_SECS {
        return None;
    }
    Some(
        CONSENSUS_FILES
            .iter()
            .map(|n| (n.to_string(), tor_data.join(n)))
            .filter(|(_, p)| p.is_file())
            .collect(),
    )
}

fn icon_files(profile_dir: &Path) -> Vec<(String, PathBuf)> {
    files_named(&profile_dir.join(FAVICON_DIR), crate::icon_store::is_icon_name)
}

/// What this profile has to back up, in display order.
pub fn available(cfg: &AppConfig, profile_dir: &Path) -> Vec<Item> {
    let n = &cfg.network;
    let tor = tor_data(profile_dir);
    let settings_file = profile_dir.join(SETTINGS_FILE);
    let mut out = vec![Item::Settings];
    let mut add = |on: bool, i: Item| {
        if on {
            out.push(i);
        }
    };
    add(
        !FilterTemplateStore::load_or_default(&profile_dir.join(FILTER_TEMPLATES_FILE)).templates.is_empty(),
        Item::FilterTemplates,
    );
    add(!n.bridges.is_empty(), Item::Bridges);
    add(!n.proxy_username.is_empty() || !n.proxy_password.is_empty(), Item::Proxy);
    add(n.control_password_fixed && !n.control_password.is_empty(), Item::ControlPassword);
    add(!cfg.onion_auth_keys.is_empty(), Item::ClientAuth);
    for s in &cfg.hidden_services.services {
        add(s.resolved_dir(&tor).join("hs_ed25519_secret_key").is_file(), Item::OnionService(s.name.clone()));
    }
    add(!files_named(&tor.join("keys"), is_relay_key_name).is_empty(), Item::RelayKeys);
    add(!files_named(&tor.join("keys"), is_family_key_name).is_empty(), Item::FamilyKeys);
    let book = match cfg.book_lock {
        BookLock::Off => !cfg.bookmarks.is_empty(),
        _ => crate::vault::path(&settings_file).is_file(),
    };
    add(book, Item::AddressBook);
    add(!BridgeCache::load(&profile_dir.join(BRIDGE_CACHE_FILE)).entries.is_empty(), Item::BridgeQueue);
    add(!BuiltinBridgesCache::load(&profile_dir.join(BUILTIN_BRIDGES_FILE)).bridges.is_empty(), Item::BuiltinBridges);
    add(std::fs::metadata(profile_dir.join(ONIONOO_CACHE_FILE)).is_ok_and(|m| m.len() > 0), Item::NodeDetails);
    add(fresh_consensus(&tor).is_some(), Item::Consensus);
    out
}

/// The chosen `items` of this profile, compressed and encrypted with `password`.
pub fn export(cfg: &AppConfig, profile_dir: &Path, items: &[Item], password: &str) -> Result<String, String> {
    if items.is_empty() {
        return Err("nothing chosen".to_string());
    }
    crate::password::check_new(password).map_err(|w| format!("password too weak ({w:?})"))?;
    let n = &cfg.network;
    let tor = tor_data(profile_dir);
    // Held in a `Backup` so the secrets are wiped on every return.
    let mut held = Backup(Payload::default());
    let p = &mut held.0;
    for item in items {
        match item {
            Item::Settings => {
                let mut plain = cfg.clone();
                crate::secrets::SecretStore::clear_in(&mut plain);
                plain.address_book_locked = false;
                p.settings_toml = Some(toml::to_string_pretty(&plain).map_err(|e| e.to_string())?);
            }
            Item::FilterTemplates => {
                p.filter_templates = Some(FilterTemplateStore::load_or_default(&profile_dir.join(FILTER_TEMPLATES_FILE)))
            }
            Item::Bridges => p.bridges = Some(BridgesPart { bridges: n.bridges.clone(), pinned: n.pinned_bridges.clone() }),
            Item::Proxy => {
                p.proxy = Some(ProxyPart { username: n.proxy_username.clone(), password: n.proxy_password.to_string() })
            }
            Item::ControlPassword => {
                if !n.control_password_fixed || n.control_password.is_empty() {
                    return Err("no fixed control port password".to_string());
                }
                p.control_password = Some(n.control_password.to_string());
            }
            Item::ClientAuth => p.client_auth = Some(cfg.onion_auth_keys.clone()),
            Item::OnionService(name) => {
                let dir = service_dir(cfg, profile_dir, name).ok_or_else(|| format!("no onion service named {name}"))?;
                let k = HsKeys::read(&dir).map_err(|e| format!("{name}: {e}"))?;
                p.onion_services.push(ServicePart {
                    name: name.clone(),
                    hostname: k.hostname.clone(),
                    secret: Bytes(k.secret.to_vec()),
                    public: Bytes(k.public.clone()),
                });
            }
            Item::RelayKeys => {
                p.relay_keys = Some(read_parts(files_named(&tor.join("keys"), is_relay_key_name), MAX_KEY_FILES, MAX_KEY_FILE)?)
            }
            Item::FamilyKeys => {
                p.family_keys =
                    Some(read_parts(files_named(&tor.join("keys"), is_family_key_name), MAX_KEY_FILES, MAX_KEY_FILE)?)
            }
            Item::AddressBook => {
                let icons = icon_files(profile_dir);
                let icons = if icons.is_empty() { Vec::new() } else { read_parts(icons, MAX_ICONS, MAX_ICON)? };
                p.address_book = Some(match cfg.book_lock {
                    BookLock::Off => {
                        BookPart { bookmarks: Some(cfg.bookmarks.clone()), icon_key: cfg.icon_key.to_string(), vault: None, icons }
                    }
                    // Taken as it is on disk: it stays sealed by its master password.
                    _ => {
                        let data = crate::vault::read(&profile_dir.join(SETTINGS_FILE)).map_err(|e| e.to_string())?;
                        BookPart { vault: Some(Bytes(data)), icons, ..Default::default() }
                    }
                });
            }
            Item::BridgeQueue => p.bridge_queue = Some(BridgeCache::load(&profile_dir.join(BRIDGE_CACHE_FILE))),
            Item::BuiltinBridges => p.builtin_bridges = Some(BuiltinBridgesCache::load(&profile_dir.join(BUILTIN_BRIDGES_FILE))),
            Item::NodeDetails => {
                let raw = std::fs::read(profile_dir.join(ONIONOO_CACHE_FILE)).map_err(|e| e.to_string())?;
                let plain = crate::secrets::unprotect_blob(&raw)?;
                p.node_details = Some(String::from_utf8(plain).map_err(|_| "damaged relay details".to_string())?);
            }
            Item::Consensus => {
                let files = fresh_consensus(&tor).ok_or_else(|| "the consensus is more than 24 hours old".to_string())?;
                let mut parts = Vec::new();
                for (name, path) in files {
                    if std::fs::metadata(&path).map_err(|e| e.to_string())?.len() > MAX_CONSENSUS_FILE {
                        return Err(format!("{name}: too large"));
                    }
                    let text = std::fs::read_to_string(&path).map_err(|e| format!("{name}: {e}"))?;
                    parts.push(TextPart { name, text });
                }
                p.consensus = Some(parts);
            }
        }
    }
    let json = Zeroizing::new(serde_json::to_vec(&*p).map_err(|e| e.to_string())?);
    let mut z = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    z.write_all(&json).map_err(|e| e.to_string())?;
    let packed = Zeroizing::new(z.finish().map_err(|e| e.to_string())?);
    crate::secrets::seal_with_password(FORMAT, password, &packed)
}

/// Decompresses at most `limit` bytes; more is an error.
fn inflate(data: &[u8], limit: u64) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut out = Zeroizing::new(Vec::new());
    flate2::read::DeflateDecoder::new(data)
        .take(limit + 1)
        .read_to_end(&mut out)
        .map_err(|_| "damaged backup".to_string())?;
    if out.len() as u64 > limit {
        return Err("damaged backup".to_string());
    }
    Ok(out)
}

/// Opens a backup; `Err` on a wrong password or a file that is not a backup.
pub fn open(text: &str, password: &str) -> Result<Backup, String> {
    if text.len() as u64 > MAX_FILE {
        return Err("file too large".to_string());
    }
    let packed = crate::secrets::open_with_password(FORMAT, text, password)?;
    let plain = inflate(&packed, MAX_PLAIN)?;
    let p: Payload = serde_json::from_slice(&plain).map_err(|_| "damaged backup".to_string())?;
    Ok(Backup(p))
}

fn same_address(a: &Bookmark, b: &Bookmark) -> bool {
    let key = |m: &Bookmark| {
        let v = if m.address.trim().is_empty() { &m.onion } else { &m.address };
        v.trim().trim_end_matches('/').to_ascii_lowercase()
    };
    key(a) == key(b)
}

/// Applies the chosen `items` of `backup` to `cfg` and the profile folder; one result
/// per item. The caller saves `cfg` (and reloads what it keeps in memory) afterwards.
pub fn apply(backup: &Backup, items: &[Item], mode: Mode, cfg: &mut AppConfig, profile_dir: &Path) -> Vec<(Item, Result<(), String>)> {
    items.iter().map(|i| (i.clone(), apply_one(&backup.0, i, mode, cfg, profile_dir))).collect()
}

/// Checks names and sizes of key files before anything is written.
fn checked_files(files: &[FilePart], accept: fn(&str) -> bool) -> Result<Vec<(&str, &[u8])>, String> {
    if files.is_empty() || files.len() > MAX_KEY_FILES {
        return Err("damaged keys".to_string());
    }
    let mut out: Vec<(&str, &[u8])> = Vec::new();
    for f in files {
        if !accept(&f.name) || out.iter().any(|(n, _)| *n == f.name) || f.data.0.len() as u64 > MAX_KEY_FILE {
            return Err(format!("unexpected key file {:?}", f.name));
        }
        out.push((&f.name, &f.data.0));
    }
    Ok(out)
}

/// Moves the current set of key files to `replaced-<time>` and writes the new set, so
/// restored keys are never mixed with others.
fn replace_key_files(keys_dir: &Path, accept: fn(&str) -> bool, new: Vec<(&str, &[u8])>) -> Result<(), String> {
    std::fs::create_dir_all(keys_dir).map_err(|e| e.to_string())?;
    let current = files_named(keys_dir, accept);
    if !current.is_empty() {
        let old = keys_dir.join(format!("replaced-{}", crate::clock::unix_now()));
        std::fs::create_dir_all(&old).map_err(|e| e.to_string())?;
        for (name, path) in current {
            std::fs::rename(&path, old.join(name)).map_err(|e| e.to_string())?;
        }
    }
    for (name, data) in new {
        crate::secrets::write_atomic(&keys_dir.join(name), data).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Icon files of a backup, checked.
fn checked_icons(icons: &[FilePart]) -> Result<(), String> {
    if icons.len() > MAX_ICONS {
        return Err("too many icons".to_string());
    }
    for f in icons {
        if !crate::icon_store::is_icon_name(&f.name) || f.data.0.len() as u64 > MAX_ICON {
            return Err(format!("unexpected icon file {:?}", f.name));
        }
    }
    Ok(())
}

fn write_icons(dir: &Path, icons: &[FilePart]) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    for f in icons {
        crate::secrets::write_atomic(&dir.join(&f.name), &f.data.0).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Replaces every cached icon with those of the backup.
fn replace_icons(profile_dir: &Path, icons: &[FilePart]) -> Result<(), String> {
    let dir = profile_dir.join(FAVICON_DIR);
    for (_, path) in files_named(&dir, crate::icon_store::is_cache_name) {
        let _ = std::fs::remove_file(path);
    }
    write_icons(&dir, icons)
}

fn hosts_of(list: &[Bookmark]) -> Vec<String> {
    let mut hosts: Vec<String> = list.iter().filter_map(|b| crate::favicon::host_of(b.primary())).collect();
    hosts.sort();
    hosts.dedup();
    hosts
}

/// Moves the backup's icons of `list` that are not cached here under the local key.
fn merge_icons(profile_dir: &Path, icons: &[FilePart], backup_key: &str, local_key: &str, list: &[Bookmark]) -> Result<(), String> {
    let Some(local) = IconStore::new(&profile_dir.join(FAVICON_DIR), local_key) else { return Ok(()) };
    let work = profile_dir.join(ICON_WORK_DIR);
    let result = (|| {
        let Some(theirs) = IconStore::new(&work, backup_key) else { return Ok(()) };
        write_icons(&work, icons)?;
        std::fs::create_dir_all(profile_dir.join(FAVICON_DIR)).map_err(|e| e.to_string())?;
        let missing: Vec<String> = hosts_of(list).into_iter().filter(|h| local.load(h).is_none()).collect();
        theirs.move_to(&local, &missing);
        Ok(())
    })();
    // Only what was written here is removed, then the folder if it is empty.
    for f in icons {
        let _ = std::fs::remove_file(work.join(&f.name));
    }
    let _ = std::fs::remove_dir(&work);
    result
}

fn apply_book(book: &BookPart, mode: Mode, cfg: &mut AppConfig, profile_dir: &Path) -> Result<(), String> {
    checked_icons(&book.icons)?;
    let settings_file = profile_dir.join(SETTINGS_FILE);
    if let Some(vault) = &book.vault {
        if mode == Mode::Merge {
            return Err("these bookmarks have a master password: they can only replace the ones here".to_string());
        }
        crate::vault::key_request(&vault.0).map_err(|e| e.to_string())?;
        let sealed = crate::secrets::protect_blob(&vault.0)?;
        crate::secrets::write_atomic(&crate::vault::path(&settings_file), &sealed).map_err(|e| e.to_string())?;
        replace_icons(profile_dir, &book.icons)?;
        cfg.book_lock = BookLock::Locked;
        cfg.address_book_locked = true;
        cfg.bookmarks.clear();
        cfg.icon_key = Zeroizing::new(String::new());
        // Copies of `secrets.dat` kept earlier must not hold the replaced book in the clear.
        cfg.book_copies_left = crate::secrets::strip_address_book_copies(&settings_file);
        return Ok(());
    }
    let list = book.bookmarks.as_ref().ok_or_else(|| "damaged bookmarks".to_string())?;
    if matches!(cfg.book_lock, BookLock::Locked) {
        return Err("bookmarks are locked".to_string());
    }
    // Same checks as entries loaded from disk (no file:, smb:, … addresses).
    let mut tmp = AppConfig { bookmarks: list.clone(), ..Default::default() };
    tmp.sanitize();
    let key_ok = IconStore::new(Path::new("."), &book.icon_key).is_some();
    match mode {
        Mode::Replace => {
            cfg.bookmarks = tmp.bookmarks;
            if key_ok {
                cfg.icon_key = Zeroizing::new(book.icon_key.clone());
                replace_icons(profile_dir, &book.icons)?;
            } else {
                cfg.icon_key = Zeroizing::new(IconStore::new_key());
                replace_icons(profile_dir, &[])?;
            }
        }
        Mode::Merge => {
            for b in tmp.bookmarks {
                if !cfg.bookmarks.iter().any(|m| same_address(m, &b)) {
                    cfg.bookmarks.push(b);
                }
            }
            if cfg.icon_key.is_empty() {
                cfg.icon_key = Zeroizing::new(IconStore::new_key());
            }
            if key_ok {
                merge_icons(profile_dir, &book.icons, &book.icon_key, &cfg.icon_key, list)?;
            }
        }
    }
    Ok(())
}

fn clean_templates(store: &FilterTemplateStore) -> FilterTemplateStore {
    let clean_list = |v: &[String]| -> Vec<String> {
        v.iter()
            .take(MAX_TEMPLATE_NODES)
            .filter_map(|x| crate::sanitize::validate_torrc_value(&crate::sanitize::strip_dangerous_chars(x)).ok())
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty())
            .collect()
    };
    let templates: Vec<_> = store
        .templates
        .iter()
        .take(MAX_TEMPLATES)
        .filter_map(|t| {
            let name: String = crate::sanitize::strip_dangerous_chars(&t.name).trim().chars().take(64).collect();
            (!name.is_empty()).then(|| crate::config::FilterTemplate {
                name,
                entry_nodes: clean_list(&t.entry_nodes),
                middle_nodes: clean_list(&t.middle_nodes),
                exit_nodes: clean_list(&t.exit_nodes),
                exclude_nodes: clean_list(&t.exclude_nodes),
            })
        })
        .collect();
    FilterTemplateStore::from(templates)
}

fn apply_one(p: &Payload, item: &Item, mode: Mode, cfg: &mut AppConfig, profile_dir: &Path) -> Result<(), String> {
    let missing = || "not in this backup".to_string();
    let tor = tor_data(profile_dir);
    match item {
        Item::Settings => {
            let text = p.settings_toml.as_ref().ok_or_else(missing)?;
            let mut new: AppConfig = toml::from_str(text).map_err(|e| e.to_string())?;
            // Secrets and the state of this computer's files are not settings.
            crate::secrets::SecretStore::from_config(cfg).apply_to(&mut new);
            let n = &mut new.network;
            n.control_password_fixed = cfg.network.control_password_fixed;
            n.control_password = cfg.network.control_password.clone();
            new.bookmarks_seeded = cfg.bookmarks_seeded;
            new.secrets_in_file = cfg.secrets_in_file;
            new.secrets_status = cfg.secrets_status.clone();
            new.secrets_checked = cfg.secrets_checked;
            new.settings_unsaved_copy = cfg.settings_unsaved_copy;
            crate::secrets::keep_local_programs(&mut new, cfg);
            new.bookmarks = cfg.bookmarks.clone();
            new.sanitize();
            *cfg = new;
        }
        Item::FilterTemplates => {
            let mut store = clean_templates(p.filter_templates.as_ref().ok_or_else(missing)?);
            store.save_atomic(&profile_dir.join(FILTER_TEMPLATES_FILE)).map_err(|e| e.to_string())?;
        }
        Item::Bridges => {
            let b = p.bridges.as_ref().ok_or_else(missing)?;
            let mut tmp = AppConfig::default();
            tmp.network.bridges = b.bridges.clone();
            tmp.sanitize();
            let keys: Vec<String> = tmp.network.bridges.iter().filter_map(|l| crate::bridges::bridge_key(l)).collect();
            cfg.network.bridges = tmp.network.bridges;
            cfg.network.pinned_bridges = b.pinned.iter().filter(|k| keys.contains(k)).cloned().collect();
        }
        Item::Proxy => {
            let x = p.proxy.as_ref().ok_or_else(missing)?;
            let bad = |s: &str| s.chars().any(char::is_control) || s.len() > 255;
            if bad(&x.username) || bad(&x.password) {
                return Err("invalid proxy credentials".to_string());
            }
            cfg.network.proxy_username = x.username.clone();
            cfg.network.proxy_password = Zeroizing::new(x.password.clone());
        }
        Item::ControlPassword => {
            let pw = p.control_password.as_ref().ok_or_else(missing)?;
            if pw.is_empty() || pw.len() > 255 || pw.chars().any(|c| c.is_control() || c == '"' || c == '\\') {
                return Err("invalid control port password".to_string());
            }
            cfg.network.control_password_fixed = true;
            cfg.network.control_password = Zeroizing::new(pw.clone());
        }
        Item::ClientAuth => {
            let list = p.client_auth.as_ref().ok_or_else(missing)?;
            let mut keys: Vec<OnionAuthKey> = Vec::new();
            let mut invalid = 0;
            for k in list {
                let Ok(mut key) = crate::onion_auth::parse_onion_auth(&k.onion_id, &k.key) else {
                    invalid += 1;
                    continue;
                };
                key.nickname = crate::sanitize::strip_dangerous_chars(&k.nickname).chars().take(64).collect();
                if !keys.iter().any(|m| m.onion_id == key.onion_id) {
                    keys.push(key);
                }
            }
            match mode {
                Mode::Replace => cfg.onion_auth_keys = keys,
                Mode::Merge => {
                    for key in keys {
                        if !cfg.onion_auth_keys.iter().any(|m| m.onion_id == key.onion_id) {
                            cfg.onion_auth_keys.push(key);
                        }
                    }
                }
            }
            // The valid keys are in place; the others are reported.
            if invalid > 0 {
                return Err(format!("{invalid} of {} keys are not valid", list.len()));
            }
        }
        Item::OnionService(name) => {
            let s = p.onion_services.iter().find(|s| &s.name == name).ok_or_else(missing)?;
            let dir = service_dir(cfg, profile_dir, name).ok_or_else(|| format!("no onion service named {name}"))?;
            HsKeys::new(s.hostname.clone(), Zeroizing::new(s.secret.0.clone()), s.public.0.clone())?.write(&dir)?;
        }
        Item::RelayKeys => {
            let files = checked_files(p.relay_keys.as_deref().ok_or_else(missing)?, is_relay_key_name)?;
            replace_key_files(&tor.join("keys"), is_relay_key_name, files)?;
        }
        Item::FamilyKeys => {
            let files = checked_files(p.family_keys.as_deref().ok_or_else(missing)?, is_family_key_name)?;
            replace_key_files(&tor.join("keys"), is_family_key_name, files)?;
        }
        Item::AddressBook => apply_book(p.address_book.as_ref().ok_or_else(missing)?, mode, cfg, profile_dir)?,
        Item::BridgeQueue => {
            let mut q = p.bridge_queue.clone().ok_or_else(missing)?.cleaned();
            q.save_atomic(&profile_dir.join(BRIDGE_CACHE_FILE)).map_err(|e| e.to_string())?;
        }
        Item::BuiltinBridges => {
            let b = p.builtin_bridges.as_ref().ok_or_else(missing)?;
            let mut clean = BuiltinBridgesCache { fetched_unix: b.fetched_unix, ..Default::default() };
            clean.route = if ["tor", "direct", "meek"].contains(&b.route.as_str()) { b.route.clone() } else { String::new() };
            for (kind, lines) in &b.bridges {
                if !crate::moat::BUILTIN_KINDS.contains(&kind.as_str()) {
                    continue;
                }
                let ok: Vec<String> =
                    lines.iter().take(MAX_BUILTIN_PER_KIND).filter_map(|l| crate::bridges::normalize_bridge_line(l)).collect();
                if !ok.is_empty() {
                    clean.bridges.insert(kind.clone(), ok);
                }
            }
            if clean.bridges.is_empty() {
                return Err("no usable bridges".to_string());
            }
            clean.save_atomic(&profile_dir.join(BUILTIN_BRIDGES_FILE))?;
        }
        Item::NodeDetails => {
            let text = p.node_details.as_ref().ok_or_else(missing)?;
            let c = OnionooDiskCache::from_json(text.as_bytes(), crate::clock::unix_now_u64())?.0;
            c.save(&profile_dir.join(ONIONOO_CACHE_FILE)).map_err(|e| e.to_string())?;
        }
        Item::Consensus => {
            let parts = p.consensus.as_ref().ok_or_else(missing)?;
            let mut seen: Vec<&str> = Vec::new();
            for f in parts {
                if !CONSENSUS_FILES.contains(&f.name.as_str()) || seen.contains(&f.name.as_str()) {
                    return Err(format!("unexpected file {:?}", f.name));
                }
                if f.text.len() as u64 > MAX_CONSENSUS_FILE {
                    return Err(format!("{}: too large", f.name));
                }
                seen.push(&f.name);
            }
            std::fs::create_dir_all(&tor).map_err(|e| e.to_string())?;
            for name in CONSENSUS_FILES {
                match parts.iter().find(|f| f.name == *name) {
                    Some(f) => crate::secrets::write_atomic(&tor.join(name), f.text.as_bytes()).map_err(|e| e.to_string())?,
                    // A file of another consensus would not match the restored one.
                    None => {
                        let _ = std::fs::remove_file(tor.join(name));
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inflate_stops_at_the_limit() {
        let mut z = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(&vec![0u8; 2 * 1024 * 1024]).unwrap();
        let packed = z.finish().unwrap();
        assert!(packed.len() < 64 * 1024, "a small file that unpacks to much more");
        assert!(inflate(&packed, 1024 * 1024).is_err());
        assert_eq!(inflate(&packed, 2 * 1024 * 1024).unwrap().len(), 2 * 1024 * 1024);
        assert!(inflate(b"not deflate", 1024).map_or(true, |v| v.len() <= 1024));
    }

    #[test]
    fn key_file_names() {
        for ok in ["secret_id_key", "secret_onion_key_ntor", "ed25519_master_id_secret_key"] {
            assert!(is_relay_key_name(ok), "{ok}");
        }
        for bad in ["", "..", "../secret_id_key", "a\\secret_id_key", "x.secret_family_key", "torrc", ".secret_id_key"] {
            assert!(!is_relay_key_name(bad), "{bad}");
        }
        for ok in ["fam.secret_family_key", "my-family_1.public_family_id"] {
            assert!(is_family_key_name(ok), "{ok}");
        }
        for bad in [".secret_family_key", "a.b.secret_family_key", "../x.secret_family_key", "secret_id_key", "x.secret_family_key.tmp"] {
            assert!(!is_family_key_name(bad), "{bad}");
        }
    }
}

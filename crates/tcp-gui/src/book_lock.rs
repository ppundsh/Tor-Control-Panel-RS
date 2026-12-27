//! Address book master password in the GUI: requests from the pages, the worker that
//! verifies the user with Windows and opens or creates `addressbook.dat`, the encrypted
//! icon cache that follows the address book, and the lock after the chosen idle time.

use super::TcpApp;
use eframe::egui;
use std::sync::mpsc;
use std::time::{Duration, Instant};
use tcp_core::icon_store::IconStore;
use tcp_core::vault::{self, BookLock, Contents, KeyInfo, OpenVault, VaultError};
use zeroize::Zeroizing;

/// What a page asks for (handled by the app in the next frame).
#[derive(Clone)]
pub enum LockRequest {
    UnlockPassword(Zeroizing<String>),
    UnlockKey,
    /// Turn encryption on with this master password.
    EnablePassword(Zeroizing<String>),
    /// Turn encryption on with a security key registered under this name.
    EnableKey(String),
    Disable,
    /// Set or replace the master password.
    ChangePassword(Zeroizing<String>),
    /// Remove the master password (security keys remain).
    RemovePassword,
    /// Register a security key under this name.
    AddKey(String),
    /// Remove the security key with this credential id.
    RemoveKey(String),
    /// Rename the security key with this credential id.
    RenameKey(String, String),
    Lock,
    /// Forgotten password: delete `addressbook.dat` and start again from the defaults.
    Reset,
}

/// What the pages show about the lock.
#[derive(Clone, Default)]
pub struct LockUi {
    /// Waiting for Windows verification, the security key or the key derivation.
    pub busy: bool,
    /// Last result: text and whether it went well.
    pub message: Option<(String, bool)>,
    /// Security keys registered.
    pub keys: Vec<KeyInfo>,
    /// A master password opens the address book.
    pub has_password: bool,
    /// This Windows can use security keys (WebAuthn API 3+).
    pub keys_supported: bool,
}

fn req_id() -> egui::Id {
    egui::Id::new("book_lock_requests")
}
fn ui_id() -> egui::Id {
    egui::Id::new("book_lock_ui")
}

pub fn request(ctx: &egui::Context, r: LockRequest) {
    ctx.data_mut(|d| {
        let mut v: Vec<LockRequest> = d.get_temp(req_id()).unwrap_or_default();
        v.push(r);
        d.insert_temp(req_id(), v);
    });
}

pub fn ui_state(ctx: &egui::Context) -> LockUi {
    ctx.data(|d| d.get_temp(ui_id())).unwrap_or_default()
}

pub(super) enum Outcome {
    Opened(Box<OpenVault>, Contents),
    Created(Box<OpenVault>),
    Changed(Box<OpenVault>),
    /// Windows verification passed for an action done by the app itself.
    Verified(LockRequest),
    Failed(String),
}

fn vault_text(e: VaultError) -> String {
    match e {
        VaultError::WrongSecret => crate::i18n::tr("lock.wrong_secret").to_string(),
        VaultError::UnknownKey => crate::i18n::tr("lock.unknown_key").to_string(),
        VaultError::Missing => crate::i18n::tr("lock.file_missing").to_string(),
        VaultError::WeakPassword(_) => crate::i18n::tr("password.weak").to_string(),
        VaultError::LastWayIn => crate::i18n::tr("lock.last_way_in").to_string(),
        other => crate::trf!("lock.failed", e = other),
    }
}

fn key_text(e: String) -> String {
    if e == "canceled" {
        crate::i18n::tr("lock.canceled").to_string()
    } else {
        crate::trf!("lock.key_failed", e = e)
    }
}

/// Runs in a worker thread: Windows verification first (not for a security key, which
/// verifies the user itself), then the request.
fn work(req: LockRequest, hwnd: isize, settings: std::path::PathBuf, open: Option<OpenVault>) -> Outcome {
    use crate::platform::identity::{hmac_secret, verify, Verification};
    if !matches!(req, LockRequest::UnlockKey) {
        match verify(hwnd, crate::i18n::tr("lock.hello_message")) {
            Verification::Verified => {}
            Verification::Canceled => return Outcome::Failed(crate::i18n::tr("lock.canceled").to_string()),
            Verification::Unavailable => return Outcome::Failed(crate::i18n::tr("lock.hello_unavailable").to_string()),
            Verification::Failed(e) => return Outcome::Failed(crate::trf!("lock.hello_failed", e = e)),
        }
    }
    let not_open = || Outcome::Failed(crate::i18n::tr("lock.open_first").to_string());
    match req {
        LockRequest::UnlockPassword(pw) => {
            match vault::read(&settings).and_then(|d| vault::open_with_password(&d, &pw)) {
                Ok((v, c)) => Outcome::Opened(Box::new(v), c),
                Err(e) => Outcome::Failed(vault_text(e)),
            }
        }
        LockRequest::UnlockKey => {
            let data = match vault::read(&settings) {
                Ok(d) => d,
                Err(e) => return Outcome::Failed(vault_text(e)),
            };
            let kr = match vault::key_request(&data) {
                Ok(k) => k,
                Err(e) => return Outcome::Failed(vault_text(e)),
            };
            match hmac_secret(hwnd, &kr.credentials, &kr.salt) {
                Ok((cred, secret)) => match vault::open_with_key(&data, &cred, &Zeroizing::new(secret)) {
                    Ok((v, c)) => Outcome::Opened(Box::new(v), c),
                    Err(e) => Outcome::Failed(vault_text(e)),
                },
                Err(e) => Outcome::Failed(key_text(e)),
            }
        }
        LockRequest::EnablePassword(pw) => match OpenVault::create(&pw) {
            Ok(v) => Outcome::Created(Box::new(v)),
            Err(e) => Outcome::Failed(vault_text(e)),
        },
        LockRequest::EnableKey(name) => match OpenVault::create_for_key() {
            Ok(v) => match register(hwnd, v, &name) {
                Ok(v) => Outcome::Created(Box::new(v)),
                Err(e) => Outcome::Failed(e),
            },
            Err(e) => Outcome::Failed(vault_text(e)),
        },
        LockRequest::RemovePassword => {
            let Some(mut v) = open else { return not_open() };
            match v.remove_password() {
                Ok(()) => Outcome::Changed(Box::new(v)),
                Err(e) => Outcome::Failed(vault_text(e)),
            }
        }
        LockRequest::ChangePassword(pw) => {
            let Some(mut v) = open else { return not_open() };
            match v.change_password(&pw) {
                Ok(()) => Outcome::Changed(Box::new(v)),
                Err(e) => Outcome::Failed(vault_text(e)),
            }
        }
        LockRequest::AddKey(name) => {
            let Some(v) = open else { return not_open() };
            match register(hwnd, v, &name) {
                Ok(v) => Outcome::Changed(Box::new(v)),
                Err(e) => Outcome::Failed(e),
            }
        }
        r @ (LockRequest::Disable | LockRequest::Reset) => Outcome::Verified(r),
        // Handled by the app without the worker.
        LockRequest::Lock | LockRequest::RemoveKey(_) | LockRequest::RenameKey(..) => Outcome::Failed(String::new()),
    }
}

/// Registers a security key in `v`: two touches (and the key's PIN), one to create the
/// credential and one for its secret.
fn register(hwnd: isize, mut v: OpenVault, name: &str) -> Result<OpenVault, String> {
    use crate::platform::identity::{hmac_secret, register_key};
    let cred = register_key(hwnd).map_err(key_text)?;
    let (_, secret) = hmac_secret(hwnd, std::slice::from_ref(&cred), &v.key_salt()).map_err(key_text)?;
    v.add_key(&cred, &Zeroizing::new(secret), name).map_err(vault_text)?;
    Ok(v)
}

impl TcpApp {
    /// The icon cache under the current key (`None` while the address book is locked).
    pub(super) fn icon_store(&self) -> Option<IconStore> {
        IconStore::new(&self.favicon_dir(), &self.cfg.icon_key)
    }

    fn bookmark_hosts(&self) -> Vec<String> {
        let mut hosts: Vec<String> = self.cfg.bookmarks.iter().filter_map(|b| tcp_core::favicon::host_of(b.primary())).collect();
        hosts.sort();
        hosts.dedup();
        hosts
    }

    /// Encrypts icons left as plain files and removes those of deleted entries.
    pub(super) fn tidy_icon_cache(&mut self) {
        let hosts = self.bookmark_hosts();
        if let Some(store) = self.icon_store() {
            store.convert_plain(&hosts);
            store.sweep(&hosts);
        }
    }

    /// Moves the icon cache to a new key (the master password was switched on or off).
    fn rekey_icons(&mut self) {
        let hosts = self.bookmark_hosts();
        let key = IconStore::new_key();
        if let (Some(old), Some(new)) = (self.icon_store(), IconStore::new(&self.favicon_dir(), &key)) {
            old.move_to(&new, &hosts);
        }
        self.cfg.icon_key = Zeroizing::new(key);
    }

    /// Start-up: the key of the icon cache, the number of security keys of a locked book.
    pub(super) fn init_book_lock(&mut self) {
        self.bm_keys_supported = crate::platform::identity::keys_supported();
        match self.cfg.book_lock {
            BookLock::Off => {
                if self.cfg.icon_key.is_empty() {
                    self.cfg.icon_key = Zeroizing::new(IconStore::new_key());
                    self.save_settings();
                }
                self.tidy_icon_cache();
            }
            _ => {
                let data = vault::read(&self.profile.settings_file);
                self.bm_lock_keys = data.as_deref().map_err(Clone::clone).and_then(vault::key_list).unwrap_or_default();
                // Unreadable: offer the password, the way that works without the file's help.
                self.bm_lock_has_password = data.as_deref().map_err(Clone::clone).and_then(vault::has_password).unwrap_or(true);
            }
        }
    }

    /// Counts input on a page that shows the address book as use (for the idle lock).
    pub(super) fn note_book_use(&mut self, ctx: &egui::Context) {
        if ctx.input(|i| !i.events.is_empty() || i.pointer.is_moving()) {
            self.bm_last_use = Instant::now();
        }
    }

    fn save_book(&mut self) -> bool {
        match self.cfg.save_atomic(&self.profile.settings_file) {
            Ok(()) => true,
            Err(e) => {
                self.bm_lock_msg = Some((crate::trf!("app.save_and_apply_config.save_failed", e = e), false));
                false
            }
        }
    }

    pub(super) fn lock_address_book(&mut self, ctx: &egui::Context) {
        if let BookLock::Open(v) = &self.cfg.book_lock {
            self.bm_lock_keys = v.keys();
            self.bm_lock_has_password = v.has_password();
            if !self.save_book() {
                return;
            }
            self.cfg.lock_book();
        }
        self.bm_icons.clear();
        self.bm_icon_state.clear();
        self.bm_icon_force.clear();
        self.bm_status.clear();
        self.bm_onion_hints.clear();
        crate::views::bookmarks::forget_ui_state(ctx);
    }

    /// Once a frame: page requests, worker results, the idle lock and the page state.
    pub(super) fn book_lock_frame(&mut self, ctx: &egui::Context) {
        let reqs: Vec<LockRequest> = ctx.data_mut(|d| d.remove_temp(req_id())).unwrap_or_default();
        for r in reqs {
            if self.bm_lock_rx.is_some() {
                continue;
            }
            match r {
                LockRequest::Lock => self.lock_address_book(ctx),
                LockRequest::RemoveKey(id) => self.change_key(|v| v.remove_key(&id)),
                LockRequest::RenameKey(id, name) => self.change_key(|v| v.rename_key(&id, &name)),
                r => {
                    let (tx, rx) = mpsc::channel();
                    let hwnd = super::resolve_tray_hwnd(&self.shared_hwnd);
                    let settings = self.profile.settings_file.clone();
                    let open = match &self.cfg.book_lock {
                        BookLock::Open(v) => Some((**v).clone()),
                        _ => None,
                    };
                    let rctx = ctx.clone();
                    self.bm_lock_msg = None;
                    std::thread::spawn(move || {
                        let _ = tx.send(work(r, hwnd, settings, open));
                        rctx.request_repaint();
                    });
                    self.bm_lock_rx = Some(rx);
                }
            }
        }
        let outcome = match &self.bm_lock_rx {
            Some(rx) => match rx.try_recv() {
                Ok(o) => Some(o),
                Err(mpsc::TryRecvError::Empty) => None,
                Err(mpsc::TryRecvError::Disconnected) => Some(Outcome::Failed(crate::i18n::tr("lock.canceled").to_string())),
            },
            None => None,
        };
        if let Some(o) = outcome {
            self.bm_lock_rx = None;
            self.apply_lock_outcome(o);
        }
        let idle = Duration::from_secs(u64::from(self.cfg.book_lock_minutes) * 60);
        if matches!(self.cfg.book_lock, BookLock::Open(_)) && self.bm_last_use.elapsed() >= idle {
            self.lock_address_book(ctx);
        }
        let (keys, has_password) = match &self.cfg.book_lock {
            BookLock::Open(v) => (v.keys(), v.has_password()),
            _ => (self.bm_lock_keys.clone(), self.bm_lock_has_password),
        };
        let st = LockUi {
            busy: self.bm_lock_rx.is_some(),
            message: self.bm_lock_msg.clone(),
            keys,
            has_password,
            keys_supported: self.bm_keys_supported,
        };
        ctx.data_mut(|d| d.insert_temp(ui_id(), st));
    }

    /// Removes or renames a security key of the open address book and saves it.
    fn change_key(&mut self, f: impl FnOnce(&mut OpenVault) -> Result<(), VaultError>) {
        let BookLock::Open(v) = &mut self.cfg.book_lock else {
            self.bm_lock_msg = Some((crate::i18n::tr("lock.open_first").to_string(), false));
            return;
        };
        match f(v) {
            Ok(()) => {
                if self.save_book() {
                    self.bm_lock_msg = Some((crate::i18n::tr("lock.saved").to_string(), true));
                }
            }
            Err(e) => self.bm_lock_msg = Some((vault_text(e), false)),
        }
    }

    fn apply_lock_outcome(&mut self, o: Outcome) {
        let ok = |key: &'static str| Some((crate::i18n::tr(key).to_string(), true));
        match o {
            Outcome::Opened(v, c) => {
                self.bm_lock_keys = v.keys();
                self.bm_lock_has_password = v.has_password();
                self.cfg.unlock_book(*v, c);
                if self.cfg.icon_key.is_empty() {
                    self.cfg.icon_key = Zeroizing::new(IconStore::new_key());
                    self.save_book();
                }
                self.tidy_icon_cache();
                self.bm_last_use = Instant::now();
                self.bm_lock_msg = None;
            }
            Outcome::Created(v) => {
                self.rekey_icons();
                self.cfg.book_lock = BookLock::Open(v);
                if self.save_book() {
                    self.bm_lock_msg = match self.book_copies_note() {
                        Some(note) => Some((note, false)),
                        None => ok("lock.enabled"),
                    };
                }
                self.bm_last_use = Instant::now();
            }
            Outcome::Changed(v) => {
                self.cfg.book_lock = BookLock::Open(v);
                if self.save_book() {
                    self.bm_lock_msg = ok("lock.saved");
                }
            }
            Outcome::Verified(LockRequest::Disable) => {
                if !matches!(self.cfg.book_lock, BookLock::Open(_)) {
                    self.bm_lock_msg = Some((crate::i18n::tr("lock.open_first").to_string(), false));
                    return;
                }
                self.rekey_icons();
                self.cfg.book_lock = BookLock::Removing;
                if self.save_book() {
                    self.bm_lock_msg = ok("lock.disabled");
                }
            }
            Outcome::Verified(_) => {
                // Reset: the entries cannot be recovered without the password.
                if let Err(e) = std::fs::remove_file(vault::path(&self.profile.settings_file)) {
                    if e.kind() != std::io::ErrorKind::NotFound {
                        self.bm_lock_msg = Some((crate::trf!("lock.failed", e = e), false));
                        return;
                    }
                }
                self.cfg.book_lock = BookLock::Off;
                self.cfg.bookmarks.clear();
                self.cfg.bookmarks_seeded = false;
                self.cfg.icon_key = Zeroizing::new(IconStore::new_key());
                self.bm_lock_keys.clear();
                self.bm_icons.clear();
                self.bm_icon_state.clear();
                if let Some(store) = self.icon_store() {
                    store.sweep(&[]);
                }
                self.seed_official_bookmarks();
                if self.save_book() {
                    self.bm_lock_msg = ok("lock.reset_done");
                }
            }
            Outcome::Failed(e) => self.bm_lock_msg = (!e.is_empty()).then_some((e, false)),
        }
    }
}

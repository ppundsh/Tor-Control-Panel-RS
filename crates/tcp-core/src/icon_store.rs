//! Encrypted cache of address book site icons (`<profile>\favicons`).
//!
//! Each icon is sealed with AES-256-GCM under a random 32-byte key. The key is kept in
//! `secrets.dat`, or in `addressbook.dat` when the address book has a master password,
//! so without it the folder shows neither the pictures nor which sites they belong to:
//! file names are keyed hashes of the host, and each file is bound to its host (a file
//! renamed to another site's name is refused).

use ring::aead;
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const EXT: &str = "icon";
/// Icons are small thumbnails; anything bigger was not written here.
const MAX_FILE: u64 = 1024 * 1024;

#[derive(Clone)]
pub struct IconStore {
    dir: PathBuf,
    names: hmac::Key,
    seal_key: Zeroizing<[u8; 32]>,
}

impl IconStore {
    /// A new random key (hex).
    pub fn new_key() -> String {
        let mut b = Zeroizing::new([0u8; 32]);
        let _ = SystemRandom::new().fill(&mut b[..]);
        hex::encode(&b[..])
    }

    /// `None` when `key_hex` is not a 32-byte hex key.
    pub fn new(dir: &Path, key_hex: &str) -> Option<Self> {
        if key_hex.len() != 64 {
            return None;
        }
        let key = Zeroizing::new(hex::decode(key_hex).ok()?);
        let root = hmac::Key::new(hmac::HMAC_SHA256, &key);
        let names = hmac::Key::new(hmac::HMAC_SHA256, hmac::sign(&root, b"tcp-icon-names").as_ref());
        let mut seal_key = Zeroizing::new([0u8; 32]);
        seal_key.copy_from_slice(hmac::sign(&root, b"tcp-icon-seal").as_ref());
        Some(Self { dir: dir.to_path_buf(), names, seal_key })
    }

    /// File of a host's icon.
    pub fn path_of(&self, host: &str) -> PathBuf {
        let tag = hmac::sign(&self.names, host.as_bytes());
        self.dir.join(format!("{}.{EXT}", hex::encode(&tag.as_ref()[..16])))
    }

    fn cipher(&self) -> Option<aead::LessSafeKey> {
        Some(aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, &self.seal_key[..]).ok()?))
    }

    pub fn save(&self, host: &str, image: &[u8]) -> Result<(), String> {
        let mut nonce = [0u8; 12];
        SystemRandom::new().fill(&mut nonce).map_err(|_| "random numbers unavailable".to_string())?;
        let mut data = image.to_vec();
        self.cipher()
            .ok_or("key")?
            .seal_in_place_append_tag(aead::Nonce::assume_unique_for_key(nonce), aead::Aad::from(host.as_bytes()), &mut data)
            .map_err(|_| "encrypt".to_string())?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&data);
        std::fs::create_dir_all(&self.dir).map_err(|e| e.to_string())?;
        crate::secrets::write_atomic(&self.path_of(host), &out).map_err(|e| e.to_string())
    }

    /// The icon of `host`, if there is one that this key opens.
    pub fn load(&self, host: &str) -> Option<Vec<u8>> {
        let p = self.path_of(host);
        if std::fs::metadata(&p).ok()?.len() > MAX_FILE {
            return None;
        }
        let raw = std::fs::read(p).ok()?;
        if raw.len() < 12 + aead::AES_256_GCM.tag_len() {
            return None;
        }
        let (nonce, body) = raw.split_at(12);
        let mut data = body.to_vec();
        let n = self
            .cipher()?
            .open_in_place(
                aead::Nonce::assume_unique_for_key(nonce.try_into().ok()?),
                aead::Aad::from(host.as_bytes()),
                &mut data,
            )
            .ok()?
            .len();
        data.truncate(n);
        Some(data)
    }

    pub fn remove(&self, host: &str) {
        let _ = std::fs::remove_file(self.path_of(host));
    }

    /// Encrypts icons left as plain PNG by earlier versions (named by an unkeyed hash).
    pub fn convert_plain(&self, hosts: &[String]) {
        for h in hosts {
            let old = self.dir.join(crate::favicon::icon_file_name(h));
            if let Ok(bytes) = std::fs::read(&old) {
                if bytes.len() as u64 <= MAX_FILE && self.save(h, &bytes).is_ok() {
                    let _ = std::fs::remove_file(&old);
                }
            }
        }
    }

    /// Moves every icon of `hosts` to the store of another key.
    pub fn move_to(&self, other: &IconStore, hosts: &[String]) {
        for h in hosts {
            if let Some(bytes) = self.load(h) {
                if other.save(h, &bytes).is_ok() && other.path_of(h) != self.path_of(h) {
                    self.remove(h);
                }
            }
        }
    }

    /// Removes cache files that belong to none of `hosts`: icons of deleted entries,
    /// files of an earlier key and plain PNG of earlier versions. Other files stay.
    pub fn sweep(&self, hosts: &[String]) {
        let keep: std::collections::HashSet<PathBuf> = hosts.iter().map(|h| self.path_of(h)).collect();
        let Ok(rd) = std::fs::read_dir(&self.dir) else { return };
        for e in rd.flatten() {
            let p = e.path();
            if keep.contains(&p) || !is_cache_name(&e.file_name().to_string_lossy()) {
                continue;
            }
            let _ = std::fs::remove_file(p);
        }
    }
}

/// `<32 hex>.icon`: an icon sealed by [`IconStore::save`].
pub(crate) fn is_icon_name(name: &str) -> bool {
    name.strip_suffix(".icon").is_some_and(|stem| stem.len() == 32 && stem.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// `<32 hex>.icon`, `<32 hex>.png` (earlier versions) or their `.tmp` files.
pub(crate) fn is_cache_name(name: &str) -> bool {
    let name = name.strip_suffix(".tmp").unwrap_or(name);
    let Some((stem, ext)) = name.split_once('.') else { return false };
    stem.len() == 32 && stem.bytes().all(|b| b.is_ascii_hexdigit()) && (ext == EXT || ext == "png")
}

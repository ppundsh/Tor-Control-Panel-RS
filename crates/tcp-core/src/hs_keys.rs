//! An onion service's keys (its .onion address), for the backup (`backup.rs`).
//!
//! Losing `hs_ed25519_secret_key` loses the address for good. A restore keeps the
//! keys it replaces in a `replaced-<time>` folder next to them.

use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const SECRET_FILE: &str = "hs_ed25519_secret_key";
const PUBLIC_FILE: &str = "hs_ed25519_public_key";
const HOSTNAME_FILE: &str = "hostname";
const SECRET_HEADER: &[u8] = b"== ed25519v1-secret: type0 ==\0\0\0";
const PUBLIC_HEADER: &[u8] = b"== ed25519v1-public: type0 ==\0\0\0";

fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for c in s.chars() {
        let v = match c.to_ascii_lowercase() {
            l @ 'a'..='z' => l as u32 - 'a' as u32,
            d @ '2'..='7' => d as u32 - '2' as u32 + 26,
            _ => return None,
        };
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// Checks the three files belong together: tor's key file headers and lengths, and
/// the hostname carrying the same public key (v3 address = key + checksum + version).
fn check(hostname: &str, secret: &[u8], public: &[u8]) -> Result<(), String> {
    if secret.len() != 96 || !secret.starts_with(SECRET_HEADER) {
        return Err("not an onion service secret key".to_string());
    }
    if public.len() != 64 || !public.starts_with(PUBLIC_HEADER) {
        return Err("not an onion service public key".to_string());
    }
    let id = hostname.trim().trim_end_matches(".onion");
    let raw = base32_decode(id).filter(|_| id.len() == 56).ok_or_else(|| "invalid onion address".to_string())?;
    if raw.len() != 35 || raw[34] != 3 || raw[..32] != public[32..] {
        return Err("the address does not match the key".to_string());
    }
    Ok(())
}

/// An onion service's address and keys, checked to belong together.
pub(crate) struct HsKeys {
    pub hostname: String,
    pub secret: Zeroizing<Vec<u8>>,
    pub public: Vec<u8>,
}

impl HsKeys {
    pub(crate) fn new(hostname: String, secret: Zeroizing<Vec<u8>>, public: Vec<u8>) -> Result<Self, String> {
        let hostname = hostname.trim().to_string();
        check(&hostname, &secret, &public)?;
        Ok(Self { hostname, secret, public })
    }

    /// The keys tor keeps in `hs_dir`.
    pub(crate) fn read(hs_dir: &Path) -> Result<Self, String> {
        let read = |f: &str| std::fs::read(hs_dir.join(f)).map_err(|e| format!("{f}: {e}"));
        let secret = Zeroizing::new(read(SECRET_FILE)?);
        let public = read(PUBLIC_FILE)?;
        let hostname = String::from_utf8_lossy(&read(HOSTNAME_FILE)?).into_owned();
        Self::new(hostname, secret, public)
    }

    /// Writes the keys into `hs_dir`. Other keys already there move to
    /// `replaced-<unix time>` first (returned). Tor must be restarted to use them.
    pub(crate) fn write(&self, hs_dir: &Path) -> Result<Option<PathBuf>, String> {
        std::fs::create_dir_all(hs_dir).map_err(|e| e.to_string())?;
        let mut moved = None;
        if hs_dir.join(SECRET_FILE).exists() {
            let same = std::fs::read(hs_dir.join(SECRET_FILE)).is_ok_and(|cur| cur == *self.secret);
            if !same {
                let dir = hs_dir.join(format!("replaced-{}", crate::clock::unix_now()));
                std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
                for f in [SECRET_FILE, PUBLIC_FILE, HOSTNAME_FILE] {
                    if hs_dir.join(f).exists() {
                        std::fs::rename(hs_dir.join(f), dir.join(f)).map_err(|e| e.to_string())?;
                    }
                }
                moved = Some(dir);
            }
        }
        crate::secrets::write_atomic(&hs_dir.join(SECRET_FILE), &self.secret).map_err(|e| e.to_string())?;
        crate::secrets::write_atomic(&hs_dir.join(PUBLIC_FILE), &self.public).map_err(|e| e.to_string())?;
        crate::secrets::write_atomic(&hs_dir.join(HOSTNAME_FILE), format!("{}\n", self.hostname).as_bytes())
            .map_err(|e| e.to_string())?;
        Ok(moved)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_with_real_tor_keys_layout() {
        // Key files laid out as tor writes them; the address is built from the public
        // key (checksum bytes are not checked here, the version byte is).
        let pk = [7u8; 32];
        let mut public = PUBLIC_HEADER.to_vec();
        public.extend_from_slice(&pk);
        let mut secret = SECRET_HEADER.to_vec();
        secret.extend_from_slice(&[9u8; 64]);
        let mut raw = pk.to_vec();
        raw.extend_from_slice(&[0xAB, 0xCD, 3]);
        let host = {
            const A: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
            let (mut buf, mut bits, mut out) = (0u64, 0u32, String::new());
            for b in raw {
                buf = (buf << 8) | u64::from(b);
                bits += 8;
                while bits >= 5 {
                    bits -= 5;
                    out.push(A[((buf >> bits) & 31) as usize] as char);
                }
            }
            format!("{out}.onion")
        };
        let src = std::env::temp_dir().join(format!("tcp-hskeys-src-{}", std::process::id()));
        let dst = std::env::temp_dir().join(format!("tcp-hskeys-dst-{}", std::process::id()));
        for d in [&src, &dst] {
            let _ = std::fs::remove_dir_all(d);
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(src.join(SECRET_FILE), &secret).unwrap();
        std::fs::write(src.join(PUBLIC_FILE), &public).unwrap();
        std::fs::write(src.join(HOSTNAME_FILE), format!("{host}\n")).unwrap();
        let keys = HsKeys::read(&src).unwrap();
        assert_eq!(keys.hostname, host);
        std::fs::write(dst.join(SECRET_FILE), b"old").unwrap();
        let moved = keys.write(&dst).unwrap();
        assert!(moved.unwrap().join(SECRET_FILE).exists());
        assert_eq!(std::fs::read(dst.join(SECRET_FILE)).unwrap(), secret);
        let _ = std::fs::remove_dir_all(&src);
        let _ = std::fs::remove_dir_all(&dst);
    }

    #[test]
    fn mismatched_address_is_refused() {
        let mut public = PUBLIC_HEADER.to_vec();
        public.extend_from_slice(&[1u8; 32]);
        let mut secret = SECRET_HEADER.to_vec();
        secret.extend_from_slice(&[2u8; 64]);
        assert!(check(&format!("{}.onion", "a".repeat(56)), &secret, &public).is_err());
    }
}

//! Client authorization for this panel's onion services ("restricted discovery").
//!
//! With at least one `<HiddenServiceDir>/authorized_clients/*.auth` file, tor encrypts
//! the service descriptor so that only clients holding one of the matching x25519
//! private keys can find and reach the service. Each file holds one public key:
//! `descriptor:x25519:<base32 public key>`.
//!
//! Files written by this panel are named `tcp-<name>.auth`; files with other names
//! (added by hand) are left alone and only counted.

use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Prefix of the `.auth` files this panel manages.
const FILE_PREFIX: &str = "tcp-";

/// A key pair made for a client: the public key stays with the service, the private
/// key goes to the client (and is not stored by the panel).
pub struct ClientKeyPair {
    pub public_b32: String,
    pub private_b32: Zeroizing<String>,
}

fn base32_encode(bytes: &[u8]) -> String {
    const A: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let (mut buf, mut bits) = (0u32, 0u32);
    for &b in bytes {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(A[((buf >> bits) & 31) as usize] as char);
        }
        buf &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(A[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for c in s.chars() {
        let v = match c.to_ascii_uppercase() {
            u @ 'A'..='Z' => u as u32 - 'A' as u32,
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

/// New x25519 key pair for one client.
pub fn generate_client_keypair() -> ClientKeyPair {
    let mut seed = Zeroizing::new([0u8; 32]);
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, seed.as_mut());
    let secret = x25519_dalek::StaticSecret::from(*seed);
    let public = x25519_dalek::PublicKey::from(&secret);
    let private_bytes = Zeroizing::new(secret.to_bytes());
    ClientKeyPair {
        public_b32: base32_encode(public.as_bytes()),
        private_b32: Zeroizing::new(base32_encode(private_bytes.as_ref())),
    }
}

/// Accepts a client public key as `descriptor:x25519:KEY` or the bare 52-character
/// base32 key; returns the key in upper case.
pub fn parse_public_key(input: &str) -> Option<String> {
    let s = input.trim();
    let key = s
        .strip_prefix("descriptor:x25519:")
        .or_else(|| s.strip_prefix("DESCRIPTOR:X25519:"))
        .unwrap_or(s)
        .trim()
        .trim_end_matches('=')
        .to_ascii_uppercase();
    (key.len() == 52 && base32_decode(&key).is_some_and(|b| b.len() == 32)).then_some(key)
}

/// Client name as used in the file name: letters, digits, `-` and `_`, 1–32 chars.
pub fn valid_client_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 32 && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// What the client enters: the line for a `ClientOnionAuthDir` file (or this panel's
/// "onion service authorization" list). Tor Browser asks only for the private key.
pub fn client_auth_line(onion_host: &str, private_b32: &str) -> String {
    let id = onion_host.trim().trim_end_matches(".onion").to_ascii_lowercase();
    format!("{id}:descriptor:x25519:{private_b32}")
}

fn auth_dir(hs_dir: &Path) -> PathBuf {
    hs_dir.join("authorized_clients")
}

/// Writes `tcp-<name>.auth` for every client and removes this panel's files for
/// clients no longer listed. Files with other names are not touched.
pub fn sync_authorized_clients(hs_dir: &Path, clients: &[(String, String)]) -> std::io::Result<()> {
    let dir = auth_dir(hs_dir);
    if clients.is_empty() && !dir.exists() {
        return Ok(());
    }
    std::fs::create_dir_all(&dir)?;
    let mut wanted = std::collections::HashSet::new();
    for (name, key) in clients {
        if !valid_client_name(name) {
            continue;
        }
        let Some(key) = parse_public_key(key) else {
            continue;
        };
        let file = format!("{FILE_PREFIX}{name}.auth");
        std::fs::write(dir.join(&file), format!("descriptor:x25519:{key}\n"))?;
        wanted.insert(file);
    }
    for entry in std::fs::read_dir(&dir)?.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with(FILE_PREFIX) && name.ends_with(".auth") && !wanted.contains(&name) {
            std::fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

/// `.auth` files in the service folder that this panel did not write.
pub fn foreign_auth_files(hs_dir: &Path) -> usize {
    std::fs::read_dir(auth_dir(hs_dir))
        .map(|rd| {
            rd.flatten()
                .filter(|e| {
                    let n = e.file_name().to_string_lossy().to_string();
                    n.ends_with(".auth") && !n.starts_with(FILE_PREFIX)
                })
                .count()
        })
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_roundtrip_and_length() {
        let kp = generate_client_keypair();
        assert_eq!(kp.public_b32.len(), 52);
        assert_eq!(kp.private_b32.len(), 52);
        assert_eq!(parse_public_key(&kp.public_b32).as_deref(), Some(kp.public_b32.as_str()));
        assert_eq!(base32_decode(&kp.public_b32).unwrap().len(), 32);
        // Public key derived again from the private key matches.
        let priv_bytes: [u8; 32] = base32_decode(&kp.private_b32).unwrap().try_into().unwrap();
        let again = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(priv_bytes));
        assert_eq!(base32_encode(again.as_bytes()), kp.public_b32);
    }

    #[test]
    fn known_vector() {
        // RFC 7748 6.1: Alice's private and public keys.
        let sk = hex::decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a").unwrap();
        let pk = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(<[u8; 32]>::try_from(sk).unwrap()));
        assert_eq!(hex::encode(pk.as_bytes()), "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    }

    #[test]
    fn parse_and_names() {
        let k = "N2NU7BSRL6YODZCYPN4CREB54TYLKGIE2KYOQWLFYC23ZJVCE5DQ";
        assert_eq!(parse_public_key(&format!("descriptor:x25519:{k}")).as_deref(), Some(k));
        assert_eq!(parse_public_key(&k.to_ascii_lowercase()).as_deref(), Some(k));
        assert!(parse_public_key("short").is_none());
        assert!(valid_client_name("alice_1"));
        assert!(!valid_client_name("../x"));
        assert!(!valid_client_name(""));
    }

    #[test]
    fn sync_keeps_foreign_files() {
        let hs = std::env::temp_dir().join(format!("tcp-hsauth-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&hs);
        let k = "N2NU7BSRL6YODZCYPN4CREB54TYLKGIE2KYOQWLFYC23ZJVCE5DQ".to_string();
        sync_authorized_clients(&hs, &[("alice".into(), k.clone()), ("bob".into(), k.clone())]).unwrap();
        std::fs::write(hs.join("authorized_clients").join("manual.auth"), "x").unwrap();
        assert!(hs.join("authorized_clients/tcp-bob.auth").exists());
        sync_authorized_clients(&hs, &[("alice".into(), k)]).unwrap();
        assert!(!hs.join("authorized_clients/tcp-bob.auth").exists());
        assert!(hs.join("authorized_clients/tcp-alice.auth").exists());
        assert_eq!(foreign_auth_files(&hs), 1);
        let text = std::fs::read_to_string(hs.join("authorized_clients/tcp-alice.auth")).unwrap();
        assert!(text.starts_with("descriptor:x25519:N2NU"));
        let _ = std::fs::remove_dir_all(&hs);
    }
}

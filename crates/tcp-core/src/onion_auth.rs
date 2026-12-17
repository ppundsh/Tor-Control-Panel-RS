use crate::sanitize::strip_dangerous_chars;
use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum OnionAuthError {
    #[error("Invalid v3 onion address (must be 56 base32 chars without .onion)")]
    InvalidOnionAddress,
    #[error("Invalid x25519 base32 private key (must be 52 base32 chars)")]
    InvalidPrivateKey,
}

fn is_base32_upper(s: &str) -> bool {
    s.chars()
        .all(|c| matches!(c, 'A'..='Z' | 'a'..='z' | '2'..='7'))
}

/// A client authorization key kept in the encrypted secrets (never in a plain file).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct OnionAuthKey {
    /// 56-character service id (without `.onion`).
    pub onion_id: String,
    /// x25519 private key, base32 (52 characters), as in `.auth_private` files.
    pub key: String,
    pub nickname: String,
}

/// Validates an id and key (also accepts a whole `.auth_private` line in `onion`).
pub fn parse_onion_auth(onion: &str, key: &str) -> Result<OnionAuthKey, OnionAuthError> {
    let line = strip_dangerous_chars(onion).trim().to_string();
    let (id, key) = match line.split(':').collect::<Vec<_>>().as_slice() {
        [id, "descriptor", "x25519", k] => (id.to_string(), k.to_string()),
        _ => (line.clone(), strip_dangerous_chars(key).trim().to_string()),
    };
    let id = id.trim().trim_end_matches(".onion").to_ascii_lowercase();
    if id.len() != 56 || !is_base32_upper(&id) {
        return Err(OnionAuthError::InvalidOnionAddress);
    }
    let key = key.trim().trim_end_matches('=').to_ascii_uppercase();
    if key.len() != 52 || !is_base32_upper(&key) || base32_to_bytes(&key).map(|b| b.len()) != Some(32) {
        return Err(OnionAuthError::InvalidPrivateKey);
    }
    Ok(OnionAuthKey { onion_id: id, key, nickname: String::new() })
}

fn base32_to_bytes(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for c in s.chars() {
        let v = match c.to_ascii_uppercase() {
            'A'..='Z' => c.to_ascii_uppercase() as u32 - 'A' as u32,
            '2'..='7' => c as u32 - '2' as u32 + 26,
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

/// The key as the control port wants it (`ONION_CLIENT_AUTH_ADD … x25519:<base64>`).
pub fn key_base64(key_base32: &str) -> Option<Zeroizing<String>> {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = Zeroizing::new(base32_to_bytes(key_base32)?);
    let mut out = Zeroizing::new(String::new());
    for chunk in bytes.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    Some(out)
}

#[cfg(test)]
mod key_tests {
    use super::*;

    #[test]
    fn auth_line_and_base64() {
        let id = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid";
        let key = "A".repeat(52);
        let k = parse_onion_auth(&format!("{id}:descriptor:x25519:{key}"), "").unwrap();
        assert_eq!(k.onion_id, id);
        assert_eq!(key_base64(&k.key).unwrap().as_str(), "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        assert!(parse_onion_auth(id, "short").is_err());
    }
}

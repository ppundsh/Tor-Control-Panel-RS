//! Passwords that protect files: the strength asked of a new one, and the key derived
//! from it (Argon2id).

use zeroize::Zeroizing;

/// Shortest and longest accepted password, in characters.
pub const MIN_LEN: usize = 8;
pub const MAX_LEN: usize = 1024;
/// Lowest accepted zxcvbn score (3: about 10^10 guesses or more).
pub const MIN_SCORE: u8 = 3;

/// Argon2id parameters (RFC 9106, second recommended option, one lane).
pub const KDF_MEMORY_KIB: u32 = 64 * 1024;
pub const KDF_PASSES: u32 = 3;
pub const KDF_LANES: u32 = 1;
/// Salt length in bytes.
pub const SALT_LEN: usize = 16;

/// Words a guesser would try first against this program's files.
const PROGRAM_WORDS: &[&str] = &["tor", "torcontrolpanel", "tor control panel", "control", "panel", "onion", "tcp", "torbrowser"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Weakness {
    TooShort,
    TooLong,
    /// A common password, a keyboard or date pattern, a repetition, or too short to
    /// resist guessing.
    Weak,
}

/// Estimated strength from 0 (guessed at once) to 4 (more than 10^10 guesses).
/// Only the first 100 characters are rated, which bounds the time it takes.
pub fn strength(password: &str) -> u8 {
    if password.is_empty() {
        return 0;
    }
    let head: String = password.chars().take(100).collect();
    u8::from(zxcvbn::zxcvbn(&head, PROGRAM_WORDS).score())
}

/// Whether `password` may protect a new file.
pub fn check_new(password: &str) -> Result<(), Weakness> {
    let n = password.chars().count();
    if n < MIN_LEN {
        return Err(Weakness::TooShort);
    }
    if n > MAX_LEN {
        return Err(Weakness::TooLong);
    }
    if strength(password) < MIN_SCORE {
        return Err(Weakness::Weak);
    }
    Ok(())
}

/// The 32-byte key for `password` and `salt` (Argon2id with the parameters above).
pub fn derive_key(password: &str, salt: &[u8; SALT_LEN]) -> Result<Zeroizing<[u8; 32]>, String> {
    let params = argon2::Params::new(KDF_MEMORY_KIB, KDF_PASSES, KDF_LANES, Some(32)).map_err(|e| e.to_string())?;
    let kdf = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    kdf.hash_password_into(password.as_bytes(), salt, &mut key[..]).map_err(|e| e.to_string())?;
    Ok(key)
}

/// Key derivation settings as written in a file. Only the settings above are accepted
/// when reading, so a tampered file cannot ask for gigabytes or hours.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct KdfParams {
    pub name: String,
    pub memory_kib: u32,
    pub passes: u32,
    pub lanes: u32,
}

impl KdfParams {
    pub fn current() -> Self {
        Self { name: "argon2id".into(), memory_kib: KDF_MEMORY_KIB, passes: KDF_PASSES, lanes: KDF_LANES }
    }

    pub fn is_current(&self) -> bool {
        *self == Self::current()
    }
}

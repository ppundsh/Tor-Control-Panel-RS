//! Password strength rules for the master password and backups, and the key derivation.

use std::time::{Duration, Instant};
use tcp_core::password::{self, Weakness};

#[test]
fn common_and_patterned_passwords_are_refused() {
    for pw in [
        "password",
        "password123",
        "P@ssw0rd!",
        "qwertyuiop",
        "11111111",
        "12345678",
        "abcdefgh",
        "iloveyou1",
        "letmein123",
        "TorControlPanel",
        "torcontrol1",
        "aaaaaaaaaaaaaaaa",
        "2026-12-17",
    ] {
        assert_eq!(password::check_new(pw), Err(Weakness::Weak), "{pw}");
        assert!(password::strength(pw) < password::MIN_SCORE, "{pw}");
    }
}

#[test]
fn strong_passwords_are_accepted() {
    for pw in ["Xk9#mQ2$vL7pW4", "correct horse battery staple", "violet-anchor-mosaic-71", "雨後的山徑長滿青苔與蕨類"] {
        assert_eq!(password::check_new(pw), Ok(()), "{pw}");
        assert!(password::strength(pw) >= password::MIN_SCORE, "{pw}");
    }
}

#[test]
fn length_limits() {
    assert_eq!(password::check_new(""), Err(Weakness::TooShort));
    assert_eq!(password::check_new("Xk9#mQ2"), Err(Weakness::TooShort));
    let long: String = "Xk9#mQ2$vL7pW4".chars().cycle().take(password::MAX_LEN + 1).collect();
    assert_eq!(password::check_new(&long), Err(Weakness::TooLong));
}

/// Hostile input: no panic, bounded time, and the score stays in 0..=4.
#[test]
fn hostile_input() {
    let inputs = [
        "\0\0\0\0\0\0\0\0\0\0\0\0".to_string(),
        "\u{202e}\u{200b}\u{feff}".repeat(20),
        "🔑".repeat(500),
        "a1".repeat(5000),
        "x".repeat(1_000_000),
        (0..2000u32).filter_map(char::from_u32).collect(),
        "aA1!".repeat(256),
    ];
    for pw in &inputs {
        let start = Instant::now();
        let s = password::strength(pw);
        let _ = password::check_new(pw);
        assert!(s <= 4);
        assert!(start.elapsed() < Duration::from_secs(5), "too slow for {} chars", pw.chars().count());
    }
}

#[test]
fn argon2id_key() {
    let salt = [7u8; 16];
    let a = password::derive_key("correct horse battery staple", &salt).unwrap();
    let b = password::derive_key("correct horse battery staple", &salt).unwrap();
    assert_eq!(*a, *b);
    assert_ne!(*a, *password::derive_key("correct horse battery stapler", &salt).unwrap());
    assert_ne!(*a, *password::derive_key("correct horse battery staple", &[8u8; 16]).unwrap());
    // Argon2id, 64 MiB, 3 passes, 1 lane (RFC 9106 parameters, 32-byte output).
    assert_eq!((password::KDF_MEMORY_KIB, password::KDF_PASSES, password::KDF_LANES), (65536, 3, 1));
    assert!(password::derive_key("", &salt).is_ok());
}

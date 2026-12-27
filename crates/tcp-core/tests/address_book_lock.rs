//! Address book master password, encrypted icon cache and icon / onion lookups.
//! In a test binary of its own because it registers a secrets codec (as Windows does).
use tcp_core::config::*;
use tcp_core::favicon;
use tcp_core::icon_store::IconStore;
use tcp_core::secrets::{self, SecretCodec};
use tcp_core::vault::{self, BookLock, VaultError};

fn xor(d: &[u8]) -> Result<Vec<u8>, String> {
    Ok(d.iter().map(|b| b ^ 0x5a).collect())
}
fn tmp(tag: &str) -> std::path::PathBuf {
    secrets::set_codec(SecretCodec { protect: xor, unprotect: xor });
    let d = std::env::temp_dir().join(format!("tcp_vault_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}
fn site(name: &str) -> Bookmark {
    Bookmark { name: name.into(), address: format!("{name}.example"), ..Default::default() }
}
/// Every file of a folder with the codec undone, to search for leaked text.
fn all_text(dir: &std::path::Path) -> String {
    let mut out = String::new();
    for e in std::fs::read_dir(dir).unwrap().flatten().filter(|e| e.path().is_file()) {
        let b = std::fs::read(e.path()).unwrap();
        out.push_str(&String::from_utf8_lossy(&b));
        if let Some(body) = b.strip_prefix(b"TCPS1\n") {
            out.push_str(&String::from_utf8_lossy(&xor(body).unwrap()));
        }
    }
    out
}
fn locked_profile(tag: &str) -> (std::path::PathBuf, std::path::PathBuf, AppConfig) {
    let d = tmp(tag);
    let f = d.join("settings.toml");
    let mut cfg = AppConfig::default();
    cfg.network.proxy_username = "proxyuser".into();
    cfg.bookmarks.push(site("zqxsite"));
    cfg.save_atomic(&f).unwrap();
    cfg.book_lock = BookLock::Open(Box::new(vault::OpenVault::create("correct horse battery staple").unwrap()));
    cfg.save_atomic(&f).unwrap();
    (d, f, cfg)
}
fn unlock(cfg: &mut AppConfig, f: &std::path::Path, pw: &str) -> Result<(), VaultError> {
    let (v, c) = vault::open_with_password(&vault::read(f)?, pw)?;
    cfg.unlock_book(v, c);
    Ok(())
}

#[test]
fn master_password_round_trip() {
    let (d, f, _) = locked_profile("round");
    assert!(!all_text(&d).contains("zqxsite"), "address book readable without the password");

    let mut cfg = AppConfig::load_or_default(&f).unwrap();
    assert!(matches!(cfg.book_lock, BookLock::Locked));
    assert!(cfg.bookmarks.is_empty());
    assert_eq!(cfg.network.proxy_username, "proxyuser", "other secrets still load");

    // Saving while locked changes nothing in the address book.
    cfg.network.socks_port = 19050;
    cfg.save_atomic(&f).unwrap();
    assert_eq!(unlock(&mut cfg, &f, "wrong"), Err(VaultError::WrongSecret));
    assert!(matches!(cfg.book_lock, BookLock::Locked) && cfg.bookmarks.is_empty());
    unlock(&mut cfg, &f, "correct horse battery staple").unwrap();
    assert_eq!(cfg.bookmarks.len(), 1);

    // Changes are saved, then locked away.
    cfg.bookmarks.push(site("zqxsecond"));
    cfg.save_atomic(&f).unwrap();
    cfg.lock_book();
    assert!(cfg.bookmarks.is_empty() && cfg.icon_key.is_empty());
    cfg.save_atomic(&f).unwrap();
    assert!(!all_text(&d).contains("zqxsecond"));
    unlock(&mut cfg, &f, "correct horse battery staple").unwrap();
    assert_eq!(cfg.bookmarks.len(), 2);

    // Switching it off moves the entries back and removes the file.
    cfg.book_lock = BookLock::Removing;
    cfg.save_atomic(&f).unwrap();
    assert!(matches!(cfg.book_lock, BookLock::Off) && !vault::path(&f).exists());
    let cfg = AppConfig::load_or_default(&f).unwrap();
    assert!(matches!(cfg.book_lock, BookLock::Off));
    assert_eq!(cfg.bookmarks.len(), 2);
    let _ = std::fs::remove_dir_all(&d);
}

/// Encryption with security keys only, and taking the password away: there is always
/// at least one way in.
#[test]
fn security_keys_without_password() {
    let d = tmp("keyonly");
    let f = d.join("settings.toml");
    let mut cfg = AppConfig::default();
    cfg.bookmarks.push(site("zqxsite"));
    cfg.save_atomic(&f).unwrap();
    let mut v = vault::OpenVault::create_for_key().unwrap();
    assert!(!v.has_password());
    assert!(v.keys().is_empty());
    assert_eq!(v.seal(&Default::default()).err(), Some(VaultError::LastWayIn), "a file nothing opens");
    let (one, two) = ([1u8; 32], [2u8; 32]);
    v.add_key(b"cred-1", &one, "Key A").unwrap();
    assert_eq!(v.remove_key(&hex::encode(b"cred-1")), Err(VaultError::LastWayIn));
    cfg.book_lock = BookLock::Open(Box::new(v));
    cfg.save_atomic(&f).unwrap();
    assert!(!all_text(&d).contains("zqxsite"));

    let data = vault::read(&f).unwrap();
    assert_eq!(vault::has_password(&data), Ok(false));
    assert_eq!(vault::key_list(&data).unwrap().len(), 1);
    assert_eq!(vault::open_with_password(&data, "correct horse battery staple").err(), Some(VaultError::WrongSecret));
    let (mut v, c) = vault::open_with_key(&data, b"cred-1", &one).unwrap();
    assert_eq!(c.bookmarks.len(), 1);
    // A second key: now either may go.
    v.add_key(b"cred-2", &two, "Key B").unwrap();
    v.remove_key(&hex::encode(b"cred-1")).unwrap();
    assert_eq!(v.remove_key(&hex::encode(b"cred-2")), Err(VaultError::LastWayIn));
    // A password added later; then the last key may go, and the password may not.
    v.change_password("violet-anchor-mosaic-71").unwrap();
    assert!(v.has_password());
    v.remove_key(&hex::encode(b"cred-2")).unwrap();
    assert_eq!(v.remove_password(), Err(VaultError::LastWayIn));
    v.add_key(b"cred-3", &one, "Key C").unwrap();
    v.remove_password().unwrap();
    assert!(!v.has_password());
    let sealed = v.seal(&c).unwrap();
    assert_eq!(vault::has_password(&sealed), Ok(false));
    assert_eq!(vault::open_with_password(&sealed, "violet-anchor-mosaic-71").err(), Some(VaultError::WrongSecret));
    assert!(vault::open_with_key(&sealed, b"cred-3", &one).is_ok());
    // Password-only books report it as well.
    let (d2, f2, _) = locked_profile("pwonly");
    assert_eq!(vault::has_password(&vault::read(&f2).unwrap()), Ok(true));
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::remove_dir_all(&d2);
}

#[test]
fn weak_master_passwords_are_refused() {
    use tcp_core::password::Weakness;
    for (pw, why) in [("password123", Weakness::Weak), ("short1!", Weakness::TooShort), ("qwertyuiop", Weakness::Weak)] {
        assert_eq!(vault::OpenVault::create(pw).err(), Some(VaultError::WeakPassword(why)), "{pw}");
    }
    let (d, f, mut cfg) = locked_profile("weak");
    let BookLock::Open(v) = &mut cfg.book_lock else { panic!() };
    assert_eq!(v.change_password("iloveyou1").err(), Some(VaultError::WeakPassword(Weakness::Weak)));
    cfg.save_atomic(&f).unwrap();
    // The old password still opens it.
    assert!(vault::open_with_password(&vault::read(&f).unwrap(), "correct horse battery staple").is_ok());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn password_change_and_security_keys() {
    let (d, f, mut cfg) = locked_profile("keys");
    let secret = [7u8; 32];
    let BookLock::Open(v) = &mut cfg.book_lock else { panic!() };
    v.add_key(b"cred-1", &secret, "YubiKey 5C").unwrap();
    v.change_password("violet-anchor-mosaic-71").unwrap();
    cfg.save_atomic(&f).unwrap();

    let data = vault::read(&f).unwrap();
    assert_eq!(vault::open_with_password(&data, "correct horse battery staple").err(), Some(VaultError::WrongSecret));
    assert!(vault::open_with_password(&data, "violet-anchor-mosaic-71").is_ok());
    let req = vault::key_request(&data).unwrap();
    assert_eq!(req.credentials, vec![b"cred-1".to_vec()]);
    assert!(vault::open_with_key(&data, b"cred-1", &secret).is_ok());
    assert_eq!(vault::open_with_key(&data, b"cred-1", &[8u8; 32]).err(), Some(VaultError::WrongSecret));
    assert_eq!(vault::open_with_key(&data, b"cred-2", &secret).err(), Some(VaultError::UnknownKey));

    let BookLock::Open(v) = &mut cfg.book_lock else { panic!() };
    let id = v.keys()[0].id.clone();
    v.remove_key(&id).unwrap();
    cfg.save_atomic(&f).unwrap();
    assert_eq!(vault::open_with_key(&vault::read(&f).unwrap(), b"cred-1", &secret).err(), Some(VaultError::UnknownKey));
    let _ = std::fs::remove_dir_all(&d);
}

/// Security keys carry a name; each one can be renamed or removed on its own, and the
/// names can be read while the address book is locked.
#[test]
fn named_security_keys() {
    let (d, f, mut cfg) = locked_profile("named");
    let (s1, s2) = ([1u8; 32], [2u8; 32]);
    let BookLock::Open(v) = &mut cfg.book_lock else { panic!() };
    v.add_key(b"cred-1", &s1, "  Desk key  ").unwrap();
    v.add_key(b"cred-2", &s2, "Spare").unwrap();
    let keys = v.keys();
    assert_eq!(keys.iter().map(|k| k.name.as_str()).collect::<Vec<_>>(), ["Desk key", "Spare"]);
    assert_eq!(keys[0].id, hex::encode(b"cred-1"));

    // Names: not empty, no control characters, at most MAX_KEY_NAME characters.
    for bad in ["", "   ", "a\nb", "tab\there", &"x".repeat(vault::MAX_KEY_NAME + 1)] {
        assert!(v.add_key(b"cred-3", &[3; 32], bad).is_err(), "{bad:?} accepted");
        assert!(v.rename_key(&keys[0].id, bad).is_err(), "{bad:?} accepted");
    }
    assert!(v.add_key(b"cred-3", &[3; 32], &"鍵".repeat(vault::MAX_KEY_NAME)).is_ok());
    v.remove_key(&hex::encode(b"cred-3")).unwrap();
    v.rename_key(&keys[1].id, "Travel").unwrap();
    assert_eq!(v.rename_key("00ff", "x").err(), Some(VaultError::UnknownKey));
    assert_eq!(v.remove_key("00ff").err(), Some(VaultError::UnknownKey));
    cfg.save_atomic(&f).unwrap();

    let data = vault::read(&f).unwrap();
    let names: Vec<String> = vault::key_list(&data).unwrap().into_iter().map(|k| k.name).collect();
    assert_eq!(names, ["Desk key", "Travel"]);
    let BookLock::Open(v) = &mut cfg.book_lock else { panic!() };
    v.remove_key(&hex::encode(b"cred-1")).unwrap();
    cfg.save_atomic(&f).unwrap();
    let data = vault::read(&f).unwrap();
    assert_eq!(vault::open_with_key(&data, b"cred-1", &s1).err(), Some(VaultError::UnknownKey));
    assert!(vault::open_with_key(&data, b"cred-2", &s2).is_ok());
    let _ = std::fs::remove_dir_all(&d);
}

/// Copies of `secrets.dat` kept earlier still hold the address book: they are cleaned too.
#[test]
fn older_copies_lose_the_address_book() {
    let d = tmp("copies");
    let f = d.join("settings.toml");
    let mut cfg = AppConfig::default();
    cfg.network.proxy_username = "proxyuser".into();
    cfg.bookmarks.push(site("zqxsite"));
    cfg.save_atomic(&f).unwrap();
    let copy = d.join("secrets.dat.123.bak");
    std::fs::copy(secrets::secrets_path(&f), &copy).unwrap();
    cfg.book_lock = BookLock::Open(Box::new(vault::OpenVault::create("correct horse battery staple").unwrap()));
    cfg.save_atomic(&f).unwrap();
    secrets::strip_address_book_copies(&f);
    assert!(!all_text(&d).contains("zqxsite"));
    let kept = secrets::decode(&std::fs::read(&copy).unwrap()).unwrap();
    assert_eq!(kept.proxy_username, "proxyuser");
    let _ = std::fs::remove_dir_all(&d);
}

/// The backup holds the address book sealed by its master password, opened or not, and
/// restoring it keeps that master password.
#[test]
fn backup_with_a_lock() {
    use tcp_core::backup::{self, Item, Mode};
    let (d, f, mut cfg) = locked_profile("export");
    let items = [Item::Settings, Item::AddressBook];
    let text = backup::export(&cfg, &d, &items, "granite-orbit-lantern-38").unwrap();
    let b = backup::open(&text, "granite-orbit-lantern-38").unwrap();
    assert!(b.book_is_sealed());
    let report = backup::apply(&b, &items, Mode::Replace, &mut cfg, &d);
    assert!(report.iter().all(|(_, r)| r.is_ok()), "{report:?}");
    assert!(matches!(cfg.book_lock, BookLock::Locked) && cfg.bookmarks.is_empty());
    cfg.save_atomic(&f).unwrap();
    assert!(!all_text(&d).contains("zqxsite"), "restore undid the master password");
    let locked = AppConfig::load_or_default(&f).unwrap();
    assert!(backup::export(&locked, &d, &[Item::AddressBook], "granite-orbit-lantern-38").is_ok());
    let _ = std::fs::remove_dir_all(&d);
}

/// Damaged or hostile files give an error within a bounded time, never a panic.
#[test]
fn hostile_vault_files() {
    let (d, f, mut cfg) = locked_profile("hostile");
    let good = String::from_utf8(vault::read(&f).unwrap()).unwrap();
    let start = std::time::Instant::now();
    let mut bad: Vec<String> = vec![
        String::new(),
        "{}".into(),
        "[]".into(),
        "{".repeat(100_000),
        good.replace("tcp-address-book-v1", "tcp-address-book-v9"),
        good[..good.len() / 2].to_string(),
    ];
    // Every short field once: odd length, not hex, empty.
    let v: serde_json::Value = serde_json::from_str(&good).unwrap();
    // Key derivation settings other than the ones written here (a huge memory size
    // would stall or exhaust the computer before the password is even tried).
    assert_eq!(v["password"]["kdf"], serde_json::json!({"name": "argon2id", "memory_kib": 65536, "passes": 3, "lanes": 1}));
    for (field, val) in [
        ("memory_kib", serde_json::json!(4_294_967_295u32)),
        ("memory_kib", serde_json::json!(8)),
        ("memory_kib", serde_json::json!(0)),
        ("passes", serde_json::json!(0)),
        ("passes", serde_json::json!(1_000_000)),
        ("lanes", serde_json::json!(255)),
        ("name", serde_json::json!("pbkdf2-hmac-sha256")),
        ("name", serde_json::json!("argon2i")),
    ] {
        let mut c = v.clone();
        c["password"]["kdf"][field] = val;
        bad.push(c.to_string());
    }
    // No way in at all: neither a password nor a key.
    for drop in ["kdf", "salt", "wrap"] {
        let mut c = v.clone();
        c["password"].as_object_mut().unwrap().remove(drop);
        bad.push(c.to_string());
    }
    let mut c = v.clone();
    c["password"] = serde_json::Value::Null;
    bad.push(c.to_string());
    let mut c = v.clone();
    c.as_object_mut().unwrap().remove("password");
    bad.push(c.to_string());
    for ptr in ["/password/salt", "/key_salt"] {
        for val in ["", "zz", "abc", &"00".repeat(5000)] {
            let mut c = v.clone();
            *c.pointer_mut(ptr).unwrap() = val.into();
            bad.push(c.to_string());
        }
    }
    for part in ["/password/wrap", "/data"] {
        for field in ["nonce", "ciphertext"] {
            for val in ["", "zz", "00"] {
                let mut c = v.clone();
                *c.pointer_mut(&format!("{part}/{field}")).unwrap() = val.into();
                bad.push(c.to_string());
            }
        }
    }
    // Key names that the program would never write.
    {
        let BookLock::Open(ov) = &mut cfg.book_lock else { panic!() };
        ov.add_key(b"cred-1", &[1; 32], "Key").unwrap();
        cfg.save_atomic(&f).unwrap();
        let with_key: serde_json::Value = serde_json::from_slice(&vault::read(&f).unwrap()).unwrap();
        for val in ["a\u{7}b".to_string(), "x".repeat(vault::MAX_KEY_NAME + 1), "y".repeat(1_000_000)] {
            let mut c = with_key.clone();
            c["keys"][0]["name"] = val.into();
            bad.push(c.to_string());
        }
    }
    for (i, b) in bad.iter().enumerate() {
        // `key_salt` is not needed for the password, but is checked all the same.
        assert!(vault::open_with_password(b.as_bytes(), "correct horse battery staple").is_err(), "case {i} accepted");
        let _ = vault::key_request(b.as_bytes());
        let _ = vault::key_list(b.as_bytes());
        let _ = vault::open_with_key(b.as_bytes(), b"x", &[0; 32]);
    }
    assert!(start.elapsed() < std::time::Duration::from_secs(60));
    // One flipped bit anywhere in the sealed contents is noticed.
    let mut c = v.clone();
    let ct = c["data"]["ciphertext"].as_str().unwrap().to_string();
    let flipped = if ct.starts_with('0') { "1" } else { "0" };
    c["data"]["ciphertext"] = format!("{flipped}{}", &ct[1..]).into();
    assert!(matches!(vault::open_with_password(c.to_string().as_bytes(), "correct horse battery staple"), Err(VaultError::Damaged(_))));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn icons_are_encrypted_converted_and_swept() {
    let d = tmp("icons");
    let hosts = ["a.example".to_string(), "b.example".to_string()];
    let png = b"\x89PNG\r\n\x1a\n-pixels";
    // Files of an earlier version: plain PNG under a guessable name, one of them orphaned.
    for h in ["a.example", "b.example", "deleted.example"] {
        std::fs::write(d.join(favicon::icon_file_name(h)), png).unwrap();
    }
    std::fs::write(d.join("notes.txt"), "not ours").unwrap();
    let old = IconStore::new(&d, &IconStore::new_key()).unwrap();
    old.convert_plain(&hosts);
    old.sweep(&hosts);
    let names = || {
        let mut n: Vec<String> =
            std::fs::read_dir(&d).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        n.sort();
        n
    };
    assert_eq!(names().len(), 3, "{:?}", names());
    assert!(names().iter().all(|n| !n.ends_with(".png")) && names().contains(&"notes.txt".to_string()));
    assert!(!all_text(&d).contains("PNG"));
    assert_eq!(old.load("a.example").unwrap(), png);

    // New key (master password switched on or off): names and contents change.
    let before = names();
    let new = IconStore::new(&d, &IconStore::new_key()).unwrap();
    old.move_to(&new, &hosts);
    assert_eq!(new.load("b.example").unwrap(), png);
    assert!(old.load("b.example").is_none());
    assert_eq!(names().iter().filter(|n| before.contains(n)).count(), 1, "only notes.txt keeps its name");

    // A file swapped for another site's is refused; a removed one is gone.
    std::fs::copy(new.path_of("b.example"), new.path_of("a.example")).unwrap();
    assert!(new.load("a.example").is_none());
    new.remove("b.example");
    assert!(new.load("b.example").is_none() && !new.path_of("b.example").exists());
    assert!(IconStore::new(&d, "").is_none() && IconStore::new(&d, "zz").is_none());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn icon_links_stay_on_the_site() {
    let page = r#"<link rel="icon" href="https://tracker.example/p.png?id=1">
        <link rel="icon" href="//cdn.evil.example/i.png">
        <link rel="icon" href="https://evil.example\@site.example/i.png">
        <link rel="icon" href="https://site.example@evil.example/i.png">
        <link rel="icon" href="https://notsite.example/i.png">
        <link rel="icon" href="http://site.example/plain.png">
        <link rel="icon" href="https://static.site.example/ok.png">
        <link rel="icon" href="/ok2.png">"#;
    assert_eq!(
        favicon::icon_links(page, "https://www.site.example"),
        ["https://static.site.example/ok.png", "https://www.site.example/ok2.png"]
    );
}

#[test]
fn onion_location_needs_a_valid_address() {
    let good = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion";
    let bad = good.replace("duckduckgogg", "duckduckgoxx");
    assert_eq!(favicon::onion_location(&format!("https://{good}/?session=1")).as_deref(), Some(&*format!("https://{good}")));
    assert_eq!(favicon::onion_location(&format!("http://www.{good}")).as_deref(), Some(&*format!("http://www.{good}")));
    for v in [
        format!("https://{bad}/"),
        good.to_string(),
        format!("ftp://{good}/"),
        format!("https://{good}@evil.example/"),
        format!("https://evil.example\\@{good}/"),
        "https://site.example/".to_string(),
        String::new(),
    ] {
        assert_eq!(favicon::onion_location(&v), None, "{v}");
    }
    let html = format!(r#"<html><META content="http://{good}/x" http-equiv="Onion-Location"></html>"#);
    assert_eq!(favicon::onion_meta(&html).as_deref(), Some(&*format!("http://{good}")));
    assert_eq!(favicon::onion_meta("<meta http-equiv='onion-location'"), None);
    assert_eq!(favicon::known_onion("https://DuckDuckGo.com/search?q=1").as_deref(), Some(&*format!("https://{good}")));
    assert_eq!(favicon::known_onion("www.torproject.org").as_deref(), Some("http://2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion"));
    assert_eq!(favicon::known_onion("https://duckduckgo.com.evil.example"), None);
    assert_eq!(favicon::known_onion(""), None);
}

#[test]
fn icons_are_not_downloaded_unless_asked() {
    assert!(!AppConfig::default().bookmark_icons_auto);
}

/// The idle lock time is one of the offered choices (an edited file falls back to 10).
#[test]
fn lock_time_is_one_of_the_choices() {
    let mut cfg = AppConfig::default();
    assert_eq!(cfg.book_lock_minutes, 10);
    for &m in tcp_core::config::BOOK_LOCK_MINUTES {
        cfg.book_lock_minutes = m;
        cfg.sanitize();
        assert_eq!(cfg.book_lock_minutes, m);
    }
    for m in [0, 2, 7, 61, u32::MAX] {
        cfg.book_lock_minutes = m;
        cfg.sanitize();
        assert_eq!(cfg.book_lock_minutes, 10, "{m}");
    }
}

/// A copy that cannot be changed still holds the address book: it is reported.
#[cfg(windows)]
#[test]
fn copies_that_cannot_be_cleaned_are_reported() {
    use std::os::windows::fs::OpenOptionsExt;
    let d = tmp("copies_held");
    let f = d.join("settings.toml");
    let mut cfg = AppConfig::default();
    cfg.bookmarks.push(site("zqxsite"));
    cfg.save_atomic(&f).unwrap();
    let copy = d.join("secrets.dat.123.bak");
    std::fs::copy(secrets::secrets_path(&f), &copy).unwrap();
    let held = std::fs::OpenOptions::new().read(true).share_mode(1).open(&copy).unwrap();
    cfg.book_lock = BookLock::Open(Box::new(vault::OpenVault::create("correct horse battery staple").unwrap()));
    cfg.save_atomic(&f).unwrap();
    assert_eq!(cfg.book_copies_left, ["secrets.dat.123.bak"]);
    drop(held);
    assert!(secrets::strip_address_book_copies(&f).is_empty());
    let _ = std::fs::remove_dir_all(&d);
}

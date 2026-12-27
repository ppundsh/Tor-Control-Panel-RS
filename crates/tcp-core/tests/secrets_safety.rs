//! Data-loss and downgrade regressions of the protected files beside `settings.toml`.
//! In a test binary of its own because it registers a secrets codec (as Windows does).
use tcp_core::bridges::BridgeCache;
use tcp_core::config::*;
use tcp_core::secrets::{self, SecretCodec};

const BRIDGE: &str = "obfs4 192.0.2.1:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA cert=x iat-mode=0";

fn xor(d: &[u8]) -> Result<Vec<u8>, String> {
    Ok(d.iter().map(|b| b ^ 0x5a).collect())
}
fn tmp(tag: &str) -> std::path::PathBuf {
    secrets::set_codec(SecretCodec { protect: xor, unprotect: xor });
    let d = std::env::temp_dir().join(format!("tcp_safety_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}
fn sample() -> AppConfig {
    let mut cfg = AppConfig::default();
    cfg.network.bridges = vec![BRIDGE.into()];
    cfg.bookmarks.push(Bookmark { name: "private".into(), address: "secret.example".into(), ..Default::default() });
    cfg
}

/// A virus scanner or a sync program holding `secrets.dat` at start-up used to look like
/// a missing file, and the next save then deleted the real one.
#[cfg(windows)]
#[test]
fn locked_secrets_file_survives() {
    use std::os::windows::fs::OpenOptionsExt;
    let d = tmp("locked");
    let f = d.join("settings.toml");
    sample().save_atomic(&f).unwrap();
    let path = secrets::secrets_path(&f);
    let before = std::fs::read(&path).unwrap();

    let hold = std::fs::OpenOptions::new().read(true).share_mode(0).open(&path).unwrap();
    let mut cfg = AppConfig::load_or_default(&f).unwrap();
    assert!(matches!(cfg.secrets_status, secrets::SecretsStatus::ReadFailed { .. }), "{:?}", cfg.secrets_status);
    // Saving while it is still held, and after it was released.
    cfg.save_atomic(&f).unwrap();
    drop(hold);
    cfg.save_atomic(&f).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), before, "secrets.dat was changed or deleted");

    let after = AppConfig::load_or_default(&f).unwrap();
    assert_eq!(after.secrets_status, secrets::SecretsStatus::Ok);
    assert_eq!((after.bookmarks.len(), after.network.bridges.len()), (1, 1));
    let _ = std::fs::remove_dir_all(&d);
}

/// A lock that ends within a moment does not disturb start-up at all.
#[cfg(windows)]
#[test]
fn short_lock_is_waited_out() {
    use std::os::windows::fs::OpenOptionsExt;
    let d = tmp("short");
    let f = d.join("settings.toml");
    sample().save_atomic(&f).unwrap();
    let hold = std::fs::OpenOptions::new().read(true).share_mode(0).open(secrets::secrets_path(&f)).unwrap();
    let t = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(150));
        drop(hold);
    });
    let cfg = AppConfig::load_or_default(&f).unwrap();
    t.join().unwrap();
    assert_eq!(cfg.secrets_status, secrets::SecretsStatus::Ok);
    assert_eq!(cfg.bookmarks.len(), 1);
    let _ = std::fs::remove_dir_all(&d);
}

/// `settings.toml` that could not be read must not be replaced by the defaults.
#[cfg(windows)]
#[test]
fn locked_settings_file_is_not_overwritten() {
    use std::os::windows::fs::OpenOptionsExt;
    let d = tmp("settings_locked");
    let f = d.join("settings.toml");
    let mut cfg = sample();
    cfg.network.socks_port = 19050;
    cfg.save_atomic(&f).unwrap();
    let before = std::fs::read(&f).unwrap();
    let hold = std::fs::OpenOptions::new().read(true).share_mode(0).open(&f).unwrap();
    let (mut cfg, broken) = AppConfig::load_resilient(&f);
    assert!(broken.is_some());
    drop(hold);
    cfg.save_atomic(&f).unwrap();
    assert_eq!(std::fs::read(f.with_extension("toml.broken")).unwrap(), before, "the original settings were lost");
    let _ = std::fs::remove_dir_all(&d);
}

/// Two decryption failures in a row keep both files.
#[test]
fn unreadable_files_do_not_replace_each_other() {
    let d = tmp("twice");
    let f = d.join("settings.toml");
    let mut kept = Vec::new();
    for body in ["first", "second"] {
        std::fs::write(secrets::secrets_path(&f), body).unwrap();
        let cfg = AppConfig::load_or_default(&f).unwrap();
        match cfg.secrets_status {
            secrets::SecretsStatus::Unreadable { kept: k, .. } => kept.push(k),
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(std::fs::read_to_string(&kept[0]).unwrap(), "first");
    assert_eq!(std::fs::read_to_string(&kept[1]).unwrap(), "second");
    let _ = std::fs::remove_dir_all(&d);
}

/// Cache files get the same downgrade protection as `secrets.dat`.
#[test]
fn plain_blob_is_refused_with_a_codec() {
    let d = tmp("blob");
    assert!(secrets::unprotect_blob(b"TCPS0\n{}").is_err());
    assert_eq!(secrets::unprotect_blob(&secrets::protect_blob(b"x").unwrap()).unwrap(), b"x");
    let _ = std::fs::remove_dir_all(&d);
}

/// The spare bridge queue holds private bridge addresses, so it is not stored as text.
#[test]
fn bridge_cache_is_not_plain_text() {
    let d = tmp("bridges");
    let path = d.join("bridge_cache.toml");
    let mut c = BridgeCache::default();
    c.enqueue([BRIDGE.to_string()], 0, 10, &Default::default());
    c.record_health("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", true);
    c.save_atomic(&path).unwrap();
    let raw = String::from_utf8_lossy(&std::fs::read(&path).unwrap()).into_owned();
    assert!(!raw.contains("192.0.2.1") && !raw.contains("AAAAAAAA"), "bridge visible in the file");
    let back = BridgeCache::load(&path);
    assert_eq!(back.len(), 1);

    // A text file (planted, or left by an earlier version) is not used.
    std::fs::write(&path, toml::to_string_pretty(&c).unwrap()).unwrap();
    assert!(BridgeCache::load(&path).is_empty());
    let _ = std::fs::remove_dir_all(&d);
}

/// A file held open by another program: it can be read but not renamed or replaced.
#[cfg(windows)]
fn hold(path: &std::path::Path) -> std::fs::File {
    use std::os::windows::fs::OpenOptionsExt;
    std::fs::OpenOptions::new().read(true).share_mode(1).open(path).unwrap()
}

/// `secrets.dat` that cannot be decrypted nor renamed is still kept before a save.
#[cfg(windows)]
#[test]
fn an_unreadable_file_in_use_is_kept() {
    let d = tmp("held");
    let settings = d.join("settings.toml");
    let path = secrets::secrets_path(&settings);
    std::fs::write(&path, b"damaged").unwrap();
    let held = hold(&path);
    let mut cfg = AppConfig::default();
    cfg.secrets_status = secrets::load_into(&mut cfg, &settings);
    drop(held);
    let secrets::SecretsStatus::Unreadable { kept, .. } = &cfg.secrets_status else { panic!("{:?}", cfg.secrets_status) };
    assert_eq!(std::fs::read(kept).unwrap(), b"damaged");
    let _ = std::fs::remove_dir_all(&d);
}

/// Damaged templates and bridge queues are reported and kept, not just replaced.
#[test]
fn damaged_stores_are_reported_and_kept() {
    use tcp_core::config::FilterTemplateStore;
    let d = tmp("damaged");
    let (t, q) = (d.join("templates.toml"), d.join("bridge_cache.toml"));
    assert_eq!(FilterTemplateStore::load_resilient(&t).1, None);
    assert_eq!(BridgeCache::load_resilient(&q).1, None);
    std::fs::write(&t, "templates = [ broken").unwrap();
    std::fs::write(&q, "damaged").unwrap();
    let (mut store, why) = FilterTemplateStore::load_resilient(&t);
    assert!(why.is_some());
    store.save_atomic(&t).unwrap();
    let (mut queue, why) = BridgeCache::load_resilient(&q);
    assert!(why.is_some());
    queue.save_atomic(&q).unwrap();
    assert_eq!(std::fs::read(secrets::broken_path(&t)).unwrap(), b"templates = [ broken");
    assert_eq!(std::fs::read(secrets::broken_path(&q)).unwrap(), b"damaged");
    // The new files are fine again.
    assert_eq!(FilterTemplateStore::load_resilient(&t).1, None);
    assert_eq!(BridgeCache::load_resilient(&q).1, None);
    let _ = std::fs::remove_dir_all(&d);
}

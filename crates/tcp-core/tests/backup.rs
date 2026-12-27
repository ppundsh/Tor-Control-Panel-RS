//! The single encrypted backup: export the items chosen, import the items chosen.
//! In a test binary of its own because it registers a secrets codec (as Windows does).
use std::io::Write as _;
use std::path::{Path, PathBuf};
use tcp_core::backup::{self, Item, Mode};
use tcp_core::bridges::{BridgeCache, CachedBridge};
use tcp_core::config::*;
use tcp_core::icon_store::IconStore;
use tcp_core::metrics::OnionooDiskCache;
use tcp_core::moat::BuiltinBridgesCache;
use tcp_core::onion_auth::OnionAuthKey;
use tcp_core::profile::*;
use tcp_core::secrets::{self, SecretCodec};
use tcp_core::vault::{self, BookLock, OpenVault};
use zeroize::Zeroizing;

const PW: &str = "granite-orbit-lantern-38";
const BOOK_PW: &str = "cobalt-meadow-whisper-52";
const BRIDGE: &str = "obfs4 192.0.2.1:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA cert=x iat-mode=0";
const SPARE: &str = "obfs4 192.0.2.2:443 BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB cert=y iat-mode=0";
const BUILTIN: &str = "obfs4 192.0.2.3:443 CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC cert=z iat-mode=0";
const AUTH_ID: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid";
const SITE: &str = "zqx.example";
const ICON: &[u8] = b"zqx-icon-picture";
const CONSENSUS: &str = "network-status-version 3 microdesc\nzqx-consensus-body\n";

fn xor(d: &[u8]) -> Result<Vec<u8>, String> {
    Ok(d.iter().map(|b| b ^ 0x5a).collect())
}
fn tmp(tag: &str) -> PathBuf {
    secrets::set_codec(SecretCodec { protect: xor, unprotect: xor });
    let d = std::env::temp_dir().join(format!("tcp_backup_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Onion service key files laid out as tor writes them (address from the public key).
fn write_hs_keys(dir: &Path, seed: u8) -> String {
    let pk = [seed; 32];
    let mut public = b"== ed25519v1-public: type0 ==\0\0\0".to_vec();
    public.extend_from_slice(&pk);
    let mut secret = b"== ed25519v1-secret: type0 ==\0\0\0".to_vec();
    secret.extend_from_slice(&[seed.wrapping_add(1); 64]);
    let mut raw = pk.to_vec();
    raw.extend_from_slice(&[0xAB, 0xCD, 3]);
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
    let host = format!("{out}.onion");
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join("hs_ed25519_secret_key"), secret).unwrap();
    std::fs::write(dir.join("hs_ed25519_public_key"), public).unwrap();
    std::fs::write(dir.join("hostname"), format!("{host}\n")).unwrap();
    host
}

fn service(name: &str) -> HiddenServiceEntry {
    HiddenServiceEntry { name: name.into(), ports: vec!["80 127.0.0.1:8080".into()], ..Default::default() }
}

fn now() -> u64 {
    tcp_core::clock::unix_now_u64()
}

/// A profile folder with something in every item.
fn full_profile(d: &Path) -> AppConfig {
    let tor = d.join(TOR_DATA_DIR);
    let mut cfg = AppConfig::default();
    cfg.network.socks_port = 19050;
    cfg.network.bridges = vec![BRIDGE.into()];
    cfg.network.proxy_username = "proxyuser".into();
    cfg.network.proxy_password = Zeroizing::new("proxysecret".into());
    cfg.network.control_password_fixed = true;
    cfg.network.control_password = Zeroizing::new("ctrlsecret".into());
    cfg.bookmarks.push(Bookmark { name: "zqxsite".into(), address: format!("https://{SITE}"), ..Default::default() });
    cfg.onion_auth_keys.push(OnionAuthKey { onion_id: AUTH_ID.into(), key: "A".repeat(52), nickname: "tp".into() });
    cfg.hidden_services.services.push(service("web"));
    write_hs_keys(&tor.join("hidden_services/web"), 7);
    let keys = tor.join("keys");
    std::fs::create_dir_all(&keys).unwrap();
    std::fs::write(keys.join("secret_id_key"), b"relay-rsa-secret").unwrap();
    std::fs::write(keys.join("ed25519_master_id_secret_key"), b"relay-ed-secret").unwrap();
    std::fs::write(keys.join("fam.secret_family_key"), b"family-secret").unwrap();
    std::fs::write(keys.join("fam.public_family_id"), b"family-public-id\n").unwrap();
    let tpl = FilterTemplate { name: "zqx-template".into(), exclude_nodes: vec!["{ru}".into()], ..Default::default() };
    FilterTemplateStore::from(vec![tpl]).save_atomic(&d.join(FILTER_TEMPLATES_FILE)).unwrap();
    let spare = CachedBridge { line: SPARE.into(), added_unix: 1, failures: 0 };
    BridgeCache { entries: vec![spare], ..Default::default() }.save_atomic(&d.join(BRIDGE_CACHE_FILE)).unwrap();
    let mut builtin = BuiltinBridgesCache { fetched_unix: 5, route: "tor".into(), ..Default::default() };
    builtin.bridges.insert("obfs4".into(), vec![BUILTIN.into()]);
    builtin.save_atomic(&d.join(BUILTIN_BRIDGES_FILE)).unwrap();
    let onionoo = OnionooDiskCache { full_unix: now() - 100, full_last_modified: "zqx-modified".into(), ..Default::default() };
    onionoo.save(&d.join(ONIONOO_CACHE_FILE)).unwrap();
    std::fs::write(tor.join("cached-microdesc-consensus"), CONSENSUS).unwrap();
    std::fs::write(tor.join("cached-certs"), "dir-key-certificate-version 3\n").unwrap();
    std::fs::write(tor.join("cached-microdescs"), "onion-key\nzqx-microdesc\n").unwrap();
    cfg.icon_key = Zeroizing::new(IconStore::new_key());
    IconStore::new(&d.join(FAVICON_DIR), &cfg.icon_key).unwrap().save(SITE, ICON).unwrap();
    cfg
}

fn icon(d: &Path, key: &str) -> Option<Vec<u8>> {
    IconStore::new(&d.join(FAVICON_DIR), key)?.load(SITE)
}

fn all_ok(report: &[(Item, Result<(), String>)]) -> bool {
    report.iter().all(|(_, r)| r.is_ok())
}

#[test]
fn everything_round_trips_encrypted() {
    let d = tmp("all");
    let cfg = full_profile(&d);
    let items = backup::available(&cfg, &d);
    for i in [
        Item::Settings,
        Item::FilterTemplates,
        Item::Bridges,
        Item::Proxy,
        Item::ControlPassword,
        Item::ClientAuth,
        Item::OnionService("web".into()),
        Item::RelayKeys,
        Item::FamilyKeys,
        Item::AddressBook,
        Item::BridgeQueue,
        Item::BuiltinBridges,
        Item::NodeDetails,
        Item::Consensus,
    ] {
        assert!(items.contains(&i), "{i:?} not offered");
    }

    let text = backup::export(&cfg, &d, &items, PW).unwrap();
    for leak in [
        "proxysecret",
        "ctrlsecret",
        "zqxsite",
        "192.0.2",
        AUTH_ID,
        "relay-rsa",
        "family-secret",
        "19050",
        "zqx-template",
        "zqx-modified",
        "zqx-consensus",
        "zqx-microdesc",
    ] {
        assert!(!text.contains(leak), "{leak} readable in the backup");
    }
    assert!(backup::open(&text, "wrong pass").is_err());
    let b = backup::open(&text, PW).unwrap();
    assert_eq!(b.items(), items);
    assert!(!b.book_is_sealed());

    // Into an empty profile on another computer.
    let d2 = tmp("all_dst");
    let tor2 = d2.join(TOR_DATA_DIR);
    let mut dst = AppConfig::default();
    let report = backup::apply(&b, &items, Mode::Replace, &mut dst, &d2);
    assert!(all_ok(&report), "{report:?}");
    assert_eq!(dst.network.socks_port, 19050);
    assert_eq!(dst.network.bridges, vec![BRIDGE.to_string()]);
    assert_eq!(dst.network.proxy_password.as_str(), "proxysecret");
    assert_eq!(dst.network.control_password.as_str(), "ctrlsecret");
    assert!(dst.network.control_password_fixed);
    assert_eq!(dst.bookmarks.len(), 1);
    assert_eq!(dst.onion_auth_keys.len(), 1);
    assert_eq!(icon(&d2, &dst.icon_key).as_deref(), Some(ICON), "icons come with their key");
    assert!(tor2.join("hidden_services/web/hs_ed25519_secret_key").exists());
    assert_eq!(std::fs::read(tor2.join("keys/secret_id_key")).unwrap(), b"relay-rsa-secret");
    assert_eq!(std::fs::read(tor2.join("keys/fam.secret_family_key")).unwrap(), b"family-secret");
    assert_eq!(std::fs::read(tor2.join("keys/fam.public_family_id")).unwrap(), b"family-public-id\n");
    let tpl = FilterTemplateStore::load_or_default(&d2.join(FILTER_TEMPLATES_FILE));
    assert_eq!(tpl.templates[0].name, "zqx-template");
    assert_eq!(BridgeCache::load(&d2.join(BRIDGE_CACHE_FILE)).entries[0].line, SPARE);
    assert_eq!(BuiltinBridgesCache::load(&d2.join(BUILTIN_BRIDGES_FILE)).get("obfs4"), [BUILTIN.to_string()]);
    assert_eq!(OnionooDiskCache::load(&d2.join(ONIONOO_CACHE_FILE), now()).full_last_modified, "zqx-modified");
    assert_eq!(std::fs::read_to_string(tor2.join("cached-microdesc-consensus")).unwrap(), CONSENSUS);
    assert!(tor2.join("cached-certs").exists() && tor2.join("cached-microdescs").exists());
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::remove_dir_all(&d2);
}

#[test]
fn only_the_chosen_items() {
    let d = tmp("chosen");
    let cfg = full_profile(&d);
    let text = backup::export(&cfg, &d, &[Item::Bridges, Item::AddressBook], PW).unwrap();
    let b = backup::open(&text, PW).unwrap();
    assert_eq!(b.items(), vec![Item::Bridges, Item::AddressBook]);

    // Import only the address book out of the two.
    let d2 = tmp("chosen_dst");
    let mut dst = AppConfig::default();
    dst.network.proxy_username = "keep me".into();
    let report = backup::apply(&b, &[Item::AddressBook], Mode::Merge, &mut dst, &d2);
    assert!(all_ok(&report), "{report:?}");
    assert_eq!(dst.bookmarks.len(), 1);
    assert!(dst.network.bridges.is_empty(), "bridges were not chosen");
    assert_eq!(dst.network.proxy_username, "keep me");
    // An item that is not in the file is reported, not invented.
    let report = backup::apply(&b, &[Item::Proxy], Mode::Merge, &mut dst, &d2);
    assert!(report[0].1.is_err());
    assert!(backup::export(&cfg, &d, &[], PW).is_err(), "nothing chosen");
    for weak in ["password123", "Summer2024!", "short"] {
        assert!(backup::export(&cfg, &d, &[Item::Bridges], weak).is_err(), "weak password {weak}");
    }
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::remove_dir_all(&d2);
}

fn local_book(dst: &mut AppConfig, d: &Path) {
    dst.bookmarks.push(Bookmark { name: "mine".into(), address: "https://mine.example".into(), ..Default::default() });
    dst.bookmarks.push(Bookmark { name: "renamed".into(), address: format!("https://{SITE}/"), ..Default::default() });
    dst.onion_auth_keys.push(OnionAuthKey { onion_id: AUTH_ID.into(), key: "B".repeat(52), nickname: "local".into() });
    dst.icon_key = Zeroizing::new(IconStore::new_key());
    IconStore::new(&d.join(FAVICON_DIR), &dst.icon_key).unwrap().save("mine.example", b"mine-icon").unwrap();
}

#[test]
fn merge_keeps_what_is_here() {
    let d = tmp("merge");
    let cfg = full_profile(&d);
    let text = backup::export(&cfg, &d, &[Item::AddressBook, Item::ClientAuth], PW).unwrap();
    let b = backup::open(&text, PW).unwrap();
    let d2 = tmp("merge_dst");
    let mut dst = AppConfig::default();
    local_book(&mut dst, &d2);
    let report = backup::apply(&b, &[Item::AddressBook, Item::ClientAuth], Mode::Merge, &mut dst, &d2);
    assert!(all_ok(&report), "{report:?}");
    let names: Vec<&str> = dst.bookmarks.iter().map(|b| b.name.as_str()).collect();
    assert_eq!(names, ["mine", "renamed"], "existing addresses are kept, not doubled");
    assert_eq!(dst.onion_auth_keys.len(), 1);
    assert_eq!(dst.onion_auth_keys[0].nickname, "local");
    // The local icon key stays; the backup's icon is moved under it.
    assert_eq!(icon(&d2, &dst.icon_key).as_deref(), Some(ICON));
    let mine = IconStore::new(&d2.join(FAVICON_DIR), &dst.icon_key).unwrap().load("mine.example");
    assert_eq!(mine.as_deref(), Some(&b"mine-icon"[..]));
    let dirs: Vec<String> =
        std::fs::read_dir(&d2).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    assert_eq!(dirs, [FAVICON_DIR], "no working folder left behind");
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::remove_dir_all(&d2);
}

#[test]
fn replace_makes_it_like_the_backup() {
    let d = tmp("repl");
    let cfg = full_profile(&d);
    let text = backup::export(&cfg, &d, &[Item::AddressBook, Item::ClientAuth], PW).unwrap();
    let b = backup::open(&text, PW).unwrap();
    let d2 = tmp("repl_dst");
    let mut dst = AppConfig::default();
    local_book(&mut dst, &d2);
    let report = backup::apply(&b, &[Item::AddressBook, Item::ClientAuth], Mode::Replace, &mut dst, &d2);
    assert!(all_ok(&report), "{report:?}");
    let names: Vec<&str> = dst.bookmarks.iter().map(|b| b.name.as_str()).collect();
    assert_eq!(names, ["zqxsite"]);
    assert_eq!(dst.onion_auth_keys.len(), 1);
    assert_eq!(dst.onion_auth_keys[0].key, "A".repeat(52));
    assert_eq!(icon(&d2, &dst.icon_key).as_deref(), Some(ICON));
    let files = walk(&d2.join(FAVICON_DIR));
    assert_eq!(files.len(), 1, "icons of the replaced book are gone: {files:?}");
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::remove_dir_all(&d2);
}

/// Settings from a backup keep this computer's program paths and its secrets.
#[test]
fn settings_keep_local_things() {
    let d = tmp("local");
    let mut evil = full_profile(&d);
    evil.tor_browser_path = r"\\attacker.example\share\firefox.exe".into();
    evil.network.moat_meek_reflector = "https://attacker.example/".into();
    let text = backup::export(&evil, &d, &[Item::Settings], PW).unwrap();
    let b = backup::open(&text, PW).unwrap();
    let mut local = AppConfig::default();
    local.network.bridges = vec![BRIDGE.into()];
    local.bookmarks.push(Bookmark { name: "mine".into(), address: "https://mine.example".into(), ..Default::default() });
    local.icon_key = Zeroizing::new("ab".repeat(32));
    backup::apply(&b, &[Item::Settings], Mode::Replace, &mut local, &d);
    assert_eq!(local.network.socks_port, 19050, "settings applied");
    assert_eq!(local.tor_browser_path, AppConfig::default().tor_browser_path);
    assert_eq!(local.network.moat_meek_reflector, AppConfig::default().network.moat_meek_reflector);
    assert_eq!(local.network.bridges.len(), 1, "local secrets kept");
    assert_eq!(local.bookmarks.len(), 1);
    assert_eq!(local.icon_key.as_str(), "ab".repeat(32));
    let _ = std::fs::remove_dir_all(&d);
}

/// An address book with a master password goes into the backup as it is on disk and
/// needs the same master password after it is restored.
#[test]
fn locked_book_travels_with_its_master_password() {
    let d = tmp("vault");
    let mut cfg = full_profile(&d);
    cfg.book_lock = BookLock::Open(Box::new(OpenVault::create(BOOK_PW).unwrap()));
    cfg.save_atomic(&d.join(SETTINGS_FILE)).unwrap();
    cfg.lock_book();
    assert!(matches!(cfg.book_lock, BookLock::Locked) && cfg.bookmarks.is_empty());
    assert!(backup::available(&cfg, &d).contains(&Item::AddressBook));
    let text = backup::export(&cfg, &d, &[Item::AddressBook], PW).unwrap();
    let b = backup::open(&text, PW).unwrap();
    assert!(b.book_is_sealed());

    let d2 = tmp("vault_dst");
    let mut dst = AppConfig::default();
    local_book(&mut dst, &d2);
    // Its entries cannot be read here, so they cannot be merged.
    let report = backup::apply(&b, &[Item::AddressBook], Mode::Merge, &mut dst, &d2);
    assert!(report[0].1.is_err() && dst.bookmarks.len() == 2);
    let report = backup::apply(&b, &[Item::AddressBook], Mode::Replace, &mut dst, &d2);
    assert!(all_ok(&report), "{report:?}");
    assert!(matches!(dst.book_lock, BookLock::Locked));
    assert!(dst.bookmarks.is_empty() && dst.icon_key.is_empty());
    dst.save_atomic(&d2.join(SETTINGS_FILE)).unwrap();
    let reloaded = AppConfig::load_or_default(&d2.join(SETTINGS_FILE)).unwrap();
    assert!(matches!(reloaded.book_lock, BookLock::Locked));
    let data = vault::read(&d2.join(SETTINGS_FILE)).unwrap();
    assert!(vault::open_with_password(&data, "wrong pass 1").is_err());
    let (_, contents) = vault::open_with_password(&data, BOOK_PW).unwrap();
    assert_eq!(contents.bookmarks[0].name, "zqxsite");
    assert_eq!(icon(&d2, &contents.icon_key).as_deref(), Some(ICON));
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::remove_dir_all(&d2);
}

#[test]
fn a_locked_book_here_takes_nothing() {
    let d = tmp("here_locked");
    let cfg = full_profile(&d);
    let text = backup::export(&cfg, &d, &[Item::AddressBook], PW).unwrap();
    let b = backup::open(&text, PW).unwrap();
    let mut dst = AppConfig { book_lock: BookLock::Locked, ..Default::default() };
    for mode in [Mode::Merge, Mode::Replace] {
        let report = backup::apply(&b, &[Item::AddressBook], mode, &mut dst, &d);
        assert!(report[0].1.is_err() && dst.bookmarks.is_empty());
    }
    // Opened, it takes the entries and keeps its master password.
    dst.book_lock = BookLock::Open(Box::new(OpenVault::create(BOOK_PW).unwrap()));
    let report = backup::apply(&b, &[Item::AddressBook], Mode::Replace, &mut dst, &d);
    assert!(report[0].1.is_ok() && dst.bookmarks.len() == 1);
    assert!(matches!(dst.book_lock, BookLock::Open(_)));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn old_node_data_is_not_offered() {
    let d = tmp("stale");
    let cfg = full_profile(&d);
    let path = d.join(TOR_DATA_DIR).join("cached-microdesc-consensus");
    let f = std::fs::File::options().write(true).open(path).unwrap();
    f.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(25 * 3600)).unwrap();
    drop(f);
    assert!(!backup::available(&cfg, &d).contains(&Item::Consensus));
    assert!(backup::export(&cfg, &d, &[Item::Consensus], PW).is_err());
    let _ = std::fs::remove_dir_all(&d);
}

/// Restoring keys never loses the ones they replace.
#[test]
fn replaced_keys_are_kept() {
    let d = tmp("replace");
    let cfg = full_profile(&d);
    let chosen = [Item::OnionService("web".into()), Item::RelayKeys, Item::FamilyKeys];
    let text = backup::export(&cfg, &d, &chosen, PW).unwrap();
    let b = backup::open(&text, PW).unwrap();
    let d2 = tmp("replace_dst");
    let tor2 = d2.join(TOR_DATA_DIR);
    let other_host = write_hs_keys(&tor2.join("hidden_services/web"), 40);
    std::fs::create_dir_all(tor2.join("keys")).unwrap();
    std::fs::write(tor2.join("keys/secret_id_key"), b"old-relay").unwrap();
    std::fs::write(tor2.join("keys/old.secret_family_key"), b"old-family").unwrap();
    let mut dst = AppConfig::default();
    dst.hidden_services.services.push(service("web"));
    let report = backup::apply(&b, &chosen, Mode::Replace, &mut dst, &d2);
    assert!(all_ok(&report), "{report:?}");
    let kept: Vec<PathBuf> = walk(&d2).into_iter().filter(|p| p.to_string_lossy().contains("replaced-")).collect();
    assert!(kept.iter().any(|p| std::fs::read_to_string(p).is_ok_and(|t| t.trim() == other_host)), "{kept:?}");
    assert!(kept.iter().any(|p| std::fs::read(p).is_ok_and(|t| t == b"old-relay")), "{kept:?}");
    assert!(kept.iter().any(|p| std::fs::read(p).is_ok_and(|t| t == b"old-family")), "{kept:?}");
    assert!(!tor2.join("keys/old.secret_family_key").exists());
    // A service this profile does not have is reported, not created.
    let mut empty = AppConfig::default();
    let report = backup::apply(&b, &[Item::OnionService("web".into())], Mode::Replace, &mut empty, &d2.join("x"));
    assert!(report[0].1.is_err());
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::remove_dir_all(&d2);
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(walk(&p));
        } else {
            out.push(p);
        }
    }
    out
}

/// A payload sealed the way `backup::export` does it (compressed, then encrypted).
fn seal(json: &str) -> String {
    let mut z = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    z.write_all(json.as_bytes()).unwrap();
    secrets::seal_with_password(backup::FORMAT, PW, &z.finish().unwrap()).unwrap()
}

/// A backup from someone else cannot write outside its folders or plant files tor
/// would read as something else.
#[test]
fn hostile_backups() {
    let d = tmp("hostile");
    let tor = d.join(TOR_DATA_DIR);
    // Opening is slow on purpose (key derivation); restoring must not be.
    let mut spent = std::time::Duration::ZERO;
    for text in ["", "{}", "not json", &"[".repeat(100_000), &"x".repeat(4 * 1024 * 1024)] {
        assert!(backup::open(text, PW).is_err());
    }
    // Sealed properly but not compressed: not a backup.
    let raw = secrets::seal_with_password(backup::FORMAT, PW, b"{\"node_details\":\"{}\"}").unwrap();
    assert!(backup::open(&raw, PW).is_err());
    // Hand-made payloads, sealed properly: the password is right, the contents are not.
    let mut cfg = AppConfig::default();
    cfg.hidden_services.services.push(service("web"));
    let cases = [
        r#"{"relay_keys":[{"name":"../../evil.dll","data":"AA=="}]}"#,
        r#"{"relay_keys":[{"name":"..\\evil","data":"AA=="}]}"#,
        r#"{"relay_keys":[{"name":"C:\\evil","data":"AA=="}]}"#,
        r#"{"relay_keys":[{"name":"x.secret_family_key","data":"AA=="}]}"#,
        r#"{"family_keys":[{"name":"../evil.secret_family_key","data":"AA=="}]}"#,
        r#"{"family_keys":[{"name":"secret_id_key","data":"AA=="}]}"#,
        r#"{"onion_services":[{"name":"web","hostname":"x.onion","secret":"AA==","public":"AA=="}]}"#,
        r#"{"consensus":[{"name":"../evil","text":"x"}]}"#,
        r#"{"consensus":[{"name":"torrc","text":"x"}]}"#,
        r#"{"settings_toml":"socks_port = [[["}"#,
        r#"{"address_book":{"bookmarks":[{"name":"x","address":"file://attacker/x.exe"}],"icon_key":"","icons":[]}}"#,
        r#"{"address_book":{"bookmarks":[],"icon_key":"zz","icons":[{"name":"../../evil.icon","data":"AA=="}]}}"#,
        r#"{"address_book":{"vault":"AAAA","icons":[]}}"#,
        r#"{"bridge_queue":{"entries":[{"line":"obfs4 192.0.2.9:443\nControlPort 1","added_unix":0,"failures":0}]}}"#,
        r#"{"builtin_bridges":{"bridges":{"../evil":["obfs4 x"],"obfs4":["not a bridge"]}}}"#,
        r#"{"node_details":"not json"}"#,
        r#"{"filter_templates":{"templates":[{"name":"\u0007bell","exclude_nodes":["\u0000"]}]}}"#,
    ];
    for (i, json) in cases.iter().enumerate() {
        let b = backup::open(&seal(json), PW).unwrap_or_else(|e| panic!("case {i}: {e}"));
        let items = b.items();
        assert!(!items.is_empty(), "case {i}: no items");
        let start = std::time::Instant::now();
        let _ = backup::apply(&b, &items, Mode::Replace, &mut cfg, &d);
        spent += start.elapsed();
    }
    // Not base64: not opened at all.
    assert!(backup::open(&seal(r#"{"relay_keys":[{"name":"secret_id_key","data":"!!"}]}"#), PW).is_err());
    assert!(cfg.bookmarks.is_empty(), "non-web address imported");
    for p in walk(&d) {
        let s = p.to_string_lossy();
        assert!(!s.contains("evil") && !s.contains("torrc"), "{s}");
        assert!(!s.contains("family") && !s.contains("addressbook"), "{s}");
    }
    assert!(!tor.join("hidden_services/web/hs_ed25519_secret_key").exists(), "bad onion keys restored");
    assert!(BridgeCache::load(&d.join(BRIDGE_CACHE_FILE)).entries.is_empty());
    assert!(BuiltinBridgesCache::load(&d.join(BUILTIN_BRIDGES_FILE)).bridges.is_empty());
    let tpl = FilterTemplateStore::load_or_default(&d.join(FILTER_TEMPLATES_FILE));
    assert!(tpl.templates.iter().all(|t| !t.name.contains('\u{7}') && t.exclude_nodes.is_empty()), "{tpl:?}");
    // Key derivation settings other than the ones written here are refused at once.
    let good: serde_json::Value = serde_json::from_str(&seal("{}")).unwrap();
    assert_eq!(good["kdf"], serde_json::json!({"name": "argon2id", "memory_kib": 65536, "passes": 3, "lanes": 1}));
    for (field, val) in [
        ("memory_kib", serde_json::json!(4_294_967_295u32)),
        ("passes", serde_json::json!(1_000_000)),
        ("lanes", serde_json::json!(0)),
        ("name", serde_json::json!("pbkdf2-hmac-sha256")),
    ] {
        let mut c = good.clone();
        c["kdf"][field] = val;
        let start = std::time::Instant::now();
        assert!(backup::open(&c.to_string(), PW).is_err(), "{field}");
        assert!(start.elapsed() < std::time::Duration::from_secs(1), "{field}");
    }
    for salt in ["", "zz", "00", &"00".repeat(5000)] {
        let mut c = good.clone();
        c["salt"] = salt.into();
        assert!(backup::open(&c.to_string(), PW).is_err(), "salt {salt:.10}");
    }
    // Another program's sealed file is not a backup.
    let other = secrets::seal_with_password("tcp-hs-keys-v1", PW, b"{}").unwrap();
    assert!(backup::open(&other, PW).is_err());
    assert!(spent < std::time::Duration::from_secs(20), "{spent:?}");
    let _ = std::fs::remove_dir_all(&d);
}

/// Keys the backup holds but that are not valid are reported, not skipped in silence.
#[test]
fn invalid_client_keys_are_reported() {
    let d = tmp("bad_keys");
    let mut cfg = full_profile(&d);
    let good = cfg.onion_auth_keys.len();
    cfg.onion_auth_keys.push(OnionAuthKey { onion_id: "a".repeat(56), ..Default::default() });
    let text = backup::export(&cfg, &d, &[Item::ClientAuth], PW).unwrap();
    let b = backup::open(&text, PW).unwrap();
    let mut dst = AppConfig::default();
    let report = backup::apply(&b, &[Item::ClientAuth], Mode::Replace, &mut dst, &d);
    assert_eq!(dst.onion_auth_keys.len(), good);
    assert!(report[0].1.as_ref().unwrap_err().starts_with("1 of "), "{report:?}");
}

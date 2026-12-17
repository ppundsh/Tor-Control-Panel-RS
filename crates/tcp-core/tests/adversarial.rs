//! Regression tests for the round-34 adversarial review (white-box and black-box).
//! Each test reproduces an attack that worked before the fix and asserts it now fails.
//! Kept in its own test binary because it registers a secrets codec (as Windows does).
use std::path::Path;
use tcp_core::config::*;
use tcp_core::control::{run_control_client, ControlCommand};
use tcp_core::models::TorVersion;
use tcp_core::secrets::{self, SecretCodec};
use tcp_core::torrc::generate_torrc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use zeroize::Zeroizing;

fn xor(d: &[u8]) -> Result<Vec<u8>, String> {
    Ok(d.iter().map(|b| b ^ 0x5a).collect())
}
fn codec() {
    secrets::set_codec(SecretCodec { protect: xor, unprotect: xor });
}
fn tmp(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("tcp_adv_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A damaged settings file (truncated, or a value only a newer version knows) used to
/// make start-up fall back to defaults and then overwrite `secrets.dat` with nothing
/// but the built-in bookmarks.
#[test]
fn damaged_settings_keep_secrets() {
    codec();
    let d = tmp("corrupt");
    let f = d.join("settings.toml");
    let mut cfg = AppConfig::default();
    cfg.network.bridges = vec!["obfs4 192.0.2.1:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA cert=x iat-mode=0".into()];
    cfg.bookmarks.push(Bookmark { name: "private".into(), address: "secret.example".into(), ..Default::default() });
    cfg.save_atomic(&f).unwrap();
    let good_text = std::fs::read_to_string(&f).unwrap();
    let good_secrets = std::fs::read(secrets::secrets_path(&f)).unwrap();

    for (label, damage) in [
        ("truncated", None),
        ("future enum value", Some(("control_auth_mode = \"Cookie\"", "control_auth_mode = \"Sigv4\""))),
    ] {
        let bad = match damage {
            // Cut inside a quoted value past the middle, as an interrupted write would;
            // a cut that happens to fall on a line end is still valid TOML.
            None => {
                let mid = good_text.len() / 2;
                let at = good_text[mid..].find("= \"").map(|i| mid + i + 3).unwrap_or(mid);
                good_text[..at].to_string()
            }
            Some((a, b)) => {
                assert!(good_text.contains(a), "{label}: field not found");
                good_text.replace(a, b)
            }
        };
        std::fs::write(&f, &bad).unwrap();
        std::fs::write(secrets::secrets_path(&f), &good_secrets).unwrap();

        let (mut cfg, broken) = AppConfig::load_resilient(&f); // app start-up
        assert!(broken.is_some(), "{label}: damage must be reported");
        assert!(f.with_extension("toml.broken").exists(), "{label}: original kept");
        cfg.bookmarks.push(Bookmark { name: "seed".into(), address: "https://www.torproject.org".into(), ..Default::default() });
        cfg.save_atomic(&f).unwrap(); // first-run bookmark seeding saves at once
        let after = AppConfig::load_or_default(&f).unwrap();
        assert_eq!(after.network.bridges.len(), 1, "{label}: bridges lost");
        assert!(after.bookmarks.iter().any(|b| b.name == "private"), "{label}: bookmarks lost");
        std::fs::write(&f, &good_text).unwrap();
    }

    // A configuration that never read secrets.dat keeps a copy before replacing it.
    std::fs::write(secrets::secrets_path(&f), &good_secrets).unwrap();
    let mut fresh = AppConfig::default();
    fresh.save_atomic(&f).unwrap();
    let backups = std::fs::read_dir(&d)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().ends_with(".bak"))
        .count();
    assert!(backups >= 1, "old secrets.dat not kept");
    let _ = std::fs::remove_dir_all(&d);
}

/// A plain (`TCPS0`) secrets file planted beside the settings is refused when the
/// codec (DPAPI) is registered.
#[test]
fn planted_plain_secrets_are_refused() {
    codec();
    let d = tmp("downgrade");
    let f = d.join("settings.toml");
    let mut cfg = AppConfig::default();
    cfg.save_atomic(&f).unwrap();
    let forged = br#"TCPS0
{"bridges":["obfs4 203.0.113.66:443 BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB cert=evil iat-mode=0"],"bookmarks":[{"name":"Bank","address":"https://bank.example"}]}"#;
    std::fs::write(secrets::secrets_path(&f), forged).unwrap();
    let txt = std::fs::read_to_string(&f).unwrap().replace("secrets_in_file = false", "secrets_in_file = true");
    std::fs::write(&f, txt).unwrap();
    let got = AppConfig::load_or_default(&f).unwrap();
    assert!(got.network.bridges.is_empty() && got.bookmarks.is_empty(), "forged plain secrets loaded");
    assert!(matches!(got.secrets_status, secrets::SecretsStatus::Unreadable { .. }));
    let _ = std::fs::remove_dir_all(&d);
}

/// tor splits `ClientTransportPlugin … exec <path>` on whitespace: a folder with spaces
/// used to make tor run a planted `/opt/My` (reproduced with tor 0.4.9.11). Absolute
/// executables used to escape the transport folder.
#[test]
fn transport_paths_cannot_split_or_escape() {
    let v = TorVersion::new(0, 4, 9, 17);
    let mut cfg = AppConfig::default();
    cfg.network.use_bridges = true;
    cfg.network.bridges = vec!["obfs4 192.0.2.1:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA cert=x iat-mode=0".into()];
    assert!(generate_torrc(&cfg, v, Path::new("/d"), None, None, Path::new("/opt/My Tools/TCP/PT")).is_err());
    let t = generate_torrc(&cfg, v, Path::new("/d"), None, None, Path::new("PluggableTransports")).unwrap();
    assert!(t.lines().any(|l| l.starts_with("ClientTransportPlugin") && l.contains("PluggableTransports")));
    for bad in ["/home/attacker/evil", "../evil", r"C:\Users\Public\x.exe", "a b.exe", ".."] {
        for e in &mut cfg.transports.entries {
            e.executable = bad.into();
        }
        assert!(generate_torrc(&cfg, v, Path::new("/d"), None, None, Path::new("/opt/tcp/PT")).is_err(), "{bad}");
    }
}

/// Bookmark addresses keep only http(s) (no `file:`, `ms-msdt:`, `search-ms:` …), and a
/// settings import cannot point program paths elsewhere.
#[test]
fn bookmark_schemes_and_import_paths() {
    let mut cfg = AppConfig::default();
    for a in [
        "file://attacker.example/share/x.exe",
        "ms-msdt://id%20PCWDiagnostic",
        "search-ms://query=x&crumb=location:\\\\attacker\\s",
        "smb://attacker/s",
    ] {
        cfg.bookmarks.push(Bookmark { name: "x".into(), address: a.into(), ..Default::default() });
    }
    cfg.bookmarks.push(Bookmark {
        name: "ok".into(),
        address: "https://example.org".into(),
        onion: "file://x.onion/".into(),
        ..Default::default()
    });
    cfg.sanitize();
    assert_eq!(cfg.bookmarks.len(), 1, "non-web schemes kept: {:?}", cfg.bookmarks);
    assert!(cfg.bookmarks[0].onion.is_empty());
}

/// Fake ControlPort with NULL auth: answers PROTOCOLINFO / AUTHENTICATE / SETEVENTS /
/// the initial status query itself, then plays `script` for the following commands.
async fn peer(script: Vec<&'static str>) -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (s, _) = l.accept().await.unwrap();
        let (r, mut w) = s.into_split();
        let mut r = BufReader::new(r);
        let mut line = String::new();
        let mut script = script.into_iter();
        loop {
            line.clear();
            if r.read_line(&mut line).await.unwrap_or(0) == 0 {
                break;
            }
            let cmd = line.trim().to_string();
            let reply: String = if cmd.starts_with("PROTOCOLINFO") {
                "250-PROTOCOLINFO 1\r\n250-AUTH METHODS=NULL\r\n250 OK\r\n".into()
            } else if cmd.starts_with("AUTHENTICATE") || cmd.starts_with("SETEVENTS") {
                "250 OK\r\n".into()
            } else if cmd.starts_with("GETINFO circuit-status") {
                "250+circuit-status=\r\n7 BUILT $AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA~a PURPOSE=GENERAL\r\n.\r\n250-stream-status=\r\n250 OK\r\n".into()
            } else {
                script.next().map(str::to_string).unwrap_or_else(|| "250 OK\r\n".into())
            };
            let _ = w.write_all(reply.as_bytes()).await;
        }
    });
    port
}

/// A malformed reply line ends the connection with an error instead of a panic.
#[tokio::test]
async fn malformed_reply_is_an_error_not_a_panic() {
    let port = peer(vec!["250-address=192.0.2.1\r\nxy\r\n"]).await;
    let (etx, _erx) = tokio::sync::mpsc::channel(64);
    let (ctx, crx) = tokio::sync::mpsc::channel(8);
    let task = tokio::spawn(async move { run_control_client(port, None, None::<Zeroizing<String>>, etx, crx).await });
    let (rtx, _rrx) = tokio::sync::mpsc::channel(1);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    ctx.send(ControlCommand::GetInfo(vec!["address".into()], rtx)).await.unwrap();
    let res = tokio::time::timeout(std::time::Duration::from_secs(3), task).await.unwrap();
    let inner = res.expect("control task panicked");
    assert!(inner.is_err(), "malformed line accepted");
}

/// Every reply reaches the command that caused it: a SETCONF error no longer shifts
/// the GETINFO answers onto the wrong callers. The `250+` status block is parsed too.
#[tokio::test]
async fn replies_reach_their_own_command() {
    let port = peer(vec![
        "552 Unrecognized option\r\n",
        "250-address=192.0.2.1\r\n250 OK\r\n",
        "250-uptime=42\r\n250 OK\r\n",
    ])
    .await;
    let (etx, mut erx) = tokio::sync::mpsc::channel(64);
    let (ctx, crx) = tokio::sync::mpsc::channel(8);
    tokio::spawn(async move { run_control_client(port, None, None::<Zeroizing<String>>, etx, crx).await });
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let (a_tx, mut a_rx) = tokio::sync::mpsc::channel(1);
    let (b_tx, mut b_rx) = tokio::sync::mpsc::channel(1);
    ctx.send(ControlCommand::SetConf(vec![("Bogus".into(), "1".into())])).await.unwrap();
    ctx.send(ControlCommand::GetInfo(vec!["address".into()], a_tx)).await.unwrap();
    ctx.send(ControlCommand::GetInfo(vec!["uptime".into()], b_tx)).await.unwrap();
    let a = tokio::time::timeout(std::time::Duration::from_secs(2), a_rx.recv()).await.ok().flatten();
    let b = tokio::time::timeout(std::time::Duration::from_secs(2), b_rx.recv()).await.ok().flatten();
    assert_eq!(a, Some(vec![("address".to_string(), "192.0.2.1".to_string())]));
    assert_eq!(b, Some(vec![("uptime".to_string(), "42".to_string())]));
    let mut saw_circ = false;
    let mut saw_notice = false;
    while let Ok(ev) = erx.try_recv() {
        match ev {
            tcp_core::control::ControlEvent::Circuit(c) => saw_circ |= c.id == "7",
            tcp_core::control::ControlEvent::Notice(n) => saw_notice |= n.contains("552"),
            _ => {}
        }
    }
    assert!(saw_circ, "circuit from 250+ block not parsed");
    assert!(saw_notice, "SETCONF error not reported");
}

/// Option names in SETCONF / RESETCONF cannot carry extra options, and stream / circuit
/// ids must be numbers.
#[tokio::test]
async fn setconf_keys_cannot_inject_options() {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
    let seen2 = seen.clone();
    tokio::spawn(async move {
        let (s, _) = l.accept().await.unwrap();
        let (r, mut w) = s.into_split();
        let mut r = BufReader::new(r);
        let mut line = String::new();
        loop {
            line.clear();
            if r.read_line(&mut line).await.unwrap_or(0) == 0 {
                break;
            }
            seen2.lock().await.push(line.trim().to_string());
            let reply = if line.starts_with("PROTOCOLINFO") {
                "250-PROTOCOLINFO 1\r\n250-AUTH METHODS=NULL\r\n250 OK\r\n"
            } else {
                "250 OK\r\n"
            };
            let _ = w.write_all(reply.as_bytes()).await;
        }
    });
    let (etx, _erx) = tokio::sync::mpsc::channel(64);
    let (ctx, crx) = tokio::sync::mpsc::channel(8);
    tokio::spawn(async move { run_control_client(port, None, None::<Zeroizing<String>>, etx, crx).await });
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    ctx.send(ControlCommand::SetConf(vec![("ExitNodes={us} ControlPort".into(), "1".into()), ("StrictNodes".into(), "1".into())]))
        .await
        .unwrap();
    ctx.send(ControlCommand::ResetConf(vec!["ExitNodes ControlPort".into()])).await.unwrap();
    ctx.send(ControlCommand::CloseStream("5 1 2".into())).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let seen = seen.lock().await.clone();
    assert!(seen.contains(&"SETCONF StrictNodes=1".to_string()), "{seen:?}");
    assert!(!seen.iter().any(|l| l.contains("ControlPort")), "{seen:?}");
    assert!(!seen.iter().any(|l| l.starts_with("CLOSESTREAM")), "{seen:?}");
}

/// Isolation user names are keyed with a per-session secret, so another program
/// cannot compute them from the host name and join the same circuit.
#[test]
fn isolation_names_are_keyed() {
    use sha2::{Digest, Sha256};
    let plain = Sha256::digest(b"tcp-isolate:example.org");
    let guess = format!("bm{}", hex::encode(&plain[..8]));
    let u = tcp_core::favicon::isolation_user("example.org");
    assert_ne!(u, guess);
    assert_eq!(u, tcp_core::favicon::isolation_user("example.org"));
    assert_eq!(u.len(), 18);
}

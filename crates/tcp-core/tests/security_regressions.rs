//! Security / adversarial regression tests.
//!
//! Each test encodes a concrete attack or mis-configuration found during review and
//! asserts the hardened behaviour. They run on any OS (no Windows APIs involved).
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::path::{Path, PathBuf};
use tcp_core::config::*;
use tcp_core::control::{authenticate, run_control_client, ControlCommand, ControlError};
use tcp_core::models::TorVersion;
use tcp_core::torrc::{generate_torrc, TorrcError};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use zeroize::Zeroizing;

const V: TorVersion = TorVersion::new(0, 4, 9, 17);

fn gen(cfg: &AppConfig) -> Result<String, TorrcError> {
    generate_torrc(
        cfg,
        V,
        Path::new("/tor/data"),
        None,
        None,
        Path::new("/tor/pt"),
    )
}

/// Minimal model of tor's torrc line parser (`config_get_lines`): trailing-backslash
/// continuation, `#` comments for unquoted values, C-escaped quoted values.
fn tor_parse(torrc: &str) -> Vec<(String, String)> {
    let mut joined = Vec::new();
    let mut acc = String::new();
    for l in torrc.split("\r\n") {
        if let Some(stripped) = l.strip_suffix('\\') {
            acc.push_str(stripped);
            continue;
        }
        acc.push_str(l);
        joined.push(std::mem::take(&mut acc));
    }
    let mut out = Vec::new();
    for l in joined {
        let l = l.trim_start();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let (k, rest) = l.split_once(' ').unwrap_or((l, ""));
        let rest = rest.trim_start();
        let v = if let Some(q) = rest.strip_prefix('"') {
            let mut v = String::new();
            let mut it = q.chars();
            while let Some(c) = it.next() {
                match c {
                    '"' => break,
                    '\\' => v.push(it.next().unwrap()),
                    _ => v.push(c),
                }
            }
            v
        } else {
            rest.split('#').next().unwrap().trim_end().to_string()
        };
        out.push((k.to_string(), v));
    }
    out
}

fn values<'a>(p: &'a [(String, String)], key: &str) -> Vec<&'a str> {
    p.iter()
        .filter(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
        .collect()
}

// ---------------------------------------------------------------- torrc encoding

#[test]
fn trailing_backslash_path_does_not_swallow_next_directive() {
    let mut cfg = AppConfig::default();
    cfg.hidden_services.services.push(HiddenServiceEntry {
        enabled: true,
        name: "site".into(),
        dir: r"D:\hs\site\".into(),
        ports: vec!["80 127.0.0.1:8080".into()],
        num_intro_points: 3,
        ..Default::default()
    });
    cfg.sanitize();
    let p = tor_parse(&gen(&cfg).unwrap());
    assert_eq!(values(&p, "HiddenServiceDir"), vec![r"D:\hs\site\"]);
    assert_eq!(values(&p, "HiddenServiceVersion"), vec!["3"]);
    assert_eq!(values(&p, "HiddenServicePort"), vec!["80 127.0.0.1:8080"]);
}

#[test]
fn bridge_line_with_trailing_backslash_keeps_every_bridge() {
    let mut cfg = AppConfig::default();
    cfg.network.use_bridges = true;
    cfg.network.bridges = vec![
        r"obfs4 1.2.3.4:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA cert=x iat-mode=0 \".into(),
        "obfs4 5.6.7.8:443 BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB cert=y iat-mode=0".into(),
    ];
    cfg.sanitize();
    let p = tor_parse(&gen(&cfg).unwrap());
    assert_eq!(values(&p, "Bridge").len(), 2);
    assert!(!values(&p, "ClientTransportPlugin").is_empty());
}

#[test]
fn hash_sign_is_not_treated_as_comment() {
    let mut cfg = AppConfig::default();
    cfg.server.mode = ServerMode::Relay;
    cfg.server.contact_info = "email:ops[]example.com ciissversion:2 #note".into();
    let p = tor_parse(&gen(&cfg).unwrap());
    assert_eq!(
        values(&p, "ContactInfo"),
        vec!["email:ops[]example.com ciissversion:2 #note"]
    );
}

#[test]
fn ordinary_values_stay_unquoted() {
    let torrc = gen(&AppConfig::default()).unwrap();
    assert!(torrc.contains("\r\nSocksPort 127.0.0.1:9050 ExtendedErrors\r\n"));
    assert!(torrc.contains("\r\nDataDirectory /tor/data\r\n"));
}

// ---------------------------------------------------------------- control port auth config

#[test]
fn hashed_password_mode_with_empty_password_is_rejected() {
    let mut cfg = AppConfig::default();
    cfg.network.control_auth_mode = ControlAuthMode::HashedPassword;
    for pw in ["", "   "] {
        cfg.network.control_password = Zeroizing::new(pw.to_string());
        assert!(matches!(gen(&cfg), Err(TorrcError::EmptyControlPassword)));
    }
    cfg.network.control_password = Zeroizing::new("s3cret".into());
    let torrc = gen(&cfg).unwrap();
    assert!(torrc.contains("CookieAuthentication 0"));
    assert!(torrc.contains("HashedControlPassword 16:"));
}

#[test]
fn every_generated_torrc_has_a_control_auth_method() {
    for mode in [ControlAuthMode::Cookie, ControlAuthMode::HashedPassword] {
        let mut cfg = AppConfig::default();
        cfg.network.control_auth_mode = mode;
        cfg.network.control_password = Zeroizing::new("pw".into());
        let t = gen(&cfg).unwrap();
        assert!(t.contains("CookieAuthentication 1") || t.contains("HashedControlPassword "));
    }
}

// ---------------------------------------------------------------- bridge PT

fn obfs4_bridge_cfg() -> AppConfig {
    let mut cfg = AppConfig::default();
    cfg.server.mode = ServerMode::Bridge;
    cfg.server.bridge_transport = "obfs4".into();
    cfg.server.transport_port = 4433;
    cfg
}

#[test]
fn default_obfs4_bridge_launches_server_plugin_with_prefixed_options() {
    let p = tor_parse(&gen(&obfs4_bridge_cfg()).unwrap());
    let plugins = values(&p, "ServerTransportPlugin");
    assert_eq!(plugins.len(), 1, "{plugins:?}");
    assert!(plugins[0].starts_with("obfs4 exec "));
    assert_eq!(
        values(&p, "ServerTransportOptions"),
        vec!["obfs4 iat-mode=0"]
    );
    assert_eq!(
        values(&p, "ServerTransportListenAddr"),
        vec!["obfs4 0.0.0.0:4433"]
    );
}

#[test]
fn global_transport_options_override_without_duplicates() {
    for raw in ["iat-mode=2", "obfs4 iat-mode=2"] {
        let mut cfg = obfs4_bridge_cfg();
        cfg.server.server_transport_options = raw.into();
        let p = tor_parse(&gen(&cfg).unwrap());
        assert_eq!(
            values(&p, "ServerTransportOptions"),
            vec!["obfs4 iat-mode=2"]
        );
    }
}

#[test]
fn vanilla_bridge_does_not_start_server_transports() {
    let mut cfg = obfs4_bridge_cfg();
    cfg.server.bridge_transport = "none".into();
    let t = gen(&cfg).unwrap();
    assert!(!t.contains("ServerTransportPlugin"));
    assert!(!t.contains("ServerTransportOptions"));
}

#[test]
fn start_check_forces_connect_check() {
    let mut cfg = AppConfig::default();
    assert!(
        !cfg.general.check_tor_updates_on_start,
        "startup check must default to off"
    );
    cfg.general.check_tor_updates_on_start = true;
    cfg.general.check_tor_updates_on_connect = false;
    cfg.sanitize();
    assert!(cfg.general.check_tor_updates_on_connect);
}

// ---------------------------------------------------------------- ControlPort peers

fn tempdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("tcp_sec_{tag}_{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn write_cookie(tag: &str, byte: u8) -> PathBuf {
    let p = tempdir(tag).join("control_auth_cookie");
    std::fs::write(&p, [byte; 32]).unwrap();
    p
}

type HmacSha256 = Hmac<Sha256>;

fn hmac(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut m = HmacSha256::new_from_slice(key).unwrap();
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().to_vec()
}

/// Fake ControlPort. `cookie`: Some(real cookie) = behaves like tor; None = impostor
/// that does not know the cookie. Returns every line the client sent.
async fn fake_tor(
    methods: &'static str,
    cookie: Option<[u8; 32]>,
) -> (u16, tokio::task::JoinHandle<Vec<String>>) {
    let lst = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = lst.local_addr().unwrap().port();
    let h = tokio::spawn(async move {
        let (s, _) = lst.accept().await.unwrap();
        let (r, mut w) = s.into_split();
        let mut r = BufReader::new(r);
        let mut got = Vec::new();
        let server_nonce = [0x5Au8; 32];
        loop {
            let mut line = String::new();
            let read = tokio::time::timeout(
                std::time::Duration::from_millis(500),
                r.read_line(&mut line),
            )
            .await;
            let Ok(Ok(n)) = read else { break };
            if n == 0 {
                break;
            }
            let line = line.trim_end().to_string();
            got.push(line.clone());
            let reply = if line == "PROTOCOLINFO 1" {
                format!(
                    "250-PROTOCOLINFO 1\r\n250-AUTH METHODS={methods} COOKIEFILE=\"C:\\\\Tor\\\\control_auth_cookie\"\r\n250-VERSION Tor=\"0.4.9.17\"\r\n250 OK\r\n"
                )
            } else if let Some(cn) = line.strip_prefix("AUTHCHALLENGE SAFECOOKIE ") {
                let cn = hex::decode(cn).unwrap();
                let key = cookie.unwrap_or([0u8; 32]); // impostor guesses
                let sh = hmac(
                    b"Tor safe cookie authentication server-to-controller hash",
                    &[&key, &cn, &server_nonce],
                );
                format!(
                    "250 AUTHCHALLENGE SERVERHASH={} SERVERNONCE={}\r\n",
                    hex::encode_upper(sh),
                    hex::encode_upper(server_nonce)
                )
            } else {
                "250 OK\r\n".to_string()
            };
            if w.write_all(reply.as_bytes()).await.is_err() {
                break;
            }
        }
        got
    });
    (port, h)
}

async fn auth_only(
    port: u16,
    cookie: Option<&Path>,
    pw: Option<&str>,
) -> Result<tcp_core::control::ProtocolInfo, ControlError> {
    let s = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (r, mut w) = s.into_split();
    let mut r = BufReader::new(r);
    let mut pending = Vec::new();
    let pw = pw.map(|p| Zeroizing::new(p.to_string()));
    authenticate(&mut r, &mut w, &mut pending, cookie, pw.as_ref()).await
}

#[tokio::test]
async fn safecookie_succeeds_against_real_tor_and_proves_cookie() {
    let cookie = write_cookie("real", 0xAA);
    let (port, h) = fake_tor("COOKIE,SAFECOOKIE", Some([0xAA; 32])).await;
    let info = auth_only(port, Some(&cookie), None).await.unwrap();
    assert_eq!(
        info.cookie_file.as_deref(),
        Some(r"C:\Tor\control_auth_cookie")
    );
    assert_eq!(info.tor_version.as_deref(), Some("0.4.9.17"));
    let got = h.await.unwrap();
    let auth = got.iter().find(|l| l.starts_with("AUTHENTICATE ")).unwrap();
    assert!(
        !auth.contains(&"aa".repeat(32)),
        "raw cookie must never be sent"
    );
}

#[tokio::test]
async fn impostor_without_cookie_never_receives_it() {
    let cookie = write_cookie("impostor", 0xAA);
    let (port, h) = fake_tor("COOKIE,SAFECOOKIE", None).await;
    let err = auth_only(port, Some(&cookie), None).await.unwrap_err();
    assert!(matches!(err, ControlError::PeerNotTrusted(_)), "{err:?}");
    let got = h.await.unwrap();
    assert!(
        got.iter().all(|l| !l.starts_with("AUTHENTICATE")),
        "{got:?}"
    );
    assert!(got.iter().all(|l| !l.contains(&"aa".repeat(32))));
}

#[tokio::test]
async fn peer_offering_only_plain_cookie_is_refused() {
    let cookie = write_cookie("downgrade", 0xAA);
    let (port, h) = fake_tor("COOKIE", None).await;
    let err = auth_only(port, Some(&cookie), None).await.unwrap_err();
    assert!(matches!(err, ControlError::PeerNotTrusted(_)));
    assert!(h
        .await
        .unwrap()
        .iter()
        .all(|l| !l.contains(&"aa".repeat(32))));
}

#[tokio::test]
async fn password_is_escaped_as_quoted_string() {
    let (port, h) = fake_tor("HASHEDPASSWORD", None).await;
    auth_only(port, None, Some(r#"a\b"c\"#)).await.unwrap();
    let got = h.await.unwrap();
    assert!(
        got.contains(&r#"AUTHENTICATE "a\\b\"c\\""#.to_string()),
        "{got:?}"
    );
}

#[tokio::test]
async fn password_is_not_sent_when_peer_does_not_offer_hashedpassword() {
    let (port, h) = fake_tor("NULL", None).await;
    let err = auth_only(port, None, Some("topsecret")).await.unwrap_err();
    assert!(matches!(err, ControlError::PeerNotTrusted(_)));
    assert!(h.await.unwrap().iter().all(|l| !l.contains("topsecret")));
}

#[tokio::test]
async fn setconf_windows_path_is_escaped() {
    let cookie = write_cookie("setconf", 0x11);
    let (port, h) = fake_tor("SAFECOOKIE", Some([0x11; 32])).await;
    let (etx, _erx) = tokio::sync::mpsc::channel(64);
    let (ctx, crx) = tokio::sync::mpsc::channel::<ControlCommand>(4);
    let task =
        tokio::spawn(async move { run_control_client(port, Some(&cookie), None, etx, crx).await });
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    ctx.send(ControlCommand::SetConf(vec![(
        "GeoIPFile".into(),
        r"C:\Program Files\Tor\geoip".into(),
    )]))
    .await
    .unwrap();
    let got = h.await.unwrap();
    task.abort();
    assert!(
        got.contains(&r#"SETCONF GeoIPFile="C:\\Program Files\\Tor\\geoip""#.to_string()),
        "{got:?}"
    );
}

#[tokio::test]
async fn oversized_line_from_peer_is_rejected_without_unbounded_allocation() {
    let lst = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = lst.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut s, _) = lst.accept().await.unwrap();
        let chunk = vec![b'A'; 64 * 1024];
        for _ in 0..64 {
            // 4 MiB without newline
            if s.write_all(&chunk).await.is_err() {
                break;
            }
        }
    });
    let err = auth_only(port, None, Some("pw")).await.unwrap_err();
    assert!(matches!(err, ControlError::Io(_)), "{err:?}");
}

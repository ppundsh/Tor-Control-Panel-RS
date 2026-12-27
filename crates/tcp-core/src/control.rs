use crate::models::{CircuitHop, CircuitInfo, CircuitStatus, StreamInfo};
use crate::sanitize::{control_quoted_string, validate_torrc_value};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;
use std::path::Path;
use thiserror::Error;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum ControlError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Authentication failed: {0}")]
    AuthFailed(String),
    #[error("Command rejected: {0}")]
    CommandFailed(String),
    #[error("Sanitization error: {0}")]
    Sanitize(#[from] crate::sanitize::SanitizeError),
    #[error("ControlPort peer failed identity verification: {0}")]
    PeerNotTrusted(String),
    #[error("ControlPort protocol error: {0}")]
    Protocol(String),
}

/// Upper bound for a single ControlPort reply line. Real tor lines are far shorter;
/// the bound stops a hostile peer on the port from exhausting memory.
pub const MAX_CONTROL_LINE_LEN: usize = 256 * 1024;

const SAFECOOKIE_SERVER_KEY: &[u8] = b"Tor safe cookie authentication server-to-controller hash";
const SAFECOOKIE_CLIENT_KEY: &[u8] = b"Tor safe cookie authentication controller-to-server hash";

type HmacSha256 = Hmac<Sha256>;

/// Reads one CRLF/LF-terminated line (terminator stripped) with a hard length limit.
///
/// Cancel-safe: bytes already consumed from `reader` are kept in `pending`, so the
/// future can be dropped inside `tokio::select!` without losing data. Returns
/// `Ok(None)` on EOF.
pub async fn read_line_bounded<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    pending: &mut Vec<u8>,
) -> std::io::Result<Option<String>> {
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            pending.clear();
            return Ok(None);
        }
        let (take, done) = match available.iter().position(|&b| b == b'\n') {
            Some(pos) => (pos + 1, true),
            None => (available.len(), false),
        };
        pending.extend_from_slice(&available[..take]);
        reader.consume(take);
        if pending.len() > MAX_CONTROL_LINE_LEN {
            pending.clear();
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "ControlPort line exceeds maximum length",
            ));
        }
        if done {
            let line = String::from_utf8_lossy(pending)
                .trim_end_matches(&['\r', '\n'][..])
                .to_string();
            pending.clear();
            return Ok(Some(line));
        }
    }
}

async fn expect_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    pending: &mut Vec<u8>,
) -> Result<String, ControlError> {
    read_line_bounded(reader, pending)
        .await?
        .ok_or_else(|| ControlError::Protocol("connection closed".into()))
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ProtocolInfo {
    pub auth_methods: Vec<String>,
    pub cookie_file: Option<String>,
    pub tor_version: Option<String>,
}

/// Decodes a control-spec QuotedString body starting right after the opening quote.
/// Returns the decoded value and the remainder after the closing quote.
fn parse_quoted(s: &str) -> Option<(String, &str)> {
    let mut out = String::new();
    let mut chars = s.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Some((out, &s[i + 1..])),
            '\\' => {
                let (_, e) = chars.next()?;
                out.push(match e {
                    'n' => '\n',
                    'r' => '\r',
                    't' => '\t',
                    other => other,
                });
            }
            _ => out.push(c),
        }
    }
    None
}

/// Parses the body lines of a `PROTOCOLINFO 1` reply.
pub fn parse_protocolinfo(lines: &[String]) -> ProtocolInfo {
    let mut info = ProtocolInfo::default();
    for l in lines {
        let body = l.get(4..).unwrap_or("");
        if let Some(rest) = body.strip_prefix("AUTH METHODS=") {
            let (methods, tail) = rest.split_once(' ').unwrap_or((rest, ""));
            info.auth_methods = methods.split(',').map(|m| m.trim().to_ascii_uppercase()).collect();
            if let Some(q) = tail.trim_start().strip_prefix("COOKIEFILE=\"") {
                info.cookie_file = parse_quoted(q).map(|(v, _)| v);
            }
        } else if let Some(rest) = body.strip_prefix("VERSION Tor=\"") {
            info.tor_version = parse_quoted(rest).map(|(v, _)| v);
        }
    }
    info
}

fn safecookie_hmac(key: &[u8], cookie: &[u8], client_nonce: &[u8], server_nonce: &[u8]) -> HmacSha256 {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(cookie);
    mac.update(client_nonce);
    mac.update(server_nonce);
    mac
}

/// Parses `250 AUTHCHALLENGE SERVERHASH=<hex> SERVERNONCE=<hex>`.
fn parse_authchallenge(line: &str) -> Option<(Vec<u8>, Vec<u8>)> {
    let rest = line.strip_prefix("250 AUTHCHALLENGE ")?;
    let mut hash = None;
    let mut nonce = None;
    for tok in rest.split_whitespace() {
        if let Some(v) = tok.strip_prefix("SERVERHASH=") {
            hash = hex::decode(v).ok();
        } else if let Some(v) = tok.strip_prefix("SERVERNONCE=") {
            nonce = hex::decode(v).ok();
        }
    }
    let (hash, nonce) = (hash?, nonce?);
    (hash.len() == 32 && nonce.len() == 32).then_some((hash, nonce))
}

/// Authenticates to a ControlPort.
///
/// * Cookie mode uses **SAFECOOKIE** only: tor must first prove knowledge of the cookie
///   (SERVERHASH), so a process squatting on the port never learns the cookie.
///   Plain `COOKIE` authentication is refused.
/// * Password mode sends the password as an escaped QuotedString. The password itself
///   cannot authenticate the peer, so callers should verify the listening process
///   (e.g. its PID) before using this mode.
pub async fn authenticate<R, W>(
    reader: &mut R,
    writer: &mut W,
    pending: &mut Vec<u8>,
    cookie_path: Option<&Path>,
    password: Option<&Zeroizing<String>>,
) -> Result<ProtocolInfo, ControlError>
where
    R: AsyncBufRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    writer.write_all(b"PROTOCOLINFO 1\r\n").await?;
    let mut pi_lines = Vec::new();
    loop {
        let l = expect_line(reader, pending).await?;
        if !l.starts_with("250") {
            return Err(ControlError::Protocol(format!("PROTOCOLINFO rejected: {l}")));
        }
        let last = l.starts_with("250 ");
        pi_lines.push(l);
        if last || pi_lines.len() > 32 {
            break;
        }
    }
    let info = parse_protocolinfo(&pi_lines);
    let has = |m: &str| info.auth_methods.iter().any(|x| x == m);

    let auth_cmd: Zeroizing<String> = if let Some(cp) = cookie_path {
        if !has("SAFECOOKIE") {
            return Err(ControlError::PeerNotTrusted(
                "peer does not offer SAFECOOKIE; refusing to disclose the auth cookie".into(),
            ));
        }
        let cookie = Zeroizing::new(std::fs::read(cp)?);
        if cookie.len() != 32 {
            return Err(ControlError::AuthFailed("control_auth_cookie must be 32 bytes".into()));
        }
        let mut client_nonce = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut client_nonce);
        writer
            .write_all(format!("AUTHCHALLENGE SAFECOOKIE {}\r\n", hex::encode(client_nonce)).as_bytes())
            .await?;
        let resp = expect_line(reader, pending).await?;
        let (server_hash, server_nonce) = parse_authchallenge(&resp)
            .ok_or_else(|| ControlError::AuthFailed(format!("bad AUTHCHALLENGE reply: {resp}")))?;
        safecookie_hmac(SAFECOOKIE_SERVER_KEY, &cookie, &client_nonce, &server_nonce)
            .verify_slice(&server_hash)
            .map_err(|_| {
                ControlError::PeerNotTrusted(
                    "SAFECOOKIE server hash mismatch (process on the port is not our tor)".into(),
                )
            })?;
        let client_hash = safecookie_hmac(SAFECOOKIE_CLIENT_KEY, &cookie, &client_nonce, &server_nonce)
            .finalize()
            .into_bytes();
        Zeroizing::new(format!("AUTHENTICATE {}\r\n", hex::encode(client_hash)))
    } else if let Some(pw) = password {
        if !has("HASHEDPASSWORD") {
            return Err(ControlError::PeerNotTrusted(
                "peer does not offer HASHEDPASSWORD; refusing to send the password".into(),
            ));
        }
        let clean = Zeroizing::new(validate_torrc_value(pw)?);
        Zeroizing::new(format!("AUTHENTICATE {}\r\n", control_quoted_string(&clean)))
    } else {
        if !has("NULL") {
            return Err(ControlError::AuthFailed("no credentials configured".into()));
        }
        Zeroizing::new("AUTHENTICATE\r\n".to_string())
    };

    writer.write_all(auth_cmd.as_bytes()).await?;
    let resp = expect_line(reader, pending).await?;
    if !resp.starts_with("250") {
        return Err(ControlError::AuthFailed(resp.trim().to_string()));
    }
    Ok(info)
}

#[derive(Debug, Clone)]
pub enum ControlEvent {
    /// Bytes read / written in the last second; `at`: when the event arrived (Unix
    /// seconds), so a backlog handled later still lands at the right time.
    Bandwidth { rx: u64, tx: u64, at: u64 },
    CircBw {
        id: String,
        read: u64,
        written: u64,
        delivered_read: u64,
        delivered_written: u64,
    },
    StreamBw { id: String, rx: u64, tx: u64 },
    Bootstrap { percent: u8, summary: String },
    Circuit(CircuitInfo),
    Stream(StreamInfo),
    HsDesc {
        action: String,
        address: String,
        auth_type: String,
        hs_dir: String,
        reason: Option<String>,
    },
    Notice(String),
    /// `STATUS_GENERAL` / `STATUS_CLIENT` / `STATUS_SERVER` events other than bootstrap
    /// progress: `kind` is GENERAL, CLIENT or SERVER, `severity` NOTICE, WARN or ERR.
    Status {
        kind: String,
        severity: String,
        action: String,
        args: Vec<(String, String)>,
    },
    /// `NETWORK_LIVENESS UP|DOWN`.
    NetworkLiveness(bool),
    /// `GUARD ENTRY <relay> <status>` (NEW, UP, DOWN, BAD, GOOD, DROPPED, ...).
    Guard { relay: String, status: String },
    /// `BUILDTIMEOUT_SET <type> ...` learned circuit build & close timeouts.
    BuildTimeoutSet {
        kind: String,
        timeout_ms: u64,
        close_ms: u64,
        timeout_rate: f64,
    },
}

/// Finds the program at the application end of a stream from Tor's `SOURCE_ADDR`
/// (full path), on the platform that can.
pub type SourceLookup = std::sync::Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

pub enum ControlCommand {
    /// Separate circuits per local program (`crate::app_isolation`).
    SetAppIsolation(bool, crate::app_isolation::IsoOptions),
    /// How new streams are traced to their program (also used without isolation, to
    /// show the program in the stream list).
    SetSourceLookup(SourceLookup),
    NewNym,
    ExtendCircuit,
    /// Sends `EXTENDCIRCUIT 0` and reports the assigned circuit ID (`Ok(id)`) or error.
    ExtendCircuitTracked(mpsc::Sender<Result<String, String>>),
    ExtendCircuitPath(Vec<String>),
    SetConf(Vec<(String, String)>),
    ResetConf(Vec<String>),
    Reload,
    ClearDnsCache,
    DropGuards,
    /// `DROPTIMEOUTS`: forget the learned circuit build timeout (after a network change).
    DropTimeouts,
    /// `SIGNAL DORMANT` (true) or `SIGNAL ACTIVE` (false).
    Dormant(bool),
    /// `ADD_ONION`: a temporary onion service tied to this control connection; the
    /// result (or error) goes to the sender.
    AddOnion(
        crate::ephemeral::EphemeralSpec,
        mpsc::Sender<Result<crate::ephemeral::EphemeralService, String>>,
    ),
    /// `DEL_ONION <service id>`.
    DelOnion(String),
    /// `HSFETCH <onion id>`: fetch an onion service descriptor (results arrive as
    /// HS_DESC events).
    HsFetch(String),
    /// `ONION_CLIENT_AUTH_ADD`: a client authorization key kept in tor's memory only.
    OnionClientAuthAdd { onion_id: String, key_base64: zeroize::Zeroizing<String> },
    OnionClientAuthRemove(String),
    CloseCircuit(String),
    CloseStream(String),
    RefreshStatus,
    /// Generic `GETINFO key...`; replies with the `key=value` pairs (empty on error).
    GetInfo(Vec<String>, mpsc::Sender<Vec<(String, String)>>),
    Shutdown,
}

/// The channel for [`run_control_client`], filled with the commands for its start. None
/// of them is lost, however many there are; there is room for `spare` more.
pub fn command_channel(first: Vec<ControlCommand>, spare: usize) -> (mpsc::Sender<ControlCommand>, mpsc::Receiver<ControlCommand>) {
    let (tx, rx) = mpsc::channel(first.len() + spare);
    for c in first {
        let _ = tx.try_send(c); // there is room for each
    }
    (tx, rx)
}

pub async fn run_control_client(
    port: u16,
    cookie_path: Option<&Path>,
    password: Option<Zeroizing<String>>,
    event_tx: mpsc::Sender<ControlEvent>,
    mut cmd_rx: mpsc::Receiver<ControlCommand>,
) -> Result<(), ControlError> {
    let stream = TcpStream::connect(("127.0.0.1", port)).await?;
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut pending: Vec<u8> = Vec::new();

    // Authenticate (SAFECOOKIE / escaped password)
    authenticate(
        &mut reader,
        &mut write_half,
        &mut pending,
        cookie_path,
        password.as_ref(),
    )
    .await?;
    drop(password);

    // Subscribe to events
    write_half
        .write_all(b"SETEVENTS BW CIRC CIRC_BW STREAM STREAM_BW STATUS_GENERAL STATUS_CLIENT STATUS_SERVER HS_DESC NETWORK_LIVENESS GUARD BUILDTIMEOUT_SET\r\n")
        .await?;
    let line = expect_line(&mut reader, &mut pending).await?;
    if !line.starts_with("250") {
        return Err(ControlError::CommandFailed(line.trim().to_string()));
    }

    // tor answers commands strictly in order: every command written queues one entry,
    // and every complete reply (asynchronous 650 events aside) takes the front entry.
    // Error replies therefore always reach the command that caused them.
    let mut waiting: std::collections::VecDeque<PendingReply> = std::collections::VecDeque::new();
    let mut iso = crate::app_isolation::AppIsolation::default();
    let mut lookup: Option<SourceLookup> = None;

    // Fetch already-open circuits and streams immediately
    write_half
        .write_all(b"GETINFO circuit-status stream-status\r\n")
        .await?;
    waiting.push_back(PendingReply::Status);
    let mut first_status = true;

    loop {
        tokio::select! {
            reply = read_reply(&mut reader, &mut pending) => {
                let Some(reply) = reply? else {
                    break;
                };
                if reply.first().is_some_and(|l| l.code == "650") {
                    let first = &reply[0];
                    if let Some(mut ev) = parse_async_event(&format!("650 {}", first.text)) {
                        // Traffic events arrive every second, so the hold ends on time.
                        let now = std::time::Instant::now();
                        let mut acts = iso.tick(now);
                        match &mut ev {
                            ControlEvent::Stream(st) => {
                                if matches!(st.status.as_str(), "NEW" | "NEWRESOLVE") {
                                    if let Some(f) = &lookup {
                                        st.source_app = f(&st.source_addr).unwrap_or_default();
                                    }
                                }
                                let src = (!st.source_app.is_empty()).then_some(st.source_app.as_str());
                                acts.extend(iso.on_stream(st, src, now));
                                if lookup.is_some() && is_tor_over_tor_refusal(st) {
                                    acts.extend(iso.on_refused(now));
                                }
                            }
                            ControlEvent::Circuit(c) => acts.extend(iso.on_circuit(&c.id, c.status)),
                            _ => {}
                        }
                        // Streams wait for these: send them before passing the event on.
                        run_iso_actions(acts, &mut write_half, &mut waiting, &event_tx).await?;
                        let _ = event_tx.send(ev).await;
                    }
                    continue;
                }
                let failed = reply.last().is_some_and(|l| !l.code.starts_with('2'));
                match waiting.pop_front() {
                    Some(PendingReply::Status) => {
                        // Streams may be waiting since an earlier control connection.
                        let first = std::mem::take(&mut first_status);
                        for l in &reply {
                            let (key, inline) = l.text.split_once('=').unwrap_or((l.text.as_str(), ""));
                            let is_circ = key == "circuit-status";
                            if !is_circ && key != "stream-status" {
                                continue;
                            }
                            let inline = inline.trim();
                            let rows = std::iter::once(inline).chain(l.data.iter().map(String::as_str));
                            for row in rows.filter(|r| !r.trim().is_empty()) {
                                if is_circ {
                                    if let Some(c) = parse_circuit_line(row) {
                                        let _ = event_tx.send(ControlEvent::Circuit(c)).await;
                                    }
                                } else if let Some(st) = parse_stream_line(row) {
                                    if first && matches!(st.status.as_str(), "NEW" | "NEWRESOLVE") {
                                        let acts = iso.on_stream(&st, None, std::time::Instant::now());
                                        run_iso_actions(acts, &mut write_half, &mut waiting, &event_tx).await?;
                                    }
                                    let _ = event_tx.send(ControlEvent::Stream(st)).await;
                                }
                            }
                        }
                    }
                    Some(PendingReply::AddOnion(spec, tx)) => {
                        let res = if failed {
                            Err(reply.last().map(|l| format!("{} {}", l.code, l.text)).unwrap_or_default())
                        } else {
                            crate::ephemeral::parse_add_onion_reply(&spec, &reply_pairs(&reply))
                        };
                        let _ = tx.send(res).await;
                    }
                    Some(PendingReply::GetInfo(tx)) => {
                        let _ = tx.send(if failed { Vec::new() } else { reply_pairs(&reply) }).await;
                    }
                    Some(PendingReply::ExtendCircuit(tx)) => {
                        let msg = reply.last().map(|l| l.text.clone()).unwrap_or_default();
                        let res = if failed {
                            Err(reply
                                .last()
                                .map(|l| format!("{} {}", l.code, l.text))
                                .unwrap_or_else(|| "EXTENDCIRCUIT failed".to_string()))
                        } else if let Some(id) = parse_extended_circuit_id(&msg) {
                            Ok(id)
                        } else {
                            Err(msg)
                        };
                        let _ = tx.send(res).await;
                    }
                    Some(PendingReply::IsoBuild(app)) => {
                        let res = if failed {
                            Err(())
                        } else {
                            reply.last().and_then(|l| parse_extended_circuit_id(&l.text)).ok_or(())
                        };
                        let acts = iso.on_built(&app, res);
                        run_iso_actions(acts, &mut write_half, &mut waiting, &event_tx).await?;
                    }
                    Some(PendingReply::IsoCheck(circ)) => {
                        let mut foreign = failed;
                        for l in &reply {
                            let inline = l.text.split_once('=').map(|(_, v)| v).unwrap_or("");
                            let rows = std::iter::once(inline).chain(l.data.iter().map(String::as_str));
                            foreign |= rows.filter_map(parse_stream_line).any(|st| st.circuit_id == circ);
                        }
                        let acts = iso.on_checked(&circ, foreign, std::time::Instant::now());
                        run_iso_actions(acts, &mut write_half, &mut waiting, &event_tx).await?;
                    }
                    Some(PendingReply::IsoAttach(stream, circ)) => {
                        if failed {
                            let code = reply.last().map(|l| l.code.clone()).unwrap_or_default();
                            let acts = iso.on_attach_failed(&stream, &circ, &code);
                            run_iso_actions(acts, &mut write_half, &mut waiting, &event_tx).await?;
                        }
                    }
                    Some(PendingReply::Quiet) => {}
                    Some(PendingReply::Ignore) | None => {
                        if failed {
                            let text = reply.last().map(|l| format!("{} {}", l.code, l.text)).unwrap_or_default();
                            let _ = event_tx
                                .send(ControlEvent::Notice(format!("[ControlPort] {text}")))
                                .await;
                        }
                    }
                }
            }
            Some(cmd) = cmd_rx.recv() => {
                let (line, slot): (Option<Zeroizing<String>>, PendingReply) = match cmd {
                    ControlCommand::SetAppIsolation(on, opts) => {
                        let acts = iso.set_enabled(on, opts);
                        run_iso_actions(acts, &mut write_half, &mut waiting, &event_tx).await?;
                        (None, PendingReply::Ignore)
                    }
                    ControlCommand::SetSourceLookup(f) => {
                        lookup = Some(f);
                        (None, PendingReply::Ignore)
                    }
                    ControlCommand::NewNym => {
                        let acts = iso.new_identity();
                        run_iso_actions(acts, &mut write_half, &mut waiting, &event_tx).await?;
                        (Some(Zeroizing::new("SIGNAL NEWNYM\r\n".into())), PendingReply::Ignore)
                    }
                    ControlCommand::ExtendCircuit => (Some(Zeroizing::new("EXTENDCIRCUIT 0\r\n".into())), PendingReply::Ignore),
                    ControlCommand::ExtendCircuitTracked(tx) => (
                        Some(Zeroizing::new("EXTENDCIRCUIT 0\r\n".into())),
                        PendingReply::ExtendCircuit(tx),
                    ),
                    ControlCommand::ExtendCircuitPath(hops) => {
                        let valid: Vec<String> = hops
                            .into_iter()
                            .filter_map(|h| {
                                let clean = h.trim().trim_start_matches('$');
                                if clean.len() == 40 && clean.chars().all(|c| c.is_ascii_hexdigit()) {
                                    Some(format!("${}", clean.to_ascii_uppercase()))
                                } else {
                                    None
                                }
                            })
                            .collect();
                        let cmd = if valid.is_empty() {
                            "EXTENDCIRCUIT 0\r\n".to_string()
                        } else {
                            format!("EXTENDCIRCUIT 0 {} purpose=general\r\n", valid.join(","))
                        };
                        (Some(Zeroizing::new(cmd)), PendingReply::Ignore)
                    }
                    ControlCommand::SetConf(pairs) => {
                        let mut tokens = Vec::new();
                        for (k, v) in pairs {
                            let ck = validate_torrc_value(&k)?;
                            let cv = validate_torrc_value(&v)?;
                            let tk = ck.trim();
                            let tv = cv.trim();
                            // Option names are words; anything else could add options.
                            if tk.is_empty() || !tk.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                                continue;
                            }
                            if tv.is_empty() {
                                tokens.push(format!("{tk}="));
                            } else if tv.chars().any(char::is_whitespace)
                                || tv.contains('"')
                                || tv.contains('\\')
                            {
                                tokens.push(format!("{tk}={}", control_quoted_string(tv)));
                            } else {
                                tokens.push(format!("{tk}={tv}"));
                            }
                        }
                        let line = (!tokens.is_empty()).then(|| Zeroizing::new(format!("SETCONF {}\r\n", tokens.join(" "))));
                        (line, PendingReply::Ignore)
                    }
                    ControlCommand::ResetConf(keys) => {
                        let clean_keys: Vec<String> = keys
                            .iter()
                            .map(|k| k.trim().to_string())
                            .filter(|k| !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
                            .collect();
                        let line = (!clean_keys.is_empty()).then(|| Zeroizing::new(format!("RESETCONF {}\r\n", clean_keys.join(" "))));
                        (line, PendingReply::Ignore)
                    }
                    ControlCommand::Reload => (Some(Zeroizing::new("SIGNAL RELOAD\r\n".into())), PendingReply::Ignore),
                    ControlCommand::ClearDnsCache => (Some(Zeroizing::new("SIGNAL CLEARDNSCACHE\r\n".into())), PendingReply::Ignore),
                    ControlCommand::OnionClientAuthAdd { onion_id, key_base64 } => {
                        let id = onion_id.trim().trim_end_matches(".onion").to_ascii_lowercase();
                        let key_ok = !key_base64.is_empty()
                            && key_base64.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='));
                        let line = (is_onion_id(&id) && key_ok)
                            .then(|| Zeroizing::new(format!("ONION_CLIENT_AUTH_ADD {id} x25519:{}\r\n", key_base64.as_str())));
                        (line, PendingReply::Ignore)
                    }
                    ControlCommand::OnionClientAuthRemove(onion_id) => {
                        let id = onion_id.trim().trim_end_matches(".onion").to_ascii_lowercase();
                        let line = is_onion_id(&id).then(|| Zeroizing::new(format!("ONION_CLIENT_AUTH_REMOVE {id}\r\n")));
                        (line, PendingReply::Ignore)
                    }
                    ControlCommand::HsFetch(id) => {
                        let id = id.trim().trim_end_matches(".onion").to_ascii_lowercase();
                        let line = is_onion_id(&id).then(|| Zeroizing::new(format!("HSFETCH {id}\r\n")));
                        (line, PendingReply::Ignore)
                    }
                    ControlCommand::DropGuards => (Some(Zeroizing::new("DROPGUARDS\r\n".into())), PendingReply::Ignore),
                    ControlCommand::DropTimeouts => (Some(Zeroizing::new("DROPTIMEOUTS\r\n".into())), PendingReply::Ignore),
                    ControlCommand::Dormant(on) => (
                        Some(Zeroizing::new(if on { "SIGNAL DORMANT\r\n" } else { "SIGNAL ACTIVE\r\n" }.into())),
                        PendingReply::Ignore,
                    ),
                    ControlCommand::AddOnion(spec, tx) => match crate::ephemeral::add_onion_command(&spec) {
                        Ok(line) => (Some(line), PendingReply::AddOnion(spec, tx)),
                        Err(e) => {
                            let _ = tx.send(Err(e)).await;
                            (None, PendingReply::Ignore)
                        }
                    },
                    ControlCommand::DelOnion(id) => {
                        let id = id.trim().trim_end_matches(".onion").to_ascii_lowercase();
                        let line = is_onion_id(&id).then(|| Zeroizing::new(format!("DEL_ONION {id}\r\n")));
                        (line, PendingReply::Ignore)
                    }
                    ControlCommand::CloseCircuit(id) => {
                        let id = id.trim().to_string();
                        let line = is_numeric_id(&id).then(|| Zeroizing::new(format!("CLOSECIRCUIT {id}\r\n")));
                        (line, PendingReply::Ignore)
                    }
                    ControlCommand::CloseStream(id) => {
                        let id = id.trim().to_string();
                        let line = is_numeric_id(&id).then(|| Zeroizing::new(format!("CLOSESTREAM {id} 1\r\n")));
                        (line, PendingReply::Ignore)
                    }
                    ControlCommand::RefreshStatus => (
                        Some(Zeroizing::new("GETINFO circuit-status stream-status\r\n".into())),
                        PendingReply::Status,
                    ),
                    ControlCommand::GetInfo(keys, reply_tx) => {
                        let keys: Vec<String> = keys
                            .into_iter()
                            .filter(|k| {
                                !k.is_empty()
                                    && k.bytes().all(|b| b.is_ascii_alphanumeric() || b"-/_.".contains(&b))
                            })
                            .collect();
                        if keys.is_empty() {
                            let _ = reply_tx.send(Vec::new()).await;
                            (None, PendingReply::Ignore)
                        } else {
                            (Some(Zeroizing::new(format!("GETINFO {}\r\n", keys.join(" ")))), PendingReply::GetInfo(reply_tx))
                        }
                    }
                    ControlCommand::Shutdown => {
                        // HALT: clean up, write the state file and exit now. SHUTDOWN
                        // would keep a relay running for ShutdownWaitLength (30 s).
                        let _ = write_half.write_all(b"SIGNAL HALT\r\n").await;
                        break;
                    }
                };
                if let Some(line) = line {
                    write_half.write_all(line.as_bytes()).await?;
                    waiting.push_back(slot);
                }
            }
        }
    }

    Ok(())
}

/// Who receives the reply of a command sent on the control connection.
enum PendingReply {
    Ignore,
    AddOnion(
        crate::ephemeral::EphemeralSpec,
        mpsc::Sender<Result<crate::ephemeral::EphemeralService, String>>,
    ),
    Status,
    GetInfo(mpsc::Sender<Vec<(String, String)>>),
    ExtendCircuit(mpsc::Sender<Result<String, String>>),
    /// Per-program isolation: `EXTENDCIRCUIT` for this program, the stream check of a
    /// new circuit, an `ATTACHSTREAM` (stream, circuit).
    IsoBuild(String),
    IsoCheck(String),
    IsoAttach(String, String),
    /// Failures are expected and not reported (`CLOSECIRCUIT ... IfUnused`).
    Quiet,
}

/// Sends the commands per-program isolation asked for.
async fn run_iso_actions(
    acts: Vec<crate::app_isolation::IsoAction>,
    w: &mut tokio::net::tcp::OwnedWriteHalf,
    waiting: &mut std::collections::VecDeque<PendingReply>,
    event_tx: &mpsc::Sender<ControlEvent>,
) -> Result<(), ControlError> {
    use crate::app_isolation::IsoAction;
    for a in acts {
        let (line, slot) = match a {
            IsoAction::Attach { stream, circuit } => {
                if !is_numeric_id(&stream) || !is_numeric_id(&circuit) {
                    continue;
                }
                (format!("ATTACHSTREAM {stream} {circuit}\r\n"), PendingReply::IsoAttach(stream, circuit))
            }
            IsoAction::Build { app } => ("EXTENDCIRCUIT 0\r\n".to_string(), PendingReply::IsoBuild(app)),
            IsoAction::Check { circuit } => ("GETINFO stream-status\r\n".to_string(), PendingReply::IsoCheck(circuit)),
            IsoAction::Close { stream } => {
                if !is_numeric_id(&stream) {
                    continue;
                }
                let msg = crate::i18n::format_template(crate::i18n::tr("core.app_iso.stream_closed"), &[("id", &stream)]);
                let _ = event_tx.send(ControlEvent::Notice(msg)).await;
                (format!("CLOSESTREAM {stream} 1\r\n"), PendingReply::Ignore)
            }
            IsoAction::CloseCircuitIfUnused(id) => {
                if !is_numeric_id(&id) {
                    continue;
                }
                (format!("CLOSECIRCUIT {id} IfUnused\r\n"), PendingReply::Quiet)
            }
            IsoAction::LeaveUnattached(on) => (
                format!("SETCONF __LeaveStreamsUnattached={}\r\n", u8::from(on)),
                PendingReply::Ignore,
            ),
        };
        w.write_all(line.as_bytes()).await?;
        waiting.push_back(slot);
    }
    Ok(())
}

/// One line of a control-port reply: `code`, the text after the separator, and the
/// data block that follows a `250+` line (dot-unescaped).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplyLine {
    pub code: String,
    pub text: String,
    pub data: Vec<String>,
}

/// Upper bound on the lines of one reply (data lines included).
const MAX_REPLY_LINES: usize = 100_000;

/// Reads one complete reply (`250-…` / `250+…` + data + `.` / `250 …`). Malformed lines
/// are a protocol error, never a panic. `Ok(None)` on EOF.
pub async fn read_reply<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    pending: &mut Vec<u8>,
) -> std::io::Result<Option<Vec<ReplyLine>>> {
    let bad = |m: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, format!("ControlPort: {m}"));
    let mut out: Vec<ReplyLine> = Vec::new();
    let mut count = 0usize;
    loop {
        let Some(line) = read_line_bounded(reader, pending).await? else {
            return Ok(None);
        };
        let b = line.as_bytes();
        if b.len() < 4 || !b[..3].iter().all(u8::is_ascii_digit) || !matches!(b[3], b' ' | b'-' | b'+') {
            return Err(bad("malformed reply line"));
        }
        let code = line[..3].to_string();
        if out.first().is_some_and(|f| f.code != code) {
            return Err(bad("reply code changed inside one reply"));
        }
        let sep = b[3];
        let mut rl = ReplyLine { code, text: line[4..].to_string(), data: Vec::new() };
        if sep == b'+' {
            loop {
                let Some(d) = read_line_bounded(reader, pending).await? else {
                    return Ok(None);
                };
                if d == "." {
                    break;
                }
                count += 1;
                if count > MAX_REPLY_LINES {
                    return Err(bad("reply too long"));
                }
                rl.data.push(d.strip_prefix('.').map(str::to_string).unwrap_or(d));
            }
        }
        out.push(rl);
        count += 1;
        if count > MAX_REPLY_LINES {
            return Err(bad("reply too long"));
        }
        if sep == b' ' {
            return Ok(Some(out));
        }
    }
}

/// `key=value` pairs of a GETINFO reply (`OK` and lines without `=` skipped).
fn reply_pairs(reply: &[ReplyLine]) -> Vec<(String, String)> {
    reply
        .iter()
        .filter(|l| l.code == "250")
        .filter_map(|l| {
            let (k, v) = l.text.split_once('=')?;
            let v = if l.data.is_empty() { v.trim().to_string() } else { l.data.join("\n") };
            Some((k.to_string(), v))
        })
        .collect()
}

fn is_onion_id(id: &str) -> bool {
    id.len() == 56 && id.chars().all(|c| c.is_ascii_lowercase() || ('2'..='7').contains(&c))
}

fn is_numeric_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 20 && id.chars().all(|c| c.is_ascii_digit())
}

/// `KEY=value KEY="quoted value"` pairs of a status event (values unquoted; at most
/// 16 pairs of bounded length).
fn status_args(tail: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = tail.trim_start();
    while !rest.is_empty() && out.len() < 16 {
        let Some(eq) = rest.find('=') else { break };
        let key = rest[..eq].trim();
        if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            break;
        }
        let after = &rest[eq + 1..];
        let (val, next) = if let Some(q) = after.strip_prefix('"') {
            let mut v = String::new();
            let mut chars = q.char_indices();
            let mut end = q.len();
            while let Some((i, c)) = chars.next() {
                match c {
                    '\\' => {
                        if let Some((_, n)) = chars.next() {
                            v.push(n);
                        }
                    }
                    '"' => {
                        end = i + 1;
                        break;
                    }
                    _ => v.push(c),
                }
            }
            (v, &q[end.min(q.len())..])
        } else {
            let end = after.find(char::is_whitespace).unwrap_or(after.len());
            (after[..end].to_string(), &after[end..])
        };
        out.push((key.to_string(), val.chars().take(256).collect()));
        rest = next.trim_start();
    }
    out
}

pub fn parse_async_event(line: &str) -> Option<ControlEvent> {
    let rest = line.strip_prefix("650 ")?;
    if let Some(bw) = rest.strip_prefix("BW ") {
        let mut parts = bw.split_whitespace();
        let rx = parts.next()?.parse::<u64>().ok()?;
        let tx = parts.next()?.parse::<u64>().ok()?;
        return Some(ControlEvent::Bandwidth { rx, tx, at: crate::clock::unix_now_u64() });
    }
    if let Some(cbw) = rest.strip_prefix("CIRC_BW ") {
        let mut id = String::new();
        let mut read = 0u64;
        let mut written = 0u64;
        let mut delivered_read = 0u64;
        let mut delivered_written = 0u64;
        for tok in cbw.split_whitespace() {
            if let Some(v) = tok.strip_prefix("ID=") {
                id = v.to_string();
            } else if let Some(v) = tok.strip_prefix("READ=") {
                read = v.parse::<u64>().unwrap_or(0);
            } else if let Some(v) = tok.strip_prefix("WRITTEN=") {
                written = v.parse::<u64>().unwrap_or(0);
            } else if let Some(v) = tok.strip_prefix("DELIVERED_READ=") {
                delivered_read = v.parse::<u64>().unwrap_or(0);
            } else if let Some(v) = tok.strip_prefix("DELIVERED_WRITTEN=") {
                delivered_written = v.parse::<u64>().unwrap_or(0);
            }
        }
        if !id.is_empty() {
            return Some(ControlEvent::CircBw {
                id,
                read,
                written,
                delivered_read,
                delivered_written,
            });
        }
        return None;
    }
    if let Some(sbw) = rest.strip_prefix("STREAM_BW ") {
        let mut parts = sbw.split_whitespace();
        let id = parts.next()?.to_string();
        let tx = parts.next()?.parse::<u64>().ok()?;
        let rx = parts.next()?.parse::<u64>().ok()?;
        return Some(ControlEvent::StreamBw { id, rx, tx });
    }
    if let Some(nl) = rest.strip_prefix("NETWORK_LIVENESS ") {
        return match nl.split_whitespace().next()? {
            "UP" => Some(ControlEvent::NetworkLiveness(true)),
            "DOWN" => Some(ControlEvent::NetworkLiveness(false)),
            _ => None,
        };
    }
    if let Some(bt) = rest.strip_prefix("BUILDTIMEOUT_SET ") {
        let mut parts = bt.split_whitespace();
        let kind = parts.next()?.to_string();
        let (mut timeout_ms, mut close_ms, mut timeout_rate) = (0u64, 0u64, 0.0_f64);
        for tok in parts {
            if let Some(v) = tok.strip_prefix("TIMEOUT_MS=") {
                timeout_ms = v.parse::<u64>().unwrap_or(0);
            } else if let Some(v) = tok.strip_prefix("CLOSE_MS=") {
                close_ms = v.parse::<u64>().unwrap_or(0);
            } else if let Some(v) = tok.strip_prefix("TIMEOUT_RATE=") {
                timeout_rate = v.parse::<f64>().unwrap_or(0.0);
            }
        }
        return Some(ControlEvent::BuildTimeoutSet {
            kind,
            timeout_ms,
            close_ms,
            timeout_rate,
        });
    }
    if let Some(g) = rest.strip_prefix("GUARD ") {
        let mut p = g.split_whitespace();
        let _kind = p.next()?;
        let relay = p.next()?.to_string();
        let status = p.next()?.to_string();
        return Some(ControlEvent::Guard { relay, status });
    }
    for (prefix, kind) in [("STATUS_GENERAL ", "GENERAL"), ("STATUS_CLIENT ", "CLIENT"), ("STATUS_SERVER ", "SERVER")] {
        let Some(body) = rest.strip_prefix(prefix) else {
            continue;
        };
        let mut words = body.split_whitespace();
        let severity = words.next().unwrap_or("").to_string();
        let action = words.next().unwrap_or("").to_string();
        if action.is_empty() || action == "BOOTSTRAP" {
            break;
        }
        let tail = body.splitn(3, char::is_whitespace).nth(2).unwrap_or("");
        return Some(ControlEvent::Status { kind: kind.to_string(), severity, action, args: status_args(tail) });
    }
    if let Some(sc) = rest.strip_prefix("STATUS_CLIENT ") {
        if let Some(idx) = sc.find("BOOTSTRAP ") {
            let b = &sc[idx + "BOOTSTRAP ".len()..];
            let mut pct = 0u8;
            let mut summary = String::new();
            for tok in b.split_whitespace() {
                if let Some(p) = tok.strip_prefix("PROGRESS=") {
                    pct = p.parse::<u8>().unwrap_or(0);
                } else if let Some(s) = tok.strip_prefix("SUMMARY=") {
                    summary = s.trim_matches('"').to_string();
                }
            }
            return Some(ControlEvent::Bootstrap {
                percent: pct,
                summary,
            });
        }
    }
    if let Some(circ) = rest.strip_prefix("CIRC ") {
        return parse_circuit_line(circ).map(ControlEvent::Circuit);
    }
    if let Some(st) = rest.strip_prefix("STREAM ") {
        return parse_stream_line(st).map(ControlEvent::Stream);
    }
    if let Some(hs) = rest.strip_prefix("HS_DESC ") {
        let parts: Vec<&str> = hs.split_whitespace().collect();
        if parts.len() >= 2 {
            let action = parts[0].to_string();
            let address = parts[1].trim_end_matches(".onion").to_ascii_lowercase();
            let auth_type = parts.get(2).copied().unwrap_or("-").to_string();
            let hs_dir = parts.get(3).copied().unwrap_or("-").to_string();
            let reason = parts
                .iter()
                .find_map(|tok| tok.strip_prefix("REASON="))
                .map(|r| r.to_string());
            return Some(ControlEvent::HsDesc {
                action,
                address,
                auth_type,
                hs_dir,
                reason,
            });
        }
    }
    None
}

fn parse_circuit_line(circ: &str) -> Option<CircuitInfo> {
    let parts: Vec<&str> = circ.split_whitespace().collect();
    if parts.len() < 2 {
        return None;
    }
    let id = parts[0].to_string();
    let status = CircuitStatus::from_tor_str(parts[1]);
    let mut hops = Vec::new();
    let mut purpose = String::new();
    let mut build_flags = Vec::new();
    let mut created_at = String::new();
    let mut socks_username = String::new();
    let mut reason = String::new();
    for part in &parts[2..] {
        if part.starts_with('$') {
            for hop_str in part.split(',') {
                let (fp, nick) = hop_str.split_once('~').unwrap_or((hop_str, ""));
                hops.push(CircuitHop {
                    fingerprint: fp.trim_start_matches('$').to_string(),
                    nickname: nick.to_string(),
                });
            }
        } else if let Some(p) = part.strip_prefix("PURPOSE=") {
            purpose = p.to_string();
        } else if let Some(bf) = part.strip_prefix("BUILD_FLAGS=") {
            build_flags = bf.split(',').map(|s| s.to_string()).collect();
        } else if let Some(tc) = part.strip_prefix("TIME_CREATED=") {
            created_at = tc.replace('T', " ");
        } else if let Some(u) = part.strip_prefix("SOCKS_USERNAME=") {
            socks_username = u.trim_matches('"').to_string();
        } else if let Some(r) = part.strip_prefix("REASON=") {
            reason = r.to_string();
        }
    }
    Some(CircuitInfo {
        id,
        status,
        purpose,
        hops,
        build_flags,
        bytes_read: 0,
        bytes_written: 0,
        circ_bw_read: 0,
        circ_bw_written: 0,
        delivered_read: 0,
        delivered_written: 0,
        created_at,
        socks_username,
        reason,
    })
}

fn parse_stream_line(st: &str) -> Option<StreamInfo> {
    let parts: Vec<&str> = st.split_whitespace().collect();
    if parts.len() < 4 {
        return None;
    }
    let id = parts[0].to_string();
    let status = parts[1].to_string();
    let circuit_id = parts[2].to_string();
    let target = parts[3].to_string();
    let mut purpose = String::new();
    let mut source_addr = String::new();
    let mut socks_username = String::new();
    let mut reason = String::new();
    let mut remote_reason = String::new();
    for part in &parts[4..] {
        if let Some(p) = part.strip_prefix("PURPOSE=") {
            purpose = p.to_string();
        } else if let Some(s) = part.strip_prefix("SOURCE_ADDR=") {
            source_addr = s.to_string();
        } else if let Some(u) = part.strip_prefix("SOCKS_USERNAME=") {
            socks_username = u.trim_matches('"').to_string();
        } else if let Some(r) = part.strip_prefix("REASON=") {
            reason = r.to_string();
        } else if let Some(r) = part.strip_prefix("REMOTE_REASON=") {
            remote_reason = r.to_string();
        }
    }
    Some(StreamInfo {
        id,
        circuit_id,
        status,
        target,
        purpose,
        source_addr,
        protocol: "SOCKS5".to_string(),
        bytes_read: 0,
        bytes_written: 0,
        socks_username,
        reason,
        remote_reason,
        source_app: String::new(),
    })
}

/// Whether Tor refused this stream because it goes to the address of a relay (Tor traffic
/// sent through Tor): closed before it had a circuit, for an IP address, as a protocol
/// violation. The target must be as Tor reported it (not masked).
pub fn is_tor_over_tor_refusal(st: &StreamInfo) -> bool {
    let Some((host, port)) = st.target.rsplit_once(':') else {
        return false;
    };
    st.status == "FAILED"
        && st.circuit_id == "0"
        && st.reason == "TORPROTOCOL"
        && host.trim_matches(['[', ']']).parse::<std::net::IpAddr>().is_ok()
        && port.parse::<u16>().is_ok_and(|p| p != 0)
}

/// Extracts the assigned numeric circuit ID from an `EXTENDED <id>` reply.
pub fn parse_extended_circuit_id(reply_text: &str) -> Option<String> {
    let id = reply_text.trim().strip_prefix("EXTENDED ")?.split_whitespace().next()?;
    is_numeric_id(id).then(|| id.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refused_connection_to_a_relay_is_recognised() {
        let refused = |line: &str| match parse_async_event(line) {
            Some(ControlEvent::Stream(st)) => is_tor_over_tor_refusal(&st),
            _ => false,
        };
        for target in ["192.0.2.1:443", "[2001:db8::1]:443", "2001:db8::1:443"] {
            assert!(refused(&format!("650 STREAM 66 FAILED 0 {target} REASON=TORPROTOCOL CLIENT_PROTOCOL=SOCKS5")), "{target}");
        }
        for line in [
            "650 STREAM 66 NEW 0 192.0.2.1:443 SOURCE_ADDR=127.0.0.1:54082 PURPOSE=USER",
            // Follows FAILED for the same stream.
            "650 STREAM 66 CLOSED 0 192.0.2.1:443 REASON=TORPROTOCOL",
            "650 STREAM 66 FAILED 12 192.0.2.1:443 REASON=TORPROTOCOL",
            "650 STREAM 66 FAILED 0 192.0.2.1:443 REASON=TIMEOUT",
            "650 STREAM 66 FAILED 0 192.0.2.1:0 REASON=TORPROTOCOL",
            "650 STREAM 66 FAILED 0 bad.onion:443 REASON=TORPROTOCOL",
            "650 STREAM 66 FAILED 0 : REASON=TORPROTOCOL",
            "650 STREAM 66 FAILED 0 443 REASON=TORPROTOCOL",
        ] {
            assert!(!refused(line), "{line}");
        }
    }

    #[test]
    fn parses_bw_and_circ_events() {
        match parse_async_event("650 STATUS_CLIENT WARN DANGEROUS_SOCKS PROTOCOL=SOCKS4 ADDRESS=1.2.3.4:443") {
            Some(ControlEvent::Status { kind, severity, action, args }) => {
                assert_eq!((kind.as_str(), severity.as_str(), action.as_str()), ("CLIENT", "WARN", "DANGEROUS_SOCKS"));
                assert_eq!(args, vec![("PROTOCOL".into(), "SOCKS4".into()), ("ADDRESS".into(), "1.2.3.4:443".into())]);
            }
            other => panic!("{other:?}"),
        }
        match parse_async_event("650 STATUS_SERVER ERR BAD_SERVER_DESCRIPTOR DIRAUTH=1.2.3.4:80 REASON=\"bad \\\"x\\\" y\"") {
            Some(ControlEvent::Status { args, .. }) => assert_eq!(args[1], ("REASON".into(), "bad \"x\" y".into())),
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            parse_async_event("650 STATUS_CLIENT NOTICE BOOTSTRAP PROGRESS=50 TAG=loading_descriptors SUMMARY=\"Loading\""),
            Some(ControlEvent::Bootstrap { percent: 50, .. })
        ));
        assert!(matches!(parse_async_event("650 NETWORK_LIVENESS DOWN"), Some(ControlEvent::NetworkLiveness(false))));
        assert!(matches!(parse_async_event("650 GUARD ENTRY $AAAA~nick DOWN"), Some(ControlEvent::Guard { .. })));
        let bw = parse_async_event("650 BW 1024 2048");
        assert!(matches!(
            bw,
            Some(ControlEvent::Bandwidth { rx: 1024, tx: 2048, .. })
        ));

        let circ = parse_async_event("650 CIRC 42 BUILT $AAAA~Guard,$BBBB~Mid,$CCCC~Exit PURPOSE=GENERAL");
        if let Some(ControlEvent::Circuit(c)) = circ {
            assert_eq!(c.id, "42");
            assert_eq!(c.status, CircuitStatus::Built);
            assert_eq!(c.hops.len(), 3);
            assert_eq!(c.purpose, "GENERAL");
        } else {
            panic!("Expected Circuit event");
        }

        let cbw = parse_async_event(
            "650 CIRC_BW ID=42 READ=1024 WRITTEN=512 TIME=2026-12-02T12:00:00.000000 DELIVERED_READ=800 DELIVERED_WRITTEN=400 OVERHEAD_READ=224 OVERHEAD_WRITTEN=112",
        );
        assert!(matches!(
            cbw,
            Some(ControlEvent::CircBw {
                ref id,
                read: 1024,
                written: 512,
                delivered_read: 800,
                delivered_written: 400,
            }) if id == "42"
        ));
    }

    #[test]
    fn parses_hs_desc_events() {
        let up = parse_async_event(
            "650 HS_DESC UPLOADED xlgqhtjgabcdef234567 NO_AUTH $AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA~HsDir1",
        );
        assert!(matches!(
            up,
            Some(ControlEvent::HsDesc {
                ref action,
                ref address,
                ref auth_type,
                ref reason,
                ..
            }) if action == "UPLOADED"
                && address == "xlgqhtjgabcdef234567"
                && auth_type == "NO_AUTH"
                && reason.is_none()
        ));

        let fail = parse_async_event(
            "650 HS_DESC FAILED xlgqhtjgabcdef234567 NO_AUTH $BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB REASON=UPLOAD_REJECTED",
        );
        assert!(matches!(
            fail,
            Some(ControlEvent::HsDesc {
                ref action,
                ref reason,
                ..
            }) if action == "FAILED" && reason.as_deref() == Some("UPLOAD_REJECTED")
        ));
    }

    #[test]
    fn parses_buildtimeout_reasons_and_extended_id() {
        match parse_async_event(
            "650 BUILDTIMEOUT_SET COMPUTED TOTAL_TIMES=25 TIMEOUT_MS=4320 XM=1500 ALPHA=0.25 CUTOFF_QUANTILE=0.8 TIMEOUT_RATE=0.125 CLOSE_MS=18500 CLOSE_RATE=0.05",
        ) {
            Some(ControlEvent::BuildTimeoutSet { kind, timeout_ms, close_ms, timeout_rate }) => {
                assert_eq!(kind, "COMPUTED");
                assert_eq!(timeout_ms, 4320);
                assert_eq!(close_ms, 18500);
                assert!((timeout_rate - 0.125).abs() < 1e-6);
            }
            other => panic!("{other:?}"),
        }
        match parse_async_event("650 CIRC 77 FAILED $AAAA~G BUILD_FLAGS=NEED_CAPACITY REASON=TIMEOUT") {
            Some(ControlEvent::Circuit(c)) => assert_eq!(c.reason, "TIMEOUT"),
            other => panic!("{other:?}"),
        }
        match parse_async_event("650 STREAM 88 FAILED 0 example.org:443 REASON=RESOLVEFAILED") {
            Some(ControlEvent::Stream(s)) => assert_eq!(s.reason, "RESOLVEFAILED"),
            other => panic!("{other:?}"),
        }
        match parse_async_event("650 STREAM 88 DETACHED 7 example.org:443 REASON=END REMOTE_REASON=RESOLVEFAILED") {
            Some(ControlEvent::Stream(s)) => {
                assert_eq!((s.reason.as_str(), s.remote_reason.as_str()), ("END", "RESOLVEFAILED"));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(parse_extended_circuit_id("EXTENDED 412").as_deref(), Some("412"));
        assert_eq!(parse_extended_circuit_id("EXTENDED bad_id"), None);
    }

    /// Runs the client against a fake Tor and returns the line sent for `cmd`.
    async fn line_sent_for(cmd: ControlCommand) -> String {
        use tokio::io::AsyncBufReadExt;
        let server = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = server.local_addr().unwrap().port();
        let (event_tx, _event_rx) = mpsc::channel(16);
        let (cmd_tx, cmd_rx) = mpsc::channel(1);
        let client = tokio::spawn(async move { run_control_client(port, None, None, event_tx, cmd_rx).await });
        let (sock, _) = server.accept().await.unwrap();
        let (r, mut w) = sock.into_split();
        let mut lines = BufReader::new(r).lines();
        for reply in [
            "250-PROTOCOLINFO 1\r\n250-AUTH METHODS=NULL\r\n250 OK\r\n",
            "250 OK\r\n",
            "250 OK\r\n",
            "250-circuit-status=\r\n250-stream-status=\r\n250 OK\r\n",
        ] {
            lines.next_line().await.unwrap().unwrap();
            w.write_all(reply.as_bytes()).await.unwrap();
        }
        cmd_tx.send(cmd).await.unwrap();
        let sent = lines.next_line().await.unwrap().unwrap();
        client.abort();
        sent
    }

    #[tokio::test]
    async fn no_command_for_the_start_is_lost() {
        let mut first: Vec<ControlCommand> = (0..200).map(|_| ControlCommand::Reload).collect();
        first.push(ControlCommand::SetAppIsolation(true, crate::app_isolation::IsoOptions::default()));
        let (tx, mut rx) = command_channel(first, 1);
        assert!(tx.try_send(ControlCommand::NewNym).is_ok());
        let mut got = Vec::new();
        while let Ok(c) = rx.try_recv() {
            got.push(c);
        }
        assert_eq!(got.len(), 202);
        assert!(matches!(got[200], ControlCommand::SetAppIsolation(true, _)));
    }

    #[tokio::test]
    async fn maintenance_commands_use_the_names_tor_accepts() {
        // DROPGUARDS and DROPTIMEOUTS are commands of their own; CLEARDNSCACHE is a signal.
        assert_eq!(line_sent_for(ControlCommand::DropGuards).await, "DROPGUARDS");
        assert_eq!(line_sent_for(ControlCommand::DropTimeouts).await, "DROPTIMEOUTS");
        assert_eq!(line_sent_for(ControlCommand::ClearDnsCache).await, "SIGNAL CLEARDNSCACHE");
    }

    /// Tor keeps `__LeaveStreamsUnattached` when a control connection ends, so streams may
    /// be waiting when the next one starts. Returns the commands sent for them.
    async fn sent_for_streams_left_waiting(isolate: bool) -> Vec<String> {
        use tokio::io::AsyncBufReadExt;
        let server = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = server.local_addr().unwrap().port();
        let (event_tx, _event_rx) = mpsc::channel(64);
        let (cmd_tx, cmd_rx) = mpsc::channel(4);
        cmd_tx
            .send(ControlCommand::SetAppIsolation(isolate, crate::app_isolation::IsoOptions::default()))
            .await
            .unwrap();
        let client = tokio::spawn(async move { run_control_client(port, None, None, event_tx, cmd_rx).await });
        let (sock, _) = server.accept().await.unwrap();
        let (r, mut w) = sock.into_split();
        let mut lines = BufReader::new(r).lines();
        for reply in ["250-PROTOCOLINFO 1\r\n250-AUTH METHODS=NULL\r\n250 OK\r\n", "250 OK\r\n", "250 OK\r\n"] {
            lines.next_line().await.unwrap().unwrap();
            w.write_all(reply.as_bytes()).await.unwrap();
        }
        let mut sent = Vec::new();
        while let Ok(Ok(Some(l))) = tokio::time::timeout(std::time::Duration::from_millis(400), lines.next_line()).await {
            let reply = match l.as_str() {
                // Stream 6 is reported after the list was made, before Tor reads SETCONF.
                "GETINFO circuit-status stream-status" => {
                    "250-circuit-status=\r\n250+stream-status=\r\n4 SUCCEEDED 3 a.com:80\r\n5 NEW 0 a.com:80\r\n.\r\n250 OK\r\n650 STREAM 6 NEW 0 b.com:80 PURPOSE=USER\r\n"
                }
                "EXTENDCIRCUIT 0" => "250 EXTENDED 7\r\n",
                _ => "250 OK\r\n",
            };
            w.write_all(reply.as_bytes()).await.unwrap();
            sent.push(l);
        }
        client.abort();
        sent
    }

    #[tokio::test]
    async fn streams_left_waiting_by_an_earlier_connection_are_not_forgotten() {
        for _ in 0..4 {
            let sent = sent_for_streams_left_waiting(false).await;
            for want in ["ATTACHSTREAM 5 0", "ATTACHSTREAM 6 0"] {
                assert_eq!(sent.iter().filter(|l| *l == want).count(), 1, "{want}: {sent:?}");
            }
            assert!(!sent.iter().any(|l| l.starts_with("ATTACHSTREAM 4")), "{sent:?}");
            // With isolation they wait for a circuit of their program, never one of Tor's choice.
            let sent = sent_for_streams_left_waiting(true).await;
            assert!(sent.iter().any(|l| l == "EXTENDCIRCUIT 0"), "{sent:?}");
            assert!(!sent.iter().any(|l| l.starts_with("ATTACHSTREAM")), "{sent:?}");
        }
    }

    #[tokio::test]
    async fn per_program_isolation_puts_a_new_stream_on_its_programs_circuit() {
        use tokio::io::AsyncBufReadExt;
        let server = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = server.local_addr().unwrap().port();
        let (event_tx, mut event_rx) = mpsc::channel(64);
        let (cmd_tx, cmd_rx) = mpsc::channel(4);
        let client = tokio::spawn(async move { run_control_client(port, None, None, event_tx, cmd_rx).await });
        let (sock, _) = server.accept().await.unwrap();
        let (r, mut w) = sock.into_split();
        let mut lines = BufReader::new(r).lines();
        for reply in [
            "250-PROTOCOLINFO 1\r\n250-AUTH METHODS=NULL\r\n250 OK\r\n",
            "250 OK\r\n",
            "250 OK\r\n",
            "250-circuit-status=\r\n250-stream-status=\r\n250 OK\r\n",
        ] {
            lines.next_line().await.unwrap().unwrap();
            w.write_all(reply.as_bytes()).await.unwrap();
        }
        let lookup: SourceLookup = std::sync::Arc::new(|src: &str| (src == "127.0.0.1:1234").then(|| "C:\\A.exe".to_string()));
        cmd_tx.send(ControlCommand::SetSourceLookup(lookup)).await.unwrap();
        cmd_tx
            .send(ControlCommand::SetAppIsolation(true, crate::app_isolation::IsoOptions::default()))
            .await
            .unwrap();
        let mut next = async || lines.next_line().await.unwrap().unwrap();
        assert_eq!(next().await, "SETCONF __LeaveStreamsUnattached=1");
        w.write_all(b"250 OK\r\n650 STREAM 5 NEW 0 a.com:80 SOURCE_ADDR=127.0.0.1:1234 PURPOSE=USER\r\n").await.unwrap();
        assert_eq!(next().await, "EXTENDCIRCUIT 0");
        w.write_all(b"250 EXTENDED 7\r\n650 CIRC 7 BUILT $AAAA~a,$BBBB~b,$CCCC~c PURPOSE=GENERAL\r\n").await.unwrap();
        assert_eq!(next().await, "GETINFO stream-status");
        w.write_all(b"250+stream-status=\r\n5 NEW 0 a.com:80\r\n.\r\n250 OK\r\n").await.unwrap();
        assert_eq!(next().await, "ATTACHSTREAM 5 7");
        // A stream with SOCKS credentials is left to Tor.
        w.write_all(b"250 OK\r\n650 STREAM 6 NEW 0 b.com:443 SOURCE_ADDR=127.0.0.1:1235 PURPOSE=USER SOCKS_USERNAME=\"b.com\"\r\n").await.unwrap();
        assert_eq!(next().await, "ATTACHSTREAM 6 0");
        // Without isolation, a refused stream makes the next ones wait for the lookup.
        cmd_tx
            .send(ControlCommand::SetAppIsolation(false, crate::app_isolation::IsoOptions::default()))
            .await
            .unwrap();
        w.write_all(b"250 OK\r\n").await.unwrap();
        while next().await != "SETCONF __LeaveStreamsUnattached=0" {}
        w.write_all(b"250 OK\r\n650 STREAM 8 FAILED 0 192.0.2.1:9001 REASON=TORPROTOCOL\r\n").await.unwrap();
        while next().await != "SETCONF __LeaveStreamsUnattached=1" {}
        w.write_all(b"650 STREAM 9 NEW 0 192.0.2.1:9001 SOURCE_ADDR=127.0.0.1:1234 PURPOSE=USER\r\n").await.unwrap();
        assert_eq!(next().await, "ATTACHSTREAM 9 0");
        // The stream event passed on names the program.
        let mut seen = None;
        while let Ok(ev) = event_rx.try_recv() {
            if let ControlEvent::Stream(st) = ev {
                if st.id == "5" {
                    seen = Some(st.source_app);
                }
            }
        }
        assert_eq!(seen.as_deref(), Some("C:\\A.exe"));
        client.abort();
    }
}

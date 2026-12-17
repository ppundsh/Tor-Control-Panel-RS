use serde_json::Value;
use std::collections::HashMap;
use std::time::Duration;

/// Official Tor Project onion services (v3), from <https://onion.torproject.org/>.
/// Onionoo currently has no official v3 onion address, so it is not listed.
pub const TOR_PROJECT_ONIONS: &[(&str, &str)] = &[
    ("www.torproject.org", "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion"),
    ("dist.torproject.org", "scpalcwstkydpa3y7dbpkjs2dtr7zvtvdbyj3dqwkucfrwyixcl5ptqd.onion"),
    ("metrics.torproject.org", "hctxrvjzfpvmzh2jllqhgvvkoepxb4kfzdjm6h7egcwlumggtktiftid.onion"),
    ("bridges.torproject.org", "yq5jjvr7drkjrelzhut7kgclfuro65jjlivyzfmxiq2kyv5lickrl4qd.onion"),
    ("exonerator.torproject.org", "pm46i5h2lfewyx6l7pnicbxhts2sxzacvsbmqiemqaspredf2gm3dpad.onion"),
    ("download.torproject.org", "vczcbkhpkhcywcyuyd7rfhu4bebsyscp2qoeyyvjva3km5py5rpisdid.onion"),
    ("blog.torproject.org", "pzhdfe7jraknpj2qgu5cz2u3i4deuyfwmonvzu5i3nyw4t4bmg7o5pad.onion"),
    ("forum.torproject.org", "v236xhqtyullodhf26szyjepvkbv6iitrhjgrqj4avaoukebkk6n6syd.onion"),
    ("support.torproject.org", "rzuwtpc4wb3xdzrj3yeajsvm3fkq4vbeubm2tdxaqruzzzgs5dwemlad.onion"),
    ("tb-manual.torproject.org", "dsbqrprgkqqifztta6h3w7i2htjhnq7d3qkh3c7gvc35e66rrcv66did.onion"),
    ("community.torproject.org", "xmrhfasfg5suueegrnc4gsgyi2tyclcy5oz7f5drnrodmdtob6t2ioyd.onion"),
    ("gitlab.torproject.org", "eweiibe6tdjsdprb4px6rqrzzcsi22m4koia44kc5pcjr7nec2rlxyad.onion"),
    ("spec.torproject.org", "i3xi5qxvbrngh3g6o7czwjfxwjzigook7zxzjmgwg5b7xnjcn5hzciad.onion"),
    ("onion.torproject.org", "xao2lxsmia2edq2n5zxg6uahx6xox2t7bfjw6b5vdzsxi7ezmqob6qid.onion"),
    ("snowflake.torproject.org", "oljlphash3bpqtrvqpr5gwzrhroziw4mddidi5d2qa4qjejcbrmoypqd.onion"),
    ("tails.net", "tzoz3bensgxyzs7da7lpgsn3a74h7hlbm4wa6ytq2tg6ktd57w22vqqd.onion"),
];

/// Rewrites an `https://<tor project host>/...` URL to its official onion service
/// (`http://<onion>/...`; onion services are end-to-end encrypted by Tor).
/// Returns `None` for hosts without an official v3 onion service.
pub fn tor_project_onion_url(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://"))?;
    let (host, tail) = match rest.find(['/', '?', '#']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let onion = TOR_PROJECT_ONIONS
        .iter()
        .find(|(h, _)| h.eq_ignore_ascii_case(host))
        .map(|(_, o)| *o)?;
    if tail.starts_with('/') {
        Some(format!("http://{onion}{tail}"))
    } else {
        Some(format!("http://{onion}/{tail}"))
    }
}

/// Resolves an outbound URL: when `via_tor` is true and the host has an official
/// `.onion` service, strictly returns the `.onion` URL without clearnet fallback.
/// Hosts without an official v3 `.onion` keep their original URL.
pub fn resolve_tor_url(url: &str, via_tor: bool) -> String {
    if via_tor {
        if let Some(onion) = tor_project_onion_url(url) {
            return onion;
        }
    }
    url.to_string()
}

/// Official v3 onion host used for diagnostics Time-To-First-Byte checks (`www.torproject.org`).
pub const OFFICIAL_ONION_PROBE_HOST: &str =
    "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";

/// Outcome of a Time-To-First-Byte (TTFB) measurement over Tor SOCKS5.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TtfbResult {
    pub host: String,
    pub connect_ms: u64,
    pub ttfb_ms: u64,
    pub status_code: Option<u16>,
}

fn read_exact_cancellable(
    stream: &mut std::net::TcpStream,
    buf: &mut [u8],
    cancel: &std::sync::atomic::AtomicBool,
    deadline: std::time::Instant,
) -> Result<(), String> {
    use std::io::{ErrorKind, Read};
    use std::sync::atomic::Ordering;

    let mut off = 0;
    while off < buf.len() {
        if cancel.load(Ordering::Relaxed) {
            return Err("CANCELLED".to_string());
        }
        if std::time::Instant::now() >= deadline {
            return Err("TIMEOUT".to_string());
        }
        match stream.read(&mut buf[off..]) {
            Ok(0) => return Err("unexpected EOF from SOCKS5".to_string()),
            Ok(n) => off += n,
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) =>
            {
                continue
            }
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(())
}

fn read_some_cancellable(
    stream: &mut std::net::TcpStream,
    buf: &mut [u8],
    cancel: &std::sync::atomic::AtomicBool,
    deadline: std::time::Instant,
) -> Result<usize, String> {
    use std::io::{ErrorKind, Read};
    use std::sync::atomic::Ordering;

    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err("CANCELLED".to_string());
        }
        if std::time::Instant::now() >= deadline {
            return Err("TIMEOUT".to_string());
        }
        match stream.read(buf) {
            Ok(n) => return Ok(n),
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) =>
            {
                continue
            }
            Err(e) => return Err(e.to_string()),
        }
    }
}

fn parse_http_status_code(bytes: &[u8]) -> Option<u16> {
    let line_end = bytes
        .iter()
        .position(|&b| b == b'\r' || b == b'\n')
        .unwrap_or(bytes.len());
    let line = std::str::from_utf8(&bytes[..line_end]).ok()?;
    let rest = line.strip_prefix("HTTP/")?;
    let mut parts = rest.split_whitespace();
    let _ver = parts.next()?;
    let code_str = parts.next()?;
    if code_str.len() == 3 && code_str.bytes().all(|b| b.is_ascii_digit()) {
        code_str.parse::<u16>().ok()
    } else {
        None
    }
}

/// Opens a connection to `host:port` through Tor's local SOCKS5 port, isolated by
/// `socks_user` (`IsolateSOCKSAuth`). Returns the stream, the time the CONNECT took
/// (circuit and connection to the destination) and when it was sent.
fn socks5_connect(
    host: &str,
    port: u16,
    socks_port: u16,
    socks_user: &str,
    deadline: std::time::Instant,
    cancel: &std::sync::atomic::AtomicBool,
) -> Result<(std::net::TcpStream, u64, std::time::Instant), String> {
    use std::io::Write;
    use std::net::{SocketAddr, TcpStream};
    use std::sync::atomic::Ordering;
    use std::time::Instant;

    if socks_port == 0 {
        return Err("SOCKS5 port is disabled".to_string());
    }
    if socks_user.is_empty() || socks_user.len() > 255 {
        return Err("invalid SOCKS isolation username".to_string());
    }
    if cancel.load(Ordering::Relaxed) {
        return Err("CANCELLED".to_string());
    }

    let addr = SocketAddr::from(([127, 0, 0, 1], socks_port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| format!("SOCKS5 connect failed: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_millis(250)))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;

    // 1. Greeting: version 5, 1 method: username/password (0x02) for circuit isolation
    stream.write_all(&[5, 1, 2]).map_err(|e| e.to_string())?;
    let mut method_rep = [0u8; 2];
    read_exact_cancellable(&mut stream, &mut method_rep, cancel, deadline)?;
    if method_rep != [5, 2] {
        return Err("SOCKS5 auth method refused".to_string());
    }

    // 2. RFC 1929 subnegotiation
    let (u, p) = (socks_user.as_bytes(), b"x");
    let mut auth = Vec::with_capacity(3 + u.len() + p.len());
    auth.push(1);
    auth.push(u.len() as u8);
    auth.extend_from_slice(u);
    auth.push(p.len() as u8);
    auth.extend_from_slice(p);
    stream.write_all(&auth).map_err(|e| e.to_string())?;
    let mut auth_rep = [0u8; 2];
    read_exact_cancellable(&mut stream, &mut auth_rep, cancel, deadline)?;
    if auth_rep[1] != 0 {
        return Err("SOCKS5 auth failed".to_string());
    }

    // 3. SOCKS5 CONNECT host:port
    let t_start = Instant::now();
    let hb = host.as_bytes();
    let mut req = Vec::with_capacity(7 + hb.len());
    req.extend_from_slice(&[5, 1, 0, 3, hb.len() as u8]);
    req.extend_from_slice(hb);
    req.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&req).map_err(|e| e.to_string())?;

    let mut hdr = [0u8; 4];
    read_exact_cancellable(&mut stream, &mut hdr, cancel, deadline)?;
    if hdr[0] != 5 {
        return Err("invalid SOCKS5 reply version".to_string());
    }
    if hdr[1] != 0 {
        return Err(format!("SOCKS5 error 0x{:02X}", hdr[1]));
    }
    match hdr[3] {
        1 => {
            let mut drain = [0u8; 6];
            read_exact_cancellable(&mut stream, &mut drain, cancel, deadline)?;
        }
        3 => {
            let mut lbuf = [0u8; 1];
            read_exact_cancellable(&mut stream, &mut lbuf, cancel, deadline)?;
            let mut drain = vec![0u8; usize::from(lbuf[0]) + 2];
            read_exact_cancellable(&mut stream, &mut drain, cancel, deadline)?;
        }
        4 => {
            let mut drain = [0u8; 18];
            read_exact_cancellable(&mut stream, &mut drain, cancel, deadline)?;
        }
        other => return Err(format!("unsupported SOCKS5 ATYP {other}")),
    }
    Ok((stream, t_start.elapsed().as_millis() as u64, t_start))
}

fn head_request(host: &str) -> String {
    format!("HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: tor-control-panel-rs\r\nConnection: close\r\n\r\n")
}

/// Whether `host` is a plain DNS name (letters, digits, '-' and '.'; at least one dot;
/// not an IP address), at most 253 characters.
fn is_dns_name(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.contains('.')
        && host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        && host.parse::<std::net::IpAddr>().is_err()
        && host.split('.').all(|l| !l.is_empty() && l.len() <= 63)
}

/// Measures Time-To-First-Byte (`HEAD /` on port 80) to an official `.onion` host via
/// Tor's local SOCKS5 port using username/password isolation (`IsolateSOCKSAuth`).
pub fn measure_onion_ttfb(
    host: &str,
    socks_port: u16,
    socks_user: &str,
    timeout: Duration,
    cancel: &std::sync::atomic::AtomicBool,
) -> Result<TtfbResult, String> {
    use std::io::Write;

    let clean_host = host.trim();
    if clean_host.is_empty()
        || clean_host.len() > 255
        || !clean_host.to_ascii_lowercase().ends_with(".onion")
        || clean_host
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err("only .onion hosts are allowed".to_string());
    }
    let deadline = std::time::Instant::now() + timeout;
    let (mut stream, connect_ms, t_start) = socks5_connect(clean_host, 80, socks_port, socks_user, deadline, cancel)?;

    // Send a lightweight HEAD / request and measure time to first byte.
    stream
        .write_all(head_request(clean_host).as_bytes())
        .map_err(|e| e.to_string())?;

    let mut first_buf = [0u8; 256];
    let n = read_some_cancellable(&mut stream, &mut first_buf, cancel, deadline)?;
    if n == 0 {
        return Err("empty HTTP response".to_string());
    }
    let ttfb_ms = t_start.elapsed().as_millis() as u64;
    let status_code = parse_http_status_code(&first_buf[..n]);

    Ok(TtfbResult {
        host: clean_host.to_string(),
        connect_ms,
        ttfb_ms,
        status_code,
    })
}

/// Host of the clearnet comparison in the diagnostics speed test (reached through an
/// exit relay, the same site as [`OFFICIAL_ONION_PROBE_HOST`]).
pub const WEB_PROBE_HOST: &str = "www.torproject.org";

/// Measures Time-To-First-Byte (`HEAD /` over HTTPS on port 443) to a clearnet host
/// through Tor's local SOCKS5 port (an exit relay connects to the site), isolated by
/// `socks_user`. `connect_ms` is the circuit and the exit's connection to the site;
/// `ttfb_ms` also includes the TLS handshake. The certificate is checked against the
/// built-in root store.
pub fn measure_web_ttfb(
    host: &str,
    socks_port: u16,
    socks_user: &str,
    timeout: Duration,
    cancel: &std::sync::atomic::AtomicBool,
) -> Result<TtfbResult, String> {
    use std::io::{ErrorKind, Read, Write};
    use std::sync::atomic::Ordering;
    use ureq::rustls;

    let clean_host = host.trim();
    if !is_dns_name(clean_host) || clean_host.to_ascii_lowercase().ends_with(".onion") {
        return Err("only clearnet host names are allowed".to_string());
    }
    let deadline = std::time::Instant::now() + timeout;
    let (mut stream, connect_ms, t_start) = socks5_connect(clean_host, 443, socks_port, socks_user, deadline, cancel)?;

    let name = rustls::pki_types::ServerName::try_from(clean_host.to_string()).map_err(|e| format!("TLS: {e}"))?;
    let mut tls = rustls::ClientConnection::new(tls_client_config()?, name).map_err(|e| format!("TLS: {e}"))?;
    let check = || -> Result<(), String> {
        if cancel.load(Ordering::Relaxed) {
            return Err("CANCELLED".to_string());
        }
        if std::time::Instant::now() >= deadline {
            return Err("TIMEOUT".to_string());
        }
        Ok(())
    };
    let waiting = |e: &std::io::Error| matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted);
    while tls.is_handshaking() {
        check()?;
        match tls.complete_io(&mut stream) {
            Ok((0, 0)) if tls.is_handshaking() => return Err("TLS: connection closed".to_string()),
            Ok(_) => {}
            Err(e) if waiting(&e) => {}
            Err(e) => return Err(format!("TLS: {e}")),
        }
    }
    tls.writer()
        .write_all(head_request(clean_host).as_bytes())
        .map_err(|e| format!("TLS: {e}"))?;
    while tls.wants_write() {
        check()?;
        match tls.write_tls(&mut stream) {
            Ok(_) => {}
            Err(e) if waiting(&e) => {}
            Err(e) => return Err(format!("TLS: {e}")),
        }
    }
    let mut first_buf = [0u8; 256];
    let n = loop {
        check()?;
        match rustls::Stream::new(&mut tls, &mut stream).read(&mut first_buf) {
            Ok(0) => return Err("empty HTTP response".to_string()),
            Ok(n) => break n,
            Err(e) if waiting(&e) => {}
            Err(e) => return Err(format!("TLS: {e}")),
        }
    };
    let ttfb_ms = t_start.elapsed().as_millis() as u64;
    Ok(TtfbResult {
        host: clean_host.to_string(),
        connect_ms,
        ttfb_ms,
        status_code: parse_http_status_code(&first_buf[..n]),
    })
}

/// Converts either a 40-character hex fingerprint (with optional `$`) or a
/// 27/28-character consensus Base64 identity into canonical 40-char uppercase HEX.
pub fn fingerprint_to_hex40(fp: &str) -> Option<String> {
    let s = fp.trim().trim_start_matches('$').trim();
    if s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Some(s.to_ascii_uppercase());
    }
    let clean = s.trim_end_matches('=');
    if clean.len() < 26 || clean.len() > 28 {
        return None;
    }
    let mut bytes = Vec::with_capacity(20);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in clean.bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    if bytes.len() != 20 {
        return None;
    }
    let mut out = String::with_capacity(40);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02X}");
    }
    Some(out)
}

/// Relay Search details URL for a 40-char HEX fingerprint.
pub fn relay_details_url(hex_fp: &str) -> String {
    let clean = hex_fp.trim().trim_start_matches('$').to_ascii_uppercase();
    format!("https://metrics.torproject.org/rs.html#details/{clean}")
}

/// Computes Tor's SHA-1 hashed bridge fingerprint (40 uppercase hex chars) from a
/// 40-char hex or Base64 identity fingerprint, used for public Tor Metrics lookups.
pub fn bridge_hashed_fingerprint(fp: &str) -> Option<String> {
    use sha1::Digest as _;
    let hex40 = fingerprint_to_hex40(fp)?;
    let raw = hex::decode(&hex40).ok()?;
    if raw.len() != 20 {
        return None;
    }
    let digest = sha1::Sha1::digest(&raw);
    Some(hex::encode_upper(digest))
}

/// Relay Search details URL for a bridge via its SHA-1 hashed fingerprint.
pub fn bridge_metrics_url(fp: &str) -> Option<String> {
    Some(format!(
        "https://metrics.torproject.org/rs.html#details/{}",
        bridge_hashed_fingerprint(fp)?
    ))
}

/// Relay Search general query URL (e.g. IP address or nickname).
pub fn relay_search_url(query: &str) -> String {
    let encoded = query.trim().replace(' ', "%20");
    format!("https://metrics.torproject.org/rs.html#search/{encoded}")
}

/// Relay Search country query URL (`country:<cc>`).
pub fn relay_search_country_url(cc: &str) -> String {
    format!(
        "https://metrics.torproject.org/rs.html#search/country:{}",
        cc.trim().to_ascii_lowercase()
    )
}

/// Relay Search exit relays by country URL (`flag:exit country:<cc>`).
pub fn relay_search_country_exits_url(cc: &str) -> String {
    format!(
        "https://metrics.torproject.org/rs.html#search/flag:exit%20country:{}",
        cc.trim().to_ascii_lowercase()
    )
}

/// Relay Search family query URL (`family:<hex_fp>`).
pub fn relay_search_family_url(hex_fp: &str) -> String {
    let clean = hex_fp.trim().trim_start_matches('$').to_ascii_uppercase();
    format!("https://metrics.torproject.org/rs.html#search/family:{clean}")
}

/// Relay Search AS query URL (`as:AS12345`).
pub fn relay_search_as_url(asn: &str) -> String {
    let trimmed = asn.trim();
    let norm = if trimmed.to_ascii_uppercase().starts_with("AS") {
        trimmed.to_ascii_uppercase()
    } else {
        format!("AS{trimmed}")
    };
    format!("https://metrics.torproject.org/rs.html#search/as:{norm}")
}

/// Relay Search country consensus weight aggregation URL.
pub fn aggregate_country_url() -> &'static str {
    "https://metrics.torproject.org/rs.html#aggregate/cc"
}

/// Relay Search ASN concentration aggregation URL.
pub fn aggregate_as_url() -> &'static str {
    "https://metrics.torproject.org/rs.html#aggregate/as"
}

/// Tor Metrics country direct relay users & censorship trend URL.
pub fn country_relay_users_url(cc: &str) -> String {
    format!(
        "https://metrics.torproject.org/userstats-relay-country.html?country={}",
        cc.trim().to_ascii_lowercase()
    )
}

/// Tor Metrics country bridge users & PT trend URL.
pub fn country_bridge_users_url(cc: &str) -> String {
    format!(
        "https://metrics.torproject.org/userstats-bridge-country.html?country={}",
        cc.trim().to_ascii_lowercase()
    )
}

/// ExoneraTor historical Tor exit IP verification URL (`date_utc` defaults to today UTC).
pub fn exonerator_url(ip: &str, date_utc: Option<&str>) -> String {
    let date = date_utc
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| crate::clock::format(crate::clock::now_utc(), "%Y-%m-%d"));
    format!(
        "https://metrics.torproject.org/exonerator.html?ip={}&timestamp={date}",
        ip.trim()
    )
}

/// Detailed relay intelligence fetched from Tor Onionoo API.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct OnionooRelayIntel {
    pub fingerprint: String,
    pub nickname: String,
    pub as_number: Option<String>,
    pub as_name: Option<String>,
    pub contact: Option<String>,
    pub platform: Option<String>,
    pub first_seen: Option<String>,
    pub last_restarted: Option<String>,
    pub recommended_version: Option<bool>,
    pub observed_bandwidth_bps: Option<u64>,
    pub advertised_bandwidth_bps: Option<u64>,
    pub consensus_weight_fraction: Option<f64>,
    /// Chance of being picked as guard / middle / exit (Onionoo's path-selection
    /// estimate from the consensus weights).
    pub guard_probability: Option<f64>,
    pub middle_probability: Option<f64>,
    pub exit_probability: Option<f64>,
    /// Country code by Onionoo's GeoIP (lower case).
    pub country: Option<String>,
    /// GeoIP position and city of the relay's address (Onionoo; missing when the
    /// GeoIP database has none). Approximate: often the data centre's area.
    pub latitude: Option<f32>,
    pub longitude: Option<f32>,
    pub city: Option<String>,
    /// Family, kept compact (members are not stored: large families made the member
    /// lists one of the biggest things in memory): number of effective members (not
    /// counting this relay), number of alleged ones, and a key shared by the family
    /// (the smallest fingerprint of the relay and its effective members).
    pub family_effective: u32,
    pub family_alleged: u32,
    pub family_key: Option<String>,
    pub exit_policy_summary: Option<String>,
    /// 1-month uptime as shown (daily values, oldest first): the local record from
    /// Tor's consensuses, with the Onionoo baseline for days not observed. Worked out
    /// again after loading, so it is not written to the cache file.
    #[serde(skip_serializing)]
    pub uptime_1_month: Vec<f32>,
    /// Onionoo's own 1-month uptime graph from the baseline download.
    pub uptime_onionoo: Vec<f32>,
}

fn opt_nonempty_str(v: &Value, key: &str) -> Option<String> {
    v.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn string_array(v: &Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn format_exit_policy_summary(summary: &Value) -> Option<String> {
    let obj = summary.as_object()?;
    let mut parts = Vec::new();
    for (kind, label) in [("accept", "Accept"), ("reject", "Reject")] {
        if let Some(arr) = obj.get(kind).and_then(Value::as_array) {
            let ports: Vec<&str> = arr.iter().filter_map(Value::as_str).collect();
            if !ports.is_empty() {
                parts.push(format!("{label}: {}", ports.join(", ")));
            }
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" | "))
    }
}

/// At most 30 values (one per day): Onionoo's 1-month graph has one value per 4 hours,
/// six times more than the daily view needs.
pub fn daily_points(v: &[f32]) -> Vec<f32> {
    const DAYS: usize = 30;
    let v: Vec<f32> = v.iter().copied().filter(|x| x.is_finite()).collect();
    if v.len() <= DAYS {
        return v;
    }
    (0..DAYS)
        .map(|d| {
            let a = d * v.len() / DAYS;
            let b = ((d + 1) * v.len() / DAYS).max(a + 1);
            v[a..b].iter().sum::<f32>() / (b - a) as f32
        })
        .collect()
}

/// Effective / alleged member counts and the family key from member lists.
pub fn family_summary(self_hex: &str, effective: &[String], alleged: &[String]) -> (u32, u32, Option<String>) {
    let me = self_hex.to_ascii_uppercase();
    let eff: Vec<String> = effective.iter().filter_map(|f| fingerprint_to_hex40(f)).filter(|h| *h != me).collect();
    let all = alleged.iter().filter_map(|f| fingerprint_to_hex40(f)).filter(|h| *h != me).count();
    let key = if eff.is_empty() {
        None
    } else {
        eff.iter().chain(std::iter::once(&me)).min().cloned()
    };
    (eff.len() as u32, all as u32, key)
}

fn parse_onionoo_relay_value(relay: &Value) -> OnionooRelayIntel {
    let fp_hex = opt_nonempty_str(relay, "fingerprint").and_then(|f| fingerprint_to_hex40(&f)).unwrap_or_default();
    let (family_effective, family_alleged, family_key) = family_summary(
        &fp_hex,
        &string_array(relay, "effective_family"),
        &string_array(relay, "alleged_family"),
    );

    OnionooRelayIntel {
        fingerprint: opt_nonempty_str(relay, "fingerprint").unwrap_or_default(),
        nickname: opt_nonempty_str(relay, "nickname").unwrap_or_default(),
        as_number: opt_nonempty_str(relay, "as"),
        as_name: opt_nonempty_str(relay, "as_name"),
        contact: opt_nonempty_str(relay, "contact"),
        platform: opt_nonempty_str(relay, "platform"),
        first_seen: opt_nonempty_str(relay, "first_seen"),
        last_restarted: opt_nonempty_str(relay, "last_restarted"),
        recommended_version: relay.get("recommended_version").and_then(Value::as_bool),
        observed_bandwidth_bps: relay.get("observed_bandwidth").and_then(Value::as_u64),
        advertised_bandwidth_bps: relay.get("advertised_bandwidth").and_then(Value::as_u64),
        consensus_weight_fraction: relay.get("consensus_weight_fraction").and_then(Value::as_f64),
        guard_probability: relay.get("guard_probability").and_then(Value::as_f64),
        middle_probability: relay.get("middle_probability").and_then(Value::as_f64),
        exit_probability: relay.get("exit_probability").and_then(Value::as_f64),
        country: opt_nonempty_str(relay, "country").map(|c| c.to_ascii_lowercase()),
        latitude: relay.get("latitude").and_then(Value::as_f64).map(|v| v as f32).filter(|v| v.is_finite() && v.abs() <= 90.0),
        longitude: relay.get("longitude").and_then(Value::as_f64).map(|v| v as f32).filter(|v| v.is_finite() && v.abs() <= 180.0),
        city: opt_nonempty_str(relay, "city_name").map(|c| c.chars().filter(|ch| !ch.is_control()).take(64).collect()),
        family_effective,
        family_alleged,
        family_key,
        exit_policy_summary: relay
            .get("exit_policy_summary")
            .and_then(format_exit_policy_summary),
        uptime_1_month: Vec::new(),
        uptime_onionoo: Vec::new(),
    }
}

/// Parses a multi-relay Onionoo `/details` JSON response keyed by uppercase 40-char HEX fingerprint.
pub fn parse_onionoo_batch_details_json(body: &str) -> Result<HashMap<String, OnionooRelayIntel>, String> {
    let root: Value = serde_json::from_str(body).map_err(|e| crate::trf!("core.metrics.failed_parse_onionoo_json", e = e))?;
    let relays = root
        .get("relays")
        .and_then(Value::as_array)
        .ok_or_else(|| crate::i18n::tr("core.metrics.onionoo_response_has_no_relays_array").to_string())?;
    let mut map = HashMap::with_capacity(relays.len());
    for relay in relays {
        let intel = parse_onionoo_relay_value(relay);
        if let Some(hex) = fingerprint_to_hex40(&intel.fingerprint) {
            map.insert(hex, intel);
        }
    }
    Ok(map)
}

/// Builds the HTTP agent for Onionoo. With `socks_proxy` set (e.g.
/// `socks5://127.0.0.1:9050`) both the connection and the DNS lookup go through Tor and
/// there is never a direct fallback.
fn onionoo_agent(timeout_secs: u64, socks_proxy: Option<&str>) -> Result<ureq::Agent, String> {
    onionoo_agent_counted(timeout_secs, socks_proxy, None)
}

/// Raw bytes received on a connection (TLS records, before decryption and before
/// gzip is unpacked): what the download really costs on the network.
#[derive(Debug)]
struct CountingIo {
    inner: Box<dyn ureq::ReadWrite>,
    wire: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl std::io::Read for CountingIo {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.wire.fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
        Ok(n)
    }
}

impl std::io::Write for CountingIo {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.inner.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

impl ureq::ReadWrite for CountingIo {
    fn socket(&self) -> Option<&std::net::TcpStream> {
        self.inner.socket()
    }
}

/// The same rustls setup ureq uses by default, with the connection wrapped in
/// [`CountingIo`].
struct CountingTls {
    config: std::sync::Arc<ureq::rustls::ClientConfig>,
    wire: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl ureq::TlsConnector for CountingTls {
    fn connect(&self, dns_name: &str, io: Box<dyn ureq::ReadWrite>) -> Result<Box<dyn ureq::ReadWrite>, ureq::Error> {
        let counted: Box<dyn ureq::ReadWrite> = Box::new(CountingIo { inner: io, wire: self.wire.clone() });
        self.config.connect(dns_name, counted)
    }
}

/// The rustls setup ureq uses by default (built-in root store, TLS 1.2 and 1.3).
fn tls_client_config() -> Result<std::sync::Arc<ureq::rustls::ClientConfig>, String> {
    use ureq::rustls;
    let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    let config = rustls::ClientConfig::builder_with_provider(rustls::crypto::ring::default_provider().into())
        .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(std::sync::Arc::new(config))
}

fn counting_tls(wire: std::sync::Arc<std::sync::atomic::AtomicU64>) -> Result<CountingTls, String> {
    Ok(CountingTls { config: tls_client_config()?, wire })
}

fn onionoo_agent_counted(
    timeout_secs: u64,
    socks_proxy: Option<&str>,
    wire: Option<std::sync::Arc<std::sync::atomic::AtomicU64>>,
) -> Result<ureq::Agent, String> {
    let mut builder = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(if socks_proxy.is_some() {
            timeout_secs * 4
        } else {
            timeout_secs
        }))
        .user_agent(concat!("tor-control-panel-rs/", env!("CARGO_PKG_VERSION")));
    if let Some(p) = socks_proxy {
        let proxy = ureq::Proxy::new(p).map_err(|e| crate::trf!("core.metrics.invalid_onionoo_proxy_setting", e = e))?;
        builder = builder.proxy(proxy);
    }
    if let Some(w) = wire {
        builder = builder.tls_connector(std::sync::Arc::new(counting_tls(w)?));
    }
    Ok(builder.build())
}

/// The relays to look up, mixed with random decoys from `pool` (three times as many,
/// at least 12) and shuffled.
pub fn mix_with_decoys(wanted: &[String], mut pool: Vec<String>) -> Vec<String> {
    use rand::seq::SliceRandom;
    let mut rng = rand::thread_rng();
    pool.retain(|h| !wanted.contains(h));
    pool.shuffle(&mut rng);
    let n = (wanted.len() * 3).max(12);
    let mut ask: Vec<String> = wanted.iter().cloned().chain(pool.into_iter().take(n)).collect();
    ask.shuffle(&mut rng);
    ask
}

/// Looks up the given relays together with random decoys (`fps` already mixed and
/// shuffled by the caller): one `details?lookup=a,b,c…` request, so the answer cannot
/// tell which of the relays was wanted.
pub fn fetch_onionoo_lookup(fps: &[String], socks_proxy: Option<&str>, with_family: bool) -> Result<HashMap<String, OnionooRelayIntel>, String> {
    let list: Vec<String> = fps.iter().filter_map(|f| fingerprint_to_hex40(f)).collect();
    if list.is_empty() {
        return Ok(HashMap::new());
    }
    let via_tor = socks_proxy.is_some();
    let agent = onionoo_agent(60, socks_proxy)?;
    let family = if with_family { ONIONOO_FAMILY_FIELDS } else { "" };
    let url = resolve_tor_url(
        &format!(
            "https://onionoo.torproject.org/details?lookup={}&fields={ONIONOO_FULL_FIELDS}{family}",
            list.join(",")
        ),
        via_tor,
    );
    let resp = agent
        .get(&url)
        .call()
        .map_err(|e| crate::trf!("core.metrics.onionoo_batch_request_failed", e = short_ureq_error(&e)))?;
    let body = read_capped_counted(resp, 8 * 1024 * 1024, None)?;
    parse_onionoo_batch_details_json(&body)
}

/// Fields requested for the full relay list (keeps the download small).
const ONIONOO_FULL_FIELDS: &str = "fingerprint,nickname,as,as_name,contact,platform,first_seen,last_restarted,\
recommended_version,observed_bandwidth,advertised_bandwidth,consensus_weight_fraction,\
guard_probability,middle_probability,exit_probability,country,latitude,longitude,city_name,exit_policy_summary";
/// Family fields: every relay lists every member of its family, so large families make
/// up most of the details document. Left out when Tor's own directory data supplies
/// the families (see [`crate::tor_family`]).
const ONIONOO_FAMILY_FIELDS: &str = ",effective_family,alleged_family";

/// Largest Onionoo response read (after decompression).
const ONIONOO_FULL_MAX_BYTES: u64 = 96 * 1024 * 1024;


/// Like [`read_capped`], counting the bytes into `progress`.
fn read_capped_counted(resp: ureq::Response, cap: u64, progress: Option<&OnionooProgress>) -> Result<String, String> {
    use std::io::Read;
    let mut buf = Vec::new();
    CountingReader { inner: resp.into_reader().take(cap + 1), n: 0, progress }
        .read_to_end(&mut buf)
        .map_err(|e| crate::trf!("core.metrics.failed_read_onionoo_batch_response", e = e))?;
    if buf.len() as u64 > cap {
        return Err(crate::i18n::tr("core.metrics.onionoo_response_too_large").to_string());
    }
    String::from_utf8(buf).map_err(|e| crate::trf!("core.metrics.failed_read_onionoo_batch_response", e = e))
}

/// What to download from Onionoo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnionooScope {
    /// Every running relay.
    All,
    /// Running relays first seen within the last `n` days (new relays). The caller
    /// picks `n` at random and wider than needed, so the request does not reveal when
    /// the last full download happened.
    FirstSeenDays(u32),
    /// Only the 1-month uptime of every running relay (the starting data for the
    /// uptime column), without the relay details.
    Uptime,
}

/// Day range for a "newly listed relays" request when the last complete list is
/// `behind_days` old: random and wider than needed (at least 3 days, up to 7 more),
/// so the request does not tell when the last complete list was fetched.
pub fn random_new_relay_days(behind_days: u32) -> u32 {
    let low = behind_days.max(3);
    rand::Rng::gen_range(&mut rand::thread_rng(), low..=low + 7)
}

/// Result of [`fetch_onionoo_full_intel`].
pub struct OnionooFullList {
    /// None: unchanged since `if_modified_since` (HTTP 304).
    pub relays: Option<HashMap<String, OnionooRelayIntel>>,
    /// Bytes downloaded (after decompression).
    pub bytes: u64,
    /// `Last-Modified` of the details document, for the next conditional request.
    pub last_modified: Option<String>,
    pub scope: OnionooScope,
    /// Why the uptime document could not be used (details were still loaded).
    pub uptime_error: Option<String>,
    /// The uptime pages were requested this time.
    pub uptime_fetched: bool,
    /// The family fields were requested this time.
    pub family_fetched: bool,
    /// Bytes received on the network (compressed, including TLS).
    pub wire_bytes: u64,
    /// The details part alone: unpacked size and bytes received (the rest is uptime).
    pub details_bytes: u64,
    pub details_wire_bytes: u64,
}

/// What to include in a complete download besides the relay details.
#[derive(Debug, Clone, Copy)]
pub struct OnionooFetchOpts {
    /// Download the 1-month uptime (large; changes slowly). Always on for
    /// [`OnionooScope::Uptime`], which downloads nothing else.
    pub with_uptime: bool,
    /// Running relays expected (for the page count of an uptime-only download).
    pub expected_relays: usize,
    /// Ask Onionoo for the family fields (not needed when Tor supplies them).
    pub with_family: bool,
}

/// The parts of Onionoo's uptime document that are kept: 1-month history per relay.
/// Read as a stream, so the large document (every history of every relay) never
/// sits in memory as a whole.
#[derive(serde::Deserialize)]
struct UptimeDoc {
    relays: Vec<UptimeRelay>,
}

#[derive(serde::Deserialize)]
struct UptimeRelay {
    fingerprint: String,
    #[serde(default)]
    uptime: Option<UptimeHistories>,
}

#[derive(serde::Deserialize)]
struct UptimeHistories {
    #[serde(rename = "1_month", default)]
    one_month: Option<UptimeGraph>,
}

#[derive(serde::Deserialize)]
struct UptimeGraph {
    #[serde(default)]
    factor: f64,
    #[serde(default)]
    values: Vec<Option<f64>>,
}

/// Largest uptime page read (after decompression).
const ONIONOO_UPTIME_MAX_BYTES: u64 = 256 * 1024 * 1024;
/// Relays per uptime request. The uptime document has no field filter; small pages
/// keep each transfer short, so a dropped connection only costs one page.
const ONIONOO_UPTIME_PAGE: usize = 1000;
/// Attempts per request when the connection drops or times out.
const ONIONOO_ATTEMPTS: u32 = 3;

/// Which part of a complete Onionoo download is running.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnionooStage {
    Details,
    Uptime,
}

/// Something worth a log line during a download.
#[derive(Debug, Clone)]
pub enum OnionooNote {
    /// A request failed and will be tried again after `wait_secs`.
    Retry { stage: OnionooStage, page: u32, attempt: u32, wait_secs: u64, error: String },
    /// The relay details are in; the uptime pages start next.
    DetailsDone { relays: usize, bytes: u64, uptime_next: bool },
    /// One uptime page merged.
    UptimePage { page: u32, relays: usize },
}

/// Live progress of a complete Onionoo download, shared with the GUI thread.
#[derive(Debug, Default)]
pub struct OnionooProgress {
    /// 0 = details, 1 = uptime.
    stage: std::sync::atomic::AtomicU8,
    /// Bytes of the current request (after decompression).
    stage_bytes: std::sync::atomic::AtomicU64,
    /// Bytes of every finished request.
    done_bytes: std::sync::atomic::AtomicU64,
    /// Current uptime page (1-based) and pages expected.
    page: std::sync::atomic::AtomicU32,
    pages: std::sync::atomic::AtomicU32,
    notes: std::sync::Mutex<Vec<OnionooNote>>,
    /// Bytes received on the network (compressed, including TLS).
    wire: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

/// A copy of [`OnionooProgress`] for drawing.
#[derive(Debug, Clone, Copy)]
pub struct OnionooProgressSnapshot {
    pub stage: OnionooStage,
    pub stage_bytes: u64,
    pub total_bytes: u64,
    pub wire_bytes: u64,
    pub page: u32,
    pub pages: u32,
}

impl OnionooProgress {
    pub fn snapshot(&self) -> OnionooProgressSnapshot {
        use std::sync::atomic::Ordering::Relaxed;
        let stage_bytes = self.stage_bytes.load(Relaxed);
        OnionooProgressSnapshot {
            stage: if self.stage.load(Relaxed) == 0 { OnionooStage::Details } else { OnionooStage::Uptime },
            stage_bytes,
            total_bytes: self.done_bytes.load(Relaxed) + stage_bytes,
            wire_bytes: self.wire.load(Relaxed),
            page: self.page.load(Relaxed),
            pages: self.pages.load(Relaxed),
        }
    }

    /// Takes the log-worthy events since the last call.
    pub fn take_notes(&self) -> Vec<OnionooNote> {
        self.notes.lock().map(|mut v| std::mem::take(&mut *v)).unwrap_or_default()
    }

    fn note(&self, n: OnionooNote) {
        if let Ok(mut v) = self.notes.lock() {
            if v.len() < 200 {
                v.push(n);
            }
        }
    }

    fn begin(&self, stage: OnionooStage, page: u32) {
        use std::sync::atomic::Ordering::Relaxed;
        self.stage.store(u8::from(stage == OnionooStage::Uptime), Relaxed);
        self.stage_bytes.store(0, Relaxed);
        self.page.store(page, Relaxed);
    }

    fn finish_request(&self) {
        use std::sync::atomic::Ordering::Relaxed;
        let n = self.stage_bytes.swap(0, Relaxed);
        self.done_bytes.fetch_add(n, Relaxed);
    }
}

/// Counts bytes read into the shared progress (and locally).
struct CountingReader<'a, R> {
    inner: R,
    n: u64,
    progress: Option<&'a OnionooProgress>,
}

impl<R: std::io::Read> std::io::Read for CountingReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let k = self.inner.read(buf)?;
        self.n += k as u64;
        if let Some(p) = self.progress {
            p.stage_bytes.fetch_add(k as u64, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(k)
    }
}

/// Streams one uptime document into `map`; returns (bytes read, relays in the page).
fn merge_uptime_stream<R: std::io::Read>(
    reader: R,
    map: &mut HashMap<String, OnionooRelayIntel>,
    insert_missing: bool,
    progress: Option<&OnionooProgress>,
) -> Result<(u64, usize), String> {
    use std::io::Read;
    let mut counted =
        CountingReader { inner: std::io::BufReader::new(reader).take(ONIONOO_UPTIME_MAX_BYTES), n: 0, progress };
    let doc: UptimeDoc = serde_json::from_reader(&mut counted).map_err(|e| e.to_string())?;
    let relays = doc.relays.len();
    for r in doc.relays {
        let Some(fp) = fingerprint_to_hex40(&r.fingerprint) else { continue };
        let Some(g) = r.uptime.and_then(|u| u.one_month) else { continue };
        if g.factor <= 0.0 {
            continue;
        }
        let pts: Vec<f32> = g.values.into_iter().flatten().map(|n| ((n * g.factor) as f32).clamp(0.0, 1.0)).collect();
        if insert_missing {
            map.entry(fp).or_default().uptime_onionoo = daily_points(&pts);
        } else if let Some(ent) = map.get_mut(&fp) {
            ent.uptime_onionoo = daily_points(&pts);
        }
    }
    Ok((counted.n, relays))
}

/// Errors worth another attempt: dropped or reset connections, timeouts, 5xx.
fn retryable(e: &str) -> bool {
    let l = e.to_ascii_lowercase();
    ["10054", "10053", "10060", "reset", "abort", "broken pipe", "timed out", "timeout", "eof", "io:", "connection", "http 5"]
        .iter()
        .any(|k| l.contains(k))
}

/// Downloads details and 1-month uptime for the relays in `scope`: the details in one
/// request, the uptime in pages of [`ONIONOO_UPTIME_PAGE`] relays. A dropped
/// connection is tried again (up to [`ONIONOO_ATTEMPTS`] times per request).
///
/// The requests only filter by time and page through the whole list, so they reveal
/// nothing about which relays will be used. With `if_modified_since` (the previous
/// `Last-Modified`) and unchanged data, Onionoo answers 304 and nothing is downloaded.
pub fn fetch_onionoo_full_intel(
    socks_proxy: Option<&str>,
    scope: OnionooScope,
    if_modified_since: Option<&str>,
    opts: OnionooFetchOpts,
    progress: Option<&OnionooProgress>,
) -> Result<OnionooFullList, String> {
    let filter = match scope {
        OnionooScope::All => String::new(),
        OnionooScope::FirstSeenDays(n) => format!("&first_seen_days=0-{n}"),
        OnionooScope::Uptime => String::new(),
    };
    let uptime_only = scope == OnionooScope::Uptime;
    let with_uptime = opts.with_uptime || uptime_only;
    let wire = progress.map_or_else(|| std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)), |p| p.wire.clone());
    let wire_now = || wire.load(std::sync::atomic::Ordering::Relaxed);
    let not_modified = || OnionooFullList {
        relays: None,
        bytes: 0,
        details_bytes: 0,
        details_wire_bytes: wire_now(),
        last_modified: if_modified_since.map(str::to_string),
        scope,
        uptime_error: None,
        uptime_fetched: false,
        family_fetched: false,
        wire_bytes: wire_now(),
    };
    let via_tor = socks_proxy.is_some();
    let agent = onionoo_agent_counted(90, socks_proxy, Some(wire.clone()))?;
    let family = if opts.with_family { ONIONOO_FAMILY_FIELDS } else { "" };
    let details_url = resolve_tor_url(
        &format!(
            "https://onionoo.torproject.org/details?type=relay&running=true{filter}&fields={ONIONOO_FULL_FIELDS}{family}"
        ),
        via_tor,
    );

    // Details: one request, retried when the transfer breaks off (none for uptime only).
    let mut attempt = 0;
    let (map, last_modified, details_bytes) = if uptime_only {
        (HashMap::new(), None, 0)
    } else { loop {
        attempt += 1;
        if let Some(p) = progress {
            p.begin(OnionooStage::Details, 0);
        }
        let mut req = agent.get(&details_url);
        if let Some(ims) = if_modified_since.filter(|v| !v.is_empty() && v.len() < 64) {
            req = req.set("If-Modified-Since", ims);
        }
        let err = match req.call() {
            Ok(r) if r.status() == 304 => return Ok(not_modified()),
            Ok(resp) => {
                let last_modified = resp.header("Last-Modified").filter(|v| v.len() < 64).map(str::to_string);
                match read_capped_counted(resp, ONIONOO_FULL_MAX_BYTES, progress) {
                    Ok(details) => {
                        let n = details.len() as u64;
                        let map = parse_onionoo_batch_details_json(&details)?;
                        break (map, last_modified, n);
                    }
                    Err(e) => e,
                }
            }
            Err(ureq::Error::Status(304, _)) => return Ok(not_modified()),
            Err(e) => crate::trf!("core.metrics.onionoo_batch_request_failed", e = short_ureq_error(&e)),
        };
        if attempt >= ONIONOO_ATTEMPTS || !retryable(&err) {
            return Err(err);
        }
        let wait = 5 * u64::from(attempt);
        if let Some(p) = progress {
            p.note(OnionooNote::Retry { stage: OnionooStage::Details, page: 0, attempt, wait_secs: wait, error: err });
        }
        std::thread::sleep(Duration::from_secs(wait));
    } };
    if let Some(p) = progress {
        let expected = if uptime_only { opts.expected_relays } else { map.len() };
        p.pages.store(expected.div_ceil(ONIONOO_UPTIME_PAGE).max(1) as u32, std::sync::atomic::Ordering::Relaxed);
        if !uptime_only {
            p.finish_request();
            p.note(OnionooNote::DetailsDone { relays: map.len(), bytes: details_bytes, uptime_next: with_uptime });
        }
    }
    let mut map = map;
    let mut bytes = details_bytes;
    let details_wire_bytes = wire_now();

    // Uptime: pages ordered by first-seen date, so relays that appear between pages
    // land on the last page instead of shifting every page.
    let mut uptime_error = None;
    let mut page: u32 = 0;
    'pages: loop {
        if !with_uptime {
            break;
        }
        page += 1;
        let offset = (page as usize - 1) * ONIONOO_UPTIME_PAGE;
        let url = resolve_tor_url(
            &format!(
                "https://onionoo.torproject.org/uptime?type=relay&running=true{filter}&order=first_seen&offset={offset}&limit={ONIONOO_UPTIME_PAGE}"
            ),
            via_tor,
        );
        let mut attempt = 0;
        let relays_in_page = loop {
            attempt += 1;
            if let Some(p) = progress {
                p.begin(OnionooStage::Uptime, page);
            }
            let res = match agent.get(&url).call() {
                Ok(resp) => merge_uptime_stream(resp.into_reader(), &mut map, uptime_only, progress),
                Err(e) => Err(short_ureq_error(&e)),
            };
            match res {
                Ok((n, count)) => {
                    bytes += n;
                    if let Some(p) = progress {
                        p.finish_request();
                        p.note(OnionooNote::UptimePage { page, relays: count });
                    }
                    break count;
                }
                Err(e) => {
                    if attempt >= ONIONOO_ATTEMPTS || !retryable(&e) {
                        uptime_error = Some(e);
                        break 'pages;
                    }
                    let wait = 5 * u64::from(attempt);
                    if let Some(p) = progress {
                        p.note(OnionooNote::Retry { stage: OnionooStage::Uptime, page, attempt, wait_secs: wait, error: e });
                    }
                    std::thread::sleep(Duration::from_secs(wait));
                }
            }
        };
        // A short page is the last one; the cap guards against an endless list.
        if relays_in_page < ONIONOO_UPTIME_PAGE || page >= 60 {
            break;
        }
    }
    Ok(OnionooFullList {
        relays: Some(map),
        bytes,
        details_bytes,
        details_wire_bytes,
        last_modified,
        scope,
        uptime_error,
        uptime_fetched: with_uptime,
        family_fetched: opts.with_family,
        wire_bytes: wire_now(),
    })
}

/// On-disk Onionoo cache (relay data is refreshed by Onionoo hourly; entries older than
/// [`OnionooDiskCache::MAX_AGE_SECS`] are dropped on load).
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct OnionooDiskCache {
    pub entries: HashMap<String, (u64, OnionooRelayIntel)>,
    /// Unix time of the last background batch lookup (0 = never), so the hourly
    /// limit also holds across restarts.
    pub last_batch_unix: u64,
    /// Unix time of the last complete relay list (0 = never).
    pub full_unix: u64,
    /// Bytes downloaded for that list.
    pub full_bytes: u64,
    /// `Last-Modified` of that list (for conditional requests).
    pub full_last_modified: String,
    /// Bytes received on the network for that list (compressed).
    pub full_wire_bytes: u64,
    /// Unix time the 1-month uptime was last downloaded completely (0 = never).
    pub uptime_unix: u64,
    /// That uptime download: bytes received and unpacked size.
    #[serde(default)]
    pub uptime_wire_bytes: u64,
    #[serde(default)]
    pub uptime_bytes: u64,
    /// Last incremental update (relays first seen recently): time, relays added and
    /// bytes received.
    #[serde(default)]
    pub incr_unix: u64,
    #[serde(default)]
    pub incr_count: u64,
    #[serde(default)]
    pub incr_wire_bytes: u64,
    /// Unpacked size of that incremental update.
    #[serde(default)]
    pub incr_bytes: u64,
}

/// What happened when the cache file was read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheLoadStatus {
    /// No file (first start, or disk writes are off).
    Missing,
    /// Read: entries kept and entries dropped as too old.
    Loaded { kept: usize, expired: usize },
    /// The file exists but could not be used.
    Unreadable(String),
}

impl OnionooDiskCache {
    /// Longer than the longest automatic update interval (24 h).
    /// Entries older than this are dropped on load: a little over the weekly complete
    /// refresh, so the list survives until the next one.
    pub const MAX_AGE_SECS: u64 = 8 * 86_400;
    /// Single lookups (no complete list in use) are looked up again after this.
    pub const LOOKUP_MAX_AGE_SECS: u64 = 48 * 3600;
    const MAX_FILE_BYTES: u64 = 256 * 1024 * 1024;

    pub fn load(path: &std::path::Path, now_unix: u64) -> Self {
        Self::load_with_status(path, now_unix).0
    }

    /// Reads the cache and says what happened (for the log).
    pub fn load_with_status(path: &std::path::Path, now_unix: u64) -> (Self, CacheLoadStatus) {
        let Ok(meta) = std::fs::metadata(path) else {
            return (Self::default(), CacheLoadStatus::Missing);
        };
        if meta.len() > Self::MAX_FILE_BYTES {
            return (Self::default(), CacheLoadStatus::Unreadable(format!("file too large ({} bytes)", meta.len())));
        }
        let parsed = std::fs::read(path)
            .map_err(|e| e.to_string())
            .and_then(|b| crate::secrets::unprotect_blob(&b).map_err(|e| format!("decrypt: {e}")))
            .and_then(|b| Self::from_json(&b, now_unix));
        match parsed {
            Ok(r) => r,
            Err(e) => (Self::default(), CacheLoadStatus::Unreadable(e)),
        }
    }

    /// Parses the cache's JSON, dropping entries that are invalid or too old.
    pub fn from_json(json: &[u8], now_unix: u64) -> Result<(Self, CacheLoadStatus), String> {
        let mut c = serde_json::from_slice::<Self>(json).map_err(|e| format!("parse: {e}"))?;
        let before = c.entries.len();
        c.entries.retain(|k, (t, _)| {
            fingerprint_to_hex40(k).as_deref() == Some(k.as_str())
                && *t <= now_unix
                && now_unix - *t < Self::MAX_AGE_SECS
        });
        for (_, intel) in c.entries.values_mut() {
            if intel.uptime_onionoo.len() > 30 {
                intel.uptime_onionoo = daily_points(&intel.uptime_onionoo);
            }
        }
        let kept = c.entries.len();
        Ok((c, CacheLoadStatus::Loaded { kept, expired: before - kept }))
    }

    pub fn save(&self, path: &std::path::Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        // A value JSON cannot hold (NaN, infinity) would be written as `null` and make
        // the whole file unreadable on the next start: drop such values first.
        let mut clean = self.clone();
        for (_, i) in clean.entries.values_mut() {
            i.uptime_onionoo.retain(|x| x.is_finite());
            for v in [&mut i.consensus_weight_fraction, &mut i.guard_probability, &mut i.middle_probability, &mut i.exit_probability] {
                if v.is_some_and(|x| !x.is_finite()) {
                    *v = None;
                }
            }
        }
        let json = serde_json::to_vec(&clean).map_err(std::io::Error::other)?;
        let data = crate::secrets::protect_blob(&json).map_err(std::io::Error::other)?;
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, data)?;
        std::fs::rename(&tmp, path)
    }
}

#[cfg(test)]
mod disk_cache_tests {
    use super::*;

    #[test]
    fn cache_survives_odd_values_and_reports_status() {
        let mut c = OnionooDiskCache { full_unix: 1_000, uptime_unix: 1_000, ..Default::default() };
        let fp = "A".repeat(40);
        let it = OnionooRelayIntel {
            fingerprint: fp.clone(),
            uptime_onionoo: (0..180).map(|k| if k == 7 { f32::NAN } else { 0.9 }).collect(),
            uptime_1_month: vec![f32::NAN],
            guard_probability: Some(f64::INFINITY),
            ..Default::default()
        };
        c.entries.insert(fp.clone(), (1_000, it));
        let p = std::env::temp_dir().join(format!("tcp_oc_{}.json", std::process::id()));
        c.save(&p).unwrap();
        let (l, st) = OnionooDiskCache::load_with_status(&p, 2_000);
        assert_eq!(st, CacheLoadStatus::Loaded { kept: 1, expired: 0 });
        assert_eq!(l.full_unix, 1_000);
        assert_eq!(l.entries[&fp].1.uptime_onionoo.len(), 30);
        assert!(l.entries[&fp].1.guard_probability.is_none());
        let _ = std::fs::remove_file(&p);
        assert_eq!(OnionooDiskCache::load_with_status(&p, 2_000).1, CacheLoadStatus::Missing);
    }
}

#[derive(Debug, Clone, Default)]
pub struct HsOnionPromStats {
    pub intro_requests: u64,
    pub intro_rejected: u64,
    pub rdv_requests: u64,
    pub rdv_errors: u64,
    pub pow_suggested_effort: Option<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct HsPrometheusMetrics {
    pub by_onion: std::collections::HashMap<String, HsOnionPromStats>,
    pub total: HsOnionPromStats,
}

fn extract_prom_label<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("{key}=\"");
    let start = line.find(&needle)? + needle.len();
    let rest = &line[start..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

/// Parses Tor `MetricsPort` Prometheus text output for Hidden Service (`tor_hs_*`) metrics.
pub fn parse_hs_prometheus_metrics(body: &str) -> HsPrometheusMetrics {
    let mut out = HsPrometheusMetrics::default();
    for raw_line in body.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let metric_prefix = line
            .split(|c: char| c == '{' || c.is_ascii_whitespace())
            .next()
            .unwrap_or("");
        let is_hs_metric = matches!(
            metric_prefix,
            "tor_hs_intro_num_total"
                | "tor_hs_intro_rejected_intro_req_count"
                | "tor_hs_rdv_num_total"
                | "tor_hs_rdv_error_count"
                | "tor_hs_pow_suggested_effort"
        );
        if !is_hs_metric {
            continue;
        }
        let val_str = line.split_whitespace().last().unwrap_or("");
        let val = val_str
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite() && *v >= 0.0)
            .map(|v| v.round() as u64);
        let Some(v) = val else {
            continue;
        };

        let onion_key = extract_prom_label(line, "onion")
            .map(|o| o.trim_end_matches(".onion").to_ascii_lowercase())
            .filter(|o| !o.is_empty());

        let apply = |st: &mut HsOnionPromStats| match metric_prefix {
            "tor_hs_intro_num_total" => st.intro_requests = st.intro_requests.saturating_add(v),
            "tor_hs_intro_rejected_intro_req_count" => {
                st.intro_rejected = st.intro_rejected.saturating_add(v)
            }
            "tor_hs_rdv_num_total" => st.rdv_requests = st.rdv_requests.saturating_add(v),
            "tor_hs_rdv_error_count" => st.rdv_errors = st.rdv_errors.saturating_add(v),
            "tor_hs_pow_suggested_effort" => {
                st.pow_suggested_effort = Some(st.pow_suggested_effort.unwrap_or(0).max(v));
            }
            _ => {}
        };
        apply(&mut out.total);
        if let Some(addr) = onion_key {
            let entry = out.by_onion.entry(addr).or_default();
            apply(entry);
        }
    }
    out
}

/// A ureq error without the request URL (a batch lookup URL lists every queried relay).
pub fn short_ureq_error(e: &ureq::Error) -> String {
    match e {
        ureq::Error::Status(code, _) => format!("HTTP {code}"),
        ureq::Error::Transport(t) => match t.message() {
            Some(m) => format!("{}: {m}", t.kind()),
            None => t.kind().to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uptime_stream_merge() {
        let mut map = HashMap::new();
        let fp = "A".repeat(40);
        map.insert(fp.clone(), OnionooRelayIntel { fingerprint: fp.clone(), ..Default::default() });
        let doc = format!(r#"{{"version":"9.0","relays":[{{"fingerprint":"{fp}","uptime":{{"1_week":{{"factor":0.001,"values":[1]}},"1_month":{{"first":"x","factor":0.001001001001001001,"count":3,"values":[999,null,500]}}}},"flags":{{}}}},{{"fingerprint":"{b}"}}]}}"#, b = "B".repeat(40));
        let progress = OnionooProgress::default();
        let (n, count) = merge_uptime_stream(doc.as_bytes(), &mut map, false, Some(&progress)).unwrap();
        assert_eq!(n as usize, doc.len());
        assert_eq!(count, 2);
        assert_eq!(progress.snapshot().stage_bytes as usize, doc.len());
        assert!(retryable("io: 遠端主機已強制關閉一個現存的連線。 (os error 10054) at line 9431 column 6785"));
        assert!(!retryable("HTTP 400"));
        let pts = &map[&fp].uptime_onionoo;
        assert_eq!(pts.len(), 2);
        assert!((pts[0] - 1.0).abs() < 1e-3 && (pts[1] - 0.5).abs() < 1e-2);
    }

    #[test]
    fn uptime_only_merge_inserts_relays() {
        let fp = "C".repeat(40);
        let doc = format!(r#"{{"relays":[{{"fingerprint":"{fp}","uptime":{{"1_month":{{"factor":0.001,"values":[1000]}}}}}},{{"fingerprint":"{d}"}}]}}"#, d = "D".repeat(40));
        let mut map = HashMap::new();
        let (_, count) = merge_uptime_stream(doc.as_bytes(), &mut map, true, None).unwrap();
        assert_eq!(count, 2);
        // Only relays with an uptime history are added.
        assert_eq!(map.len(), 1);
        assert_eq!(map[&fp].uptime_onionoo.len(), 1);
        let mut empty = HashMap::new();
        merge_uptime_stream(doc.as_bytes(), &mut empty, false, None).unwrap();
        assert!(empty.is_empty());
    }

    #[test]
    fn converts_fingerprints_and_builds_metrics_urls() {
        let hex = "$874D84382C892F3F61CC9E106BF08843DE0B865A";
        assert_eq!(
            fingerprint_to_hex40(hex).as_deref(),
            Some("874D84382C892F3F61CC9E106BF08843DE0B865A")
        );
        assert_eq!(
            fingerprint_to_hex40("h02EOCyJLz9hzJ4Qa/CIQ94Lhlo").as_deref(),
            Some("874D84382C892F3F61CC9E106BF08843DE0B865A")
        );
        assert_eq!(
            relay_details_url(hex),
            "https://metrics.torproject.org/rs.html#details/874D84382C892F3F61CC9E106BF08843DE0B865A"
        );
        assert_eq!(
            relay_search_country_url("DE"),
            "https://metrics.torproject.org/rs.html#search/country:de"
        );
        assert_eq!(
            relay_search_country_exits_url("NL"),
            "https://metrics.torproject.org/rs.html#search/flag:exit%20country:nl"
        );
        assert_eq!(
            relay_search_as_url("24940"),
            "https://metrics.torproject.org/rs.html#search/as:AS24940"
        );
        assert_eq!(
            relay_search_family_url(hex),
            "https://metrics.torproject.org/rs.html#search/family:874D84382C892F3F61CC9E106BF08843DE0B865A"
        );
        assert_eq!(
            country_relay_users_url("TW"),
            "https://metrics.torproject.org/userstats-relay-country.html?country=tw"
        );
        assert_eq!(
            country_bridge_users_url("TW"),
            "https://metrics.torproject.org/userstats-bridge-country.html?country=tw"
        );
        assert_eq!(
            exonerator_url("185.220.101.1", Some("2026-12-02")),
            "https://metrics.torproject.org/exonerator.html?ip=185.220.101.1&timestamp=2026-12-02"
        );
    }

    #[test]
    fn parses_hs_prometheus_metrics_sample() {
        let sample = r#"
# HELP tor_hs_intro_num_total Total number of introduction requests received
# TYPE tor_hs_intro_num_total counter
tor_hs_intro_num_total{onion="xlgqhtjgabcdef"} 42
tor_hs_intro_rejected_intro_req_count{onion="xlgqhtjgabcdef",reason="dos"} 3
tor_hs_rdv_num_total{onion="xlgqhtjgabcdef"} 18
tor_hs_rdv_error_count{onion="xlgqhtjgabcdef",reason="timeout"} 1
tor_hs_pow_suggested_effort{onion="xlgqhtjgabcdef",type="v1"} 125
"#;
        let parsed = parse_hs_prometheus_metrics(sample);
        assert_eq!(parsed.total.intro_requests, 42);
        assert_eq!(parsed.total.intro_rejected, 3);
        assert_eq!(parsed.total.rdv_requests, 18);
        assert_eq!(parsed.total.rdv_errors, 1);
        assert_eq!(parsed.total.pow_suggested_effort, Some(125));
        let svc = parsed.by_onion.get("xlgqhtjgabcdef").expect("onion entry");
        assert_eq!(svc.intro_requests, 42);
        assert_eq!(svc.rdv_requests, 18);
    }

    #[test]
    fn parses_onionoo_batch_details_json() {
        let details = r#"{
            "relays": [
                {
                    "fingerprint": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    "nickname": "BatchA",
                    "as": "AS24940",
                    "as_name": "Hetzner",
                    "recommended_version": true,
                    "effective_family": ["$BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"]
                },
                {
                    "fingerprint": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
                    "nickname": "BatchB",
                    "as": "AS16276",
                    "as_name": "OVH",
                    "recommended_version": false
                }
            ]
        }"#;
        let map = parse_onionoo_batch_details_json(details).expect("batch details");
        assert_eq!(map.len(), 2);
        assert_eq!(
            map.get("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
                .and_then(|r| r.as_number.as_deref()),
            Some("AS24940")
        );
    }

    #[test]
    fn bridge_hashed_fingerprint_and_metrics_url() {
        let zero_fp = "0000000000000000000000000000000000000000";
        assert_eq!(
            bridge_hashed_fingerprint(zero_fp),
            Some("6768033E216468247BD031A0A2D9876D79818F8F".to_string())
        );
        let url = bridge_metrics_url(zero_fp).expect("bridge metrics url");
        assert_eq!(
            url,
            "https://metrics.torproject.org/rs.html#details/6768033E216468247BD031A0A2D9876D79818F8F"
        );
        assert_eq!(
            tor_project_onion_url(&url).as_deref(),
            Some("http://hctxrvjzfpvmzh2jllqhgvvkoepxb4kfzdjm6h7egcwlumggtktiftid.onion/rs.html#details/6768033E216468247BD031A0A2D9876D79818F8F")
        );
        assert_eq!(bridge_hashed_fingerprint(""), None);
        assert_eq!(bridge_metrics_url("not-a-fp"), None);
    }

    #[test]
    fn official_onion_registry_and_strict_resolver() {
        for (host, onion) in TOR_PROJECT_ONIONS {
            assert_eq!(
                crate::favicon::check_onion(onion),
                crate::favicon::OnionCheck::Valid,
                "{host} -> {onion}"
            );
        }
        for (name, clearnet, onion, _) in crate::favicon::OFFICIAL_ONIONS {
            let expected = if onion.trim_end_matches('/').len() == onion.len() {
                format!("{onion}/")
            } else {
                (*onion).to_string()
            };
            assert_eq!(
                tor_project_onion_url(clearnet).as_deref(),
                Some(expected.as_str()),
                "{name}"
            );
        }
        assert_eq!(
            resolve_tor_url("https://dist.torproject.org/", true),
            "http://scpalcwstkydpa3y7dbpkjs2dtr7zvtvdbyj3dqwkucfrwyixcl5ptqd.onion/"
        );
        assert_eq!(
            resolve_tor_url("https://dist.torproject.org/", false),
            "https://dist.torproject.org/"
        );
        assert_eq!(
            resolve_tor_url("https://www.torproject.org/download/tor/", true),
            "http://2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion/download/tor/"
        );
        assert_eq!(
            resolve_tor_url("https://bridges.torproject.org/moat/circumvention/builtin", true),
            "http://yq5jjvr7drkjrelzhut7kgclfuro65jjlivyzfmxiq2kyv5lickrl4qd.onion/moat/circumvention/builtin"
        );
        assert_eq!(
            resolve_tor_url("https://bridges.torproject.org?foo=bar", true),
            "http://yq5jjvr7drkjrelzhut7kgclfuro65jjlivyzfmxiq2kyv5lickrl4qd.onion/?foo=bar"
        );
        assert_eq!(
            resolve_tor_url("https://onionoo.torproject.org/details", true),
            "https://onionoo.torproject.org/details"
        );
        assert_eq!(
            resolve_tor_url("https://github.com/ppundsh/tor-control-panel-rs", true),
            "https://github.com/ppundsh/tor-control-panel-rs"
        );
    }

    #[test]
    fn measure_onion_ttfb_works_over_mock_socks5_and_parses_status() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::AtomicBool;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock socks5");
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().expect("accept");
            let mut g = [0u8; 3];
            s.read_exact(&mut g).unwrap();
            assert_eq!(g, [5, 1, 2]);
            s.write_all(&[5, 2]).unwrap();

            let mut ah = [0u8; 2];
            s.read_exact(&mut ah).unwrap();
            assert_eq!(ah[0], 1);
            let mut uname = vec![0u8; usize::from(ah[1])];
            s.read_exact(&mut uname).unwrap();
            assert_eq!(std::str::from_utf8(&uname).unwrap(), "tcp-diag-test");
            let mut plen = [0u8; 1];
            s.read_exact(&mut plen).unwrap();
            let mut pwd = vec![0u8; usize::from(plen[0])];
            s.read_exact(&mut pwd).unwrap();
            s.write_all(&[1, 0]).unwrap();

            let mut req = [0u8; 5];
            s.read_exact(&mut req).unwrap();
            assert_eq!(&req[..4], &[5, 1, 0, 3]);
            let mut dport = vec![0u8; usize::from(req[4]) + 2];
            s.read_exact(&mut dport).unwrap();
            assert_eq!(&dport[..dport.len() - 2], OFFICIAL_ONION_PROBE_HOST.as_bytes());
            assert_eq!(&dport[dport.len() - 2..], &80u16.to_be_bytes());
            // IPv4 BND reply: [5, 0, 0, 1, 0,0,0,0, 0,0]
            s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();

            let mut hbuf = [0u8; 256];
            let n = s.read(&mut hbuf).unwrap();
            let htxt = std::str::from_utf8(&hbuf[..n]).unwrap();
            assert!(htxt.starts_with("HEAD / HTTP/1.1\r\n"));
            assert!(htxt.contains(OFFICIAL_ONION_PROBE_HOST));
            s.write_all(b"HTTP/1.1 200 OK\r\nServer: mock\r\n\r\n").unwrap();
        });

        let cancel = AtomicBool::new(false);
        let res = measure_onion_ttfb(
            OFFICIAL_ONION_PROBE_HOST,
            port,
            "tcp-diag-test",
            Duration::from_secs(5),
            &cancel,
        )
        .expect("ttfb should succeed");
        server.join().unwrap();
        assert_eq!(res.host, OFFICIAL_ONION_PROBE_HOST);
        assert_eq!(res.status_code, Some(200));
        assert!(res.ttfb_ms >= res.connect_ms);
    }

    #[test]
    fn measure_onion_ttfb_rejects_clearnet_host_and_honors_cancel() {
        use std::sync::atomic::AtomicBool;

        let cancel = AtomicBool::new(false);
        let err = measure_onion_ttfb(
            "www.torproject.org",
            9050,
            "tcp-diag-1",
            Duration::from_secs(5),
            &cancel,
        )
        .unwrap_err();
        assert!(err.contains(".onion"));

        let pre_cancelled = AtomicBool::new(true);
        let cerr = measure_onion_ttfb(
            OFFICIAL_ONION_PROBE_HOST,
            9050,
            "tcp-diag-2",
            Duration::from_secs(5),
            &pre_cancelled,
        )
        .unwrap_err();
        assert_eq!(cerr, "CANCELLED");
    }

    /// A SOCKS5 server that checks the CONNECT target, accepts it and then sends
    /// bytes that are not TLS.
    fn not_tls_socks_server(expect_host: &'static str, expect_port: u16) -> (u16, std::thread::JoinHandle<()>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let h = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut g = [0u8; 3];
            s.read_exact(&mut g).unwrap();
            s.write_all(&[5, 2]).unwrap();
            let mut ah = [0u8; 2];
            s.read_exact(&mut ah).unwrap();
            let mut rest = vec![0u8; usize::from(ah[1])];
            s.read_exact(&mut rest).unwrap();
            let mut plen = [0u8; 1];
            s.read_exact(&mut plen).unwrap();
            let mut pwd = vec![0u8; usize::from(plen[0])];
            s.read_exact(&mut pwd).unwrap();
            s.write_all(&[1, 0]).unwrap();
            let mut req = [0u8; 5];
            s.read_exact(&mut req).unwrap();
            let mut dport = vec![0u8; usize::from(req[4]) + 2];
            s.read_exact(&mut dport).unwrap();
            assert_eq!(&dport[..dport.len() - 2], expect_host.as_bytes());
            assert_eq!(&dport[dport.len() - 2..], &expect_port.to_be_bytes());
            s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
            let mut hello = [0u8; 512];
            let _ = s.read(&mut hello);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
        });
        (port, h)
    }

    #[test]
    fn the_web_probe_goes_to_port_443_and_refuses_an_answer_that_is_not_tls() {
        use std::sync::atomic::AtomicBool;
        let (port, server) = not_tls_socks_server(WEB_PROBE_HOST, 443);
        let cancel = AtomicBool::new(false);
        let err = measure_web_ttfb(WEB_PROBE_HOST, port, "tcp-diag-web", Duration::from_secs(5), &cancel).unwrap_err();
        server.join().unwrap();
        assert!(err.starts_with("TLS"), "{err}");
    }

    #[test]
    fn the_web_probe_takes_host_names_only_and_honors_cancel() {
        use std::sync::atomic::AtomicBool;
        let cancel = AtomicBool::new(false);
        for bad in [OFFICIAL_ONION_PROBE_HOST, "", "a b.org", "x\r\n.org", "127.0.0.1", &"a".repeat(300)] {
            assert!(measure_web_ttfb(bad, 9050, "u", Duration::from_secs(1), &cancel).is_err(), "{bad:?}");
        }
        let pre = AtomicBool::new(true);
        assert_eq!(measure_web_ttfb(WEB_PROBE_HOST, 9050, "u", Duration::from_secs(1), &pre).unwrap_err(), "CANCELLED");
    }
}

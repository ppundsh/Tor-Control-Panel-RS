//! Address book helpers: URL handling and favicon download.

use std::io::Read;
use std::time::Duration;

const MAX_PAGE: u64 = 512 * 1024;
const MAX_ICON: u64 = 256 * 1024;

/// Host name of an address book entry (`https://a.example/x` → `a.example`).
pub fn host_of(address: &str) -> Option<String> {
    let a = address.trim();
    let rest = a.split_once("://").map(|(_, r)| r).unwrap_or(a);
    let host = rest.split(['/', '?', '#']).next()?;
    let host = host.rsplit('@').next()?;
    let host = if host.starts_with('[') {
        host.split(']').next()?.trim_start_matches('[')
    } else {
        host.split(':').next()?
    };
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || !host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':')) {
        return None;
    }
    Some(host)
}

pub fn is_onion(host: &str) -> bool {
    host.ends_with(".onion")
}

/// URL opened for an entry: the address as given, or `https://` (`http://` for .onion)
/// in front of a bare domain. Only `http` and `https` are ever returned: other schemes
/// (`file:`, `smb:`, `ms-msdt:`, `search-ms:` …) would be handed to Windows protocol
/// handlers, leak the real IP outside Tor or run programs, so they give `None`.
pub fn open_url(address: &str) -> Option<String> {
    let a = address.trim();
    if a.is_empty() || a.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let url = match a.split_once("://") {
        Some((scheme, _)) => {
            let sl = scheme.to_ascii_lowercase();
            if sl != "http" && sl != "https" {
                return None;
            }
            a.to_string()
        }
        None => {
            // `scheme:rest` without slashes (e.g. `ms-msdt:/id`) is not a host name.
            let first = a.split(['/', '?', '#']).next().unwrap_or("");
            if let Some((left, right)) = first.split_once(':') {
                if !right.chars().all(|c| c.is_ascii_digit()) || left.is_empty() {
                    return None;
                }
            }
            let host = host_of(a)?;
            if is_onion(&host) {
                format!("http://{a}")
            } else {
                format!("https://{a}")
            }
        }
    };
    host_of(&url)?;
    Some(url)
}

/// File name of a host's cached icon: a hash, so the folder does not list the sites.
pub fn icon_file_name(host: &str) -> String {
    use sha2::{Digest, Sha256};
    let h = Sha256::digest(format!("tcp-favicon:{host}").as_bytes());
    format!("{}.png", hex::encode(&h[..16]))
}

/// SOCKS user name that gives each host its own Tor circuit (IsolateSOCKSAuth), so one
/// exit relay cannot link the sites in the address book.
///
/// The name is keyed with a random per-session secret, so another program on this
/// computer cannot predict it and join the same circuit for that host.
pub fn isolation_user(host: &str) -> String {
    use rand::RngCore;
    use sha2::{Digest, Sha256};
    static SALT: std::sync::OnceLock<[u8; 16]> = std::sync::OnceLock::new();
    let salt = SALT.get_or_init(|| {
        let mut b = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut b);
        b
    });
    let mut h = Sha256::new();
    h.update(b"tcp-isolate:");
    h.update(salt);
    h.update(host.as_bytes());
    format!("bm{}", hex::encode(&h.finalize()[..8]))
}

fn agent(socks: Option<&str>) -> Result<ureq::Agent, String> {
    agent_with(socks, 5)
}

fn agent_with(socks: Option<&str>, redirects: u32) -> Result<ureq::Agent, String> {
    let mut b = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(30))
        .timeout(Duration::from_secs(45))
        .redirects(redirects)
        .user_agent("Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0");
    if let Some(p) = socks {
        b = b.proxy(ureq::Proxy::new(p).map_err(|e| e.to_string())?);
    }
    Ok(b.build())
}

/// Scheme, host and the rest of an http(s) URL; `None` for anything a browser or the
/// HTTP client could read differently (user info, backslashes, control characters).
fn split_url(url: &str) -> Option<(String, String)> {
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    if url.chars().any(|c| c == '\\' || c.is_control() || c.is_whitespace()) {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') || authority.is_empty() {
        return None;
    }
    Some((scheme, host_of(authority)?))
}

/// The part of a host name that identifies the site: the last two labels, or three
/// under a two-letter country domain with a short second level (`example.co.uk`).
fn site_of(host: &str) -> String {
    let labels: Vec<&str> = host.split('.').collect();
    let n = labels.len();
    let take = if n >= 3 && labels[n - 1].len() == 2 && labels[n - 2].len() <= 3 { 3 } else { 2 };
    labels[n.saturating_sub(take)..].join(".")
}

/// `url` belongs to the same site as `origin` and does not drop from https to http.
fn same_site(url: &str, origin: &str) -> bool {
    let (Some((s1, h1)), Some((s2, h2))) = (split_url(url), split_url(origin)) else { return false };
    let site = site_of(&h2);
    (s1 == s2 || s1 == "https") && (h1 == site || h1.ends_with(&format!(".{site}")))
}

/// GET that follows redirects only within the site of `origin` (a redirect elsewhere
/// would hand the request to a third party, such as a tracker).
fn get_same_site(agent: &ureq::Agent, url: &str, origin: &str, max: u64) -> Result<(Vec<u8>, String), String> {
    let mut url = url.to_string();
    for _ in 0..4 {
        if !same_site(&url, origin) {
            return Err("link to another site".to_string());
        }
        let resp = agent.get(&url).call().map_err(|e| e.to_string())?;
        if (300..400).contains(&resp.status()) {
            let loc = resp.header("location").ok_or("redirect without location")?.trim().to_string();
            url = if loc.starts_with('/') && !loc.starts_with("//") {
                let (scheme, host) = split_url(&url).ok_or("bad url")?;
                format!("{scheme}://{host}{loc}")
            } else {
                loc
            };
            continue;
        }
        return read_body(resp, max);
    }
    Err("too many redirects".to_string())
}

fn read_body(resp: ureq::Response, max: u64) -> Result<(Vec<u8>, String), String> {
    let ctype = resp.content_type().to_ascii_lowercase();
    let mut buf = Vec::new();
    resp.into_reader().take(max).read_to_end(&mut buf).map_err(|e| e.to_string())?;
    Ok((buf, ctype))
}

/// Icon links declared by a page (`<link rel="icon" href=…>`), best first: PNG and ICO
/// before others, SVG skipped (not decodable here). Only links on the page's own site
/// are kept: an icon elsewhere (a tracker, a CDN) would tell that party about the visit.
pub fn icon_links(html: &str, origin: &str) -> Vec<String> {
    let lower = html.to_ascii_lowercase();
    let mut out: Vec<(u8, String)> = Vec::new();
    let mut pos = 0;
    while let Some(i) = lower[pos..].find("<link") {
        let start = pos + i;
        let end = lower[start..].find('>').map(|e| start + e).unwrap_or(lower.len());
        let tag = &html[start..end];
        let tag_l = &lower[start..end];
        pos = end;
        let Some(rel) = attr(tag, tag_l, "rel") else { continue };
        if !rel.to_ascii_lowercase().split_whitespace().any(|r| r == "icon" || r == "apple-touch-icon") {
            continue;
        }
        let Some(href) = attr(tag, tag_l, "href") else { continue };
        let href_l = href.to_ascii_lowercase();
        if href_l.starts_with("data:") || href_l.contains(".svg") {
            continue;
        }
        let url = if href.starts_with("http://") || href.starts_with("https://") {
            href.clone()
        } else if let Some(r) = href.strip_prefix("//") {
            let scheme = origin.split("://").next().unwrap_or("https");
            format!("{scheme}://{r}")
        } else if href.starts_with('/') {
            format!("{origin}{href}")
        } else {
            format!("{origin}/{href}")
        };
        if !same_site(&url, origin) {
            continue;
        }
        let rank = if href_l.contains(".png") { 0 } else if href_l.contains(".ico") { 1 } else { 2 };
        out.push((rank, url));
    }
    out.sort_by_key(|(r, _)| *r);
    out.into_iter().map(|(_, u)| u).collect()
}

fn attr(tag: &str, tag_l: &str, name: &str) -> Option<String> {
    let mut from = 0;
    while let Some(i) = tag_l[from..].find(name) {
        let at = from + i;
        from = at + name.len();
        let before_ok = at == 0 || tag_l.as_bytes()[at - 1].is_ascii_whitespace();
        let rest = tag_l[at + name.len()..].trim_start();
        if !before_ok || !rest.starts_with('=') {
            continue;
        }
        let off = tag_l.len() - rest.len() + 1;
        let val = tag[off..].trim_start();
        let (q, body) = match val.chars().next()? {
            '"' => ('"', &val[1..]),
            '\'' => ('\'', &val[1..]),
            _ => (' ', val),
        };
        let v = body.split([q, '>']).next().unwrap_or("").trim();
        return (!v.is_empty()).then(|| v.to_string());
    }
    None
}

/// Downloads a site's icon (raw bytes, PNG or ICO). `socks` routes through Tor; .onion
/// hosts need it.
pub fn fetch_favicon(host: &str, socks: Option<&str>) -> Result<Vec<u8>, String> {
    let agent = agent_with(socks, 0)?;
    let raw_origin = if is_onion(host) {
        format!("http://{host}")
    } else {
        format!("https://{host}")
    };
    let origin = crate::metrics::resolve_tor_url(&raw_origin, socks.is_some())
        .trim_end_matches('/')
        .to_string();
    let mut candidates = Vec::new();
    if let Ok((page, _)) = get_same_site(&agent, &format!("{origin}/"), &origin, MAX_PAGE) {
        candidates = icon_links(&String::from_utf8_lossy(&page), &origin);
    }
    candidates.push(format!("{origin}/favicon.ico"));
    let mut last = String::from("no icon");
    for url in candidates.into_iter().take(4) {
        match get_same_site(&agent, &url, &origin, MAX_ICON) {
            Ok((b, ctype)) if !b.is_empty() && !ctype.contains("html") => return Ok(b),
            Ok(_) => last = "not an image".to_string(),
            Err(e) => last = e,
        }
    }
    Err(last)
}

// ---- .onion addresses -------------------------------------------------------------------

/// SHA3-256 (FIPS 202), for the v3 onion address checksum.
pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    const RC: [u64; 24] = [
        0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
        0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
        0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
        0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
        0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
        0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
    ];
    const ROT: [u32; 25] = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14];
    fn keccak_f(a: &mut [u64; 25]) {
        for rc in RC {
            let mut c = [0u64; 5];
            for x in 0..5 {
                c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
            }
            for x in 0..5 {
                let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
                for y in 0..5 {
                    a[x + 5 * y] ^= d;
                }
            }
            let mut b = [0u64; 25];
            for x in 0..5 {
                for y in 0..5 {
                    b[y + 5 * ((2 * x + 3 * y) % 5)] = a[x + 5 * y].rotate_left(ROT[x + 5 * y]);
                }
            }
            for x in 0..5 {
                for y in 0..5 {
                    a[x + 5 * y] = b[x + 5 * y] ^ (!b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
                }
            }
            a[0] ^= rc;
        }
    }
    const RATE: usize = 136;
    let mut st = [0u64; 25];
    let mut msg = data.to_vec();
    msg.push(0x06);
    while !msg.len().is_multiple_of(RATE) {
        msg.push(0);
    }
    let last = msg.len() - 1;
    msg[last] |= 0x80;
    for block in msg.chunks(RATE) {
        for (i, w) in block.chunks(8).enumerate() {
            st[i] ^= u64::from_le_bytes(w.try_into().unwrap_or([0; 8]));
        }
        keccak_f(&mut st);
    }
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..i * 8 + 8].copy_from_slice(&st[i].to_le_bytes());
    }
    out
}

/// Result of checking an onion address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnionCheck {
    /// Valid v3 address (checksum and version correct).
    Valid,
    /// 16-character v2 address: retired by Tor in 2021, unreachable.
    V2Retired,
    /// Wrong length or characters.
    Malformed,
    /// Checksum mismatch: a typo or an altered address.
    BadChecksum,
}

fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for c in s.chars() {
        let v = match c {
            'a'..='z' => c as u32 - 'a' as u32,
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

/// Checks the onion part of a host (`xxx.onion`, sub-domains allowed).
pub fn check_onion(host: &str) -> OnionCheck {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let label = h.trim_end_matches(".onion").rsplit('.').next().unwrap_or("");
    match label.len() {
        16 if label.chars().all(|c| c.is_ascii_lowercase() || ('2'..='7').contains(&c)) => OnionCheck::V2Retired,
        56 => {
            let Some(raw) = base32_decode(label) else { return OnionCheck::Malformed };
            if raw.len() != 35 || raw[34] != 3 {
                return OnionCheck::BadChecksum;
            }
            let mut m = b".onion checksum".to_vec();
            m.extend_from_slice(&raw[..32]);
            m.push(3);
            let sum = sha3_256(&m);
            if sum[..2] == raw[32..34] {
                OnionCheck::Valid
            } else {
                OnionCheck::BadChecksum
            }
        }
        _ => OnionCheck::Malformed,
    }
}

/// The 56-character service id of an onion host (`www.xyz…xyz.onion` → `xyz…xyz`).
pub fn onion_id(host: &str) -> Option<String> {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if !h.ends_with(".onion") {
        return None;
    }
    let id = h.trim_end_matches(".onion").rsplit('.').next()?.to_string();
    (id.len() == 56).then_some(id)
}

// ---- Site probe through Tor -------------------------------------------------------------

/// What a request through Tor to a site's front page showed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SiteProbe {
    /// HTTP status (0: no answer).
    pub status: u16,
    /// The answer looks like a block or a challenge for Tor users.
    pub blocks_tor: bool,
    /// `Onion-Location` header: the site's .onion address.
    pub onion_location: Option<String>,
    pub error: Option<String>,
}

pub fn probe_site(host: &str, socks: Option<&str>) -> SiteProbe {
    let agent = match agent(socks) {
        Ok(a) => a,
        Err(e) => return SiteProbe { error: Some(e), ..Default::default() },
    };
    let url = if is_onion(host) { format!("http://{host}/") } else { format!("https://{host}/") };
    let (resp, status) = match agent.get(&url).call() {
        Ok(r) => {
            let s = r.status();
            (r, s)
        }
        Err(ureq::Error::Status(code, r)) => (r, code),
        Err(e) => {
            return SiteProbe {
                error: Some(crate::metrics::short_ureq_error(&e)),
                ..Default::default()
            }
        }
    };
    let header_onion = resp.header("onion-location").and_then(onion_location);
    let challenge_header = resp.header("cf-mitigated").is_some();
    let mut body = Vec::new();
    let _ = resp.into_reader().take(64 * 1024).read_to_end(&mut body);
    let page = String::from_utf8_lossy(&body);
    let onion_location = header_onion.or_else(|| onion_meta(&page));
    let text = page.to_ascii_lowercase();
    let challenge_page = ["just a moment...", "attention required", "cf-chl", "captcha", "access denied"]
        .iter()
        .any(|m| text.contains(m));
    let blocks_tor = challenge_header || (matches!(status, 403 | 429 | 503) && challenge_page) || status == 403;
    SiteProbe { status, blocks_tor, onion_location, error: None }
}

/// The onion site named by an `Onion-Location` value: `scheme://host` of a valid v3
/// address. The path and query are dropped (they may carry tracking parameters), and
/// an address with a wrong checksum (a typo or a look-alike) gives `None`.
pub fn onion_location(value: &str) -> Option<String> {
    let (scheme, host) = split_url(value.trim())?;
    (is_onion(&host) && check_onion(&host) == OnionCheck::Valid).then(|| format!("{scheme}://{host}"))
}

/// `<meta http-equiv="onion-location" content="…">` of a page, checked as [`onion_location`].
pub fn onion_meta(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let mut pos = 0;
    while let Some(i) = lower[pos..].find("<meta") {
        let start = pos + i;
        let end = lower[start..].find('>').map(|e| start + e)?;
        let (tag, tag_l) = (&html[start..end], &lower[start..end]);
        pos = end;
        if attr(tag, tag_l, "http-equiv").is_some_and(|v| v.eq_ignore_ascii_case("onion-location")) {
            return attr(tag, tag_l, "content").and_then(|c| onion_location(&c));
        }
    }
    None
}

/// The .onion site of a web address in the built-in catalog of official addresses
/// (no network request).
pub fn known_onion(address: &str) -> Option<String> {
    let host = host_of(address)?;
    let catalog = OFFICIAL_ONIONS
        .iter()
        .map(|(_, web, onion, _)| (*web, *onion))
        .chain(RECOMMENDED_ONIONS.iter().map(|(_, _, web, onion, _)| (*web, *onion)));
    for (web, onion) in catalog {
        if host_of(web).is_some_and(|h| h == host) {
            return onion_location(onion);
        }
    }
    None
}

/// Outcome of opening a SOCKS connection to an onion service (Tor ExtendedErrors).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OnionReach {
    Online,
    /// Descriptor not found / invalid, intro or rendezvous failed, … (code, meaning).
    Failed(u8),
    /// The service needs client authorization (0xF4 missing, 0xF5 wrong key).
    AuthMissing,
    AuthWrong,
    Error(String),
}

/// Opens (and at once closes) a connection to `host:80` through the SOCKS port, without
/// sending any data, and reports Tor's SOCKS5 reply. `user` isolates the circuit.
pub fn probe_onion_socks(host: &str, socks_port: u16, user: &str) -> OnionReach {
    use std::io::Write;
    use std::net::TcpStream;
    let run = || -> Result<u8, String> {
        let mut s = TcpStream::connect(("127.0.0.1", socks_port)).map_err(|e| e.to_string())?;
        s.set_read_timeout(Some(Duration::from_secs(120))).map_err(|e| e.to_string())?;
        s.write_all(&[5, 1, 2]).map_err(|e| e.to_string())?;
        let mut r = [0u8; 2];
        s.read_exact(&mut r).map_err(|e| e.to_string())?;
        if r != [5, 2] {
            return Err("SOCKS auth refused".to_string());
        }
        let (u, p) = (user.as_bytes(), b"x");
        let mut auth = vec![1, u.len() as u8];
        auth.extend_from_slice(u);
        auth.push(p.len() as u8);
        auth.extend_from_slice(p);
        s.write_all(&auth).map_err(|e| e.to_string())?;
        s.read_exact(&mut r).map_err(|e| e.to_string())?;
        if r[1] != 0 {
            return Err("SOCKS auth failed".to_string());
        }
        let h = host.as_bytes();
        if h.len() > 255 {
            return Err("host too long".to_string());
        }
        let mut req = vec![5, 1, 0, 3, h.len() as u8];
        req.extend_from_slice(h);
        req.extend_from_slice(&80u16.to_be_bytes());
        s.write_all(&req).map_err(|e| e.to_string())?;
        let mut rep = [0u8; 4];
        s.read_exact(&mut rep).map_err(|e| e.to_string())?;
        Ok(rep[1])
    };
    match run() {
        Ok(0) => OnionReach::Online,
        Ok(0xF4) => OnionReach::AuthMissing,
        Ok(0xF5) => OnionReach::AuthWrong,
        Ok(code) => OnionReach::Failed(code),
        Err(e) => OnionReach::Error(e),
    }
}

/// The Tor Project's official onion services (from onion.torproject.org), added to a new
/// address book once: (name, clearnet address, onion address, description text key).
pub const OFFICIAL_ONIONS: &[(&str, &str, &str, &str)] = &[
    ("Tor Project", "https://www.torproject.org", "http://2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion", "bookmarks.desc.tp"),
    ("Tor Blog", "https://blog.torproject.org", "http://pzhdfe7jraknpj2qgu5cz2u3i4deuyfwmonvzu5i3nyw4t4bmg7o5pad.onion", "bookmarks.desc.blog"),
    ("Tor Forum", "https://forum.torproject.org", "http://v236xhqtyullodhf26szyjepvkbv6iitrhjgrqj4avaoukebkk6n6syd.onion", "bookmarks.desc.forum"),
    ("Tor Support", "https://support.torproject.org", "http://rzuwtpc4wb3xdzrj3yeajsvm3fkq4vbeubm2tdxaqruzzzgs5dwemlad.onion", "bookmarks.desc.support"),
    ("Tor Browser Manual", "https://tb-manual.torproject.org", "http://dsbqrprgkqqifztta6h3w7i2htjhnq7d3qkh3c7gvc35e66rrcv66did.onion", "bookmarks.desc.manual"),
    ("Tor Community", "https://community.torproject.org", "http://xmrhfasfg5suueegrnc4gsgyi2tyclcy5oz7f5drnrodmdtob6t2ioyd.onion", "bookmarks.desc.community"),
    ("Tor Bridges", "https://bridges.torproject.org", "http://yq5jjvr7drkjrelzhut7kgclfuro65jjlivyzfmxiq2kyv5lickrl4qd.onion", "bookmarks.desc.bridges"),
    ("Tor Metrics", "https://metrics.torproject.org", "http://hctxrvjzfpvmzh2jllqhgvvkoepxb4kfzdjm6h7egcwlumggtktiftid.onion", "bookmarks.desc.metrics"),
    ("Tor Download", "https://download.torproject.org", "http://vczcbkhpkhcywcyuyd7rfhu4bebsyscp2qoeyyvjva3km5py5rpisdid.onion", "bookmarks.desc.download"),
    ("Tor GitLab", "https://gitlab.torproject.org", "http://eweiibe6tdjsdprb4px6rqrzzcsi22m4koia44kc5pcjr7nec2rlxyad.onion", "bookmarks.desc.gitlab"),
    ("Tor Specifications", "https://spec.torproject.org", "http://i3xi5qxvbrngh3g6o7czwjfxwjzigook7zxzjmgwg5b7xnjcn5hzciad.onion", "bookmarks.desc.spec"),
    ("Tor Onion Services list", "https://onion.torproject.org", "http://xao2lxsmia2edq2n5zxg6uahx6xox2t7bfjw6b5vdzsxi7ezmqob6qid.onion", "bookmarks.desc.onions"),
    ("Snowflake", "https://snowflake.torproject.org", "http://oljlphash3bpqtrvqpr5gwzrhroziw4mddidi5d2qa4qjejcbrmoypqd.onion", "bookmarks.desc.snowflake"),
    ("Tails", "https://tails.net", "http://tzoz3bensgxyzs7da7lpgsn3a74h7hlbm4wa6ytq2tg6ktd57w22vqqd.onion", "bookmarks.desc.tails"),
];

/// Well-known services with official onion addresses, added to a new address book:
/// (group key, name, clearnet address, onion address, description text key). Keys are UI
/// text keys.
pub const RECOMMENDED_ONIONS: &[(&str, &str, &str, &str, &str)] = &[
    ("bookmarks.group_search", "DuckDuckGo", "https://duckduckgo.com", "https://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion", "bookmarks.desc.ddg"),
    ("bookmarks.group_search", "Brave Search", "https://search.brave.com", "https://search.brave4u7jddbv7cyviptqjc7jusxh72uik7zt6adtckl5f4nwy2v72qd.onion", "bookmarks.desc.brave"),
    ("bookmarks.group_search", "Ahmia", "https://ahmia.fi", "http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion", "bookmarks.desc.ahmia"),
    ("bookmarks.group_news", "BBC News", "https://www.bbc.com/news", "https://www.bbcnewsd73hkzno2ini43t4gblxvycyac5aw4gnv7t2rccijh7745uqd.onion", "bookmarks.desc.bbc"),
    ("bookmarks.group_news", "Deutsche Welle", "https://www.dw.com", "https://www.dwnewsgngmhlplxy6o2twtfgjnrnjxbegbwqx6wnotdhkzt562tszfid.onion", "bookmarks.desc.dw"),
    ("bookmarks.group_news", "The Guardian", "https://www.theguardian.com", "https://www.guardian2zotagl6tmjucg3lrhxdk4dw3lhbqnkvvkywawy3oqfoprid.onion", "bookmarks.desc.guardian"),
    ("bookmarks.group_news", "Bellingcat", "https://www.bellingcat.com", "http://bellcatmbguthn3age23lrbseln2lryzv3mt7whis7ktjw4qrestbzad.onion", "bookmarks.desc.bellingcat"),
    ("bookmarks.group_news", "BBC 中文", "https://www.bbc.com/zhongwen/trad", "https://www.bbcweb3hytmzhn5d532owbu6oqadra5z3ar726vq5kgwwn6aucdccrad.onion/zhongwen/trad", "bookmarks.desc.bbc_zh"),
    ("bookmarks.group_news", "德國之聲中文", "https://www.dw.com/zh/", "https://www.dwnewsgngmhlplxy6o2twtfgjnrnjxbegbwqx6wnotdhkzt562tszfid.onion/zh/", "bookmarks.desc.dw_zh"),
    ("bookmarks.group_news", "SecureDrop", "https://securedrop.org", "http://sdolvtfhatvsysc6l34d65ymdwxcujausv7k5jk4cy5ttzhjoi6fzvyd.onion", "bookmarks.desc.securedrop"),
    ("bookmarks.group_security", "DEF CON", "https://defcon.org", "http://g7ejphhubv5idbbu3hb3wawrs5adw7tkx7yjabnf65xtzztgg4hcsqqd.onion", "bookmarks.desc.defcon"),
    ("bookmarks.group_security", "DEF CON Media", "https://media.defcon.org", "http://m6rqq6kocsyugo2laitup5nn32bwm3lh677chuodjfmggczoafzwfcad.onion", "bookmarks.desc.defcon_media"),
    ("bookmarks.group_security", "Kicksecure", "https://www.kicksecure.com", "http://www.w5j6stm77zs6652pgsij4awcjeel3eco7kvipheu6mtr623eyyehj4yd.onion", "bookmarks.desc.kicksecure"),
    ("bookmarks.group_security", "Qubes OS Forum", "https://forum.qubes-os.org", "http://forum.qubesosfasa4zl44o4tws22di6kepyzfeqv3tg4e3ztknltfxqrymdad.onion", "bookmarks.desc.qubes_forum"),
    ("bookmarks.group_security", "Whonix Forums", "https://forums.whonix.org", "http://forums.dds6qkxpwdeubwucdiaord2xgbbeyds25rbsgr73tbfpqpt4a6vjwsyd.onion", "bookmarks.desc.whonix_forums"),
    ("bookmarks.group_security", "Riseup", "https://riseup.net", "http://vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion", "bookmarks.desc.riseup"),
    ("bookmarks.group_security", "Systemli", "https://www.systemli.org", "http://7sk2kov2xwx6cbc32phynrifegg6pklmzs7luwcggtzrnlsolxxuyfyd.onion/en/index.html", "bookmarks.desc.systemli"),
    ("bookmarks.group_security", "OnionShare", "https://onionshare.org", "http://lldan5gahapx5k7iafb3s4ikijc4ni7gx5iywdflkba5y2ezyg6sjgyd.onion", "bookmarks.desc.onionshare"),
    ("bookmarks.group_privacy", "Proton", "https://proton.me", "https://protonmailrmez3lotccipshtkleegetolb73fuirgj7r4o4vfu7ozyd.onion", "bookmarks.desc.proton"),
    ("bookmarks.group_privacy", "Privacy Guides", "https://www.privacyguides.org", "http://www.xoe4vn5uwdztif6goazfbmogh6wh5jc4up35bqdflu6bkdc5cas5vjqd.onion", "bookmarks.desc.privacyguides"),
    ("bookmarks.group_privacy", "Mullvad", "https://mullvad.net", "http://o54hon2e2vj6c7m3aqqu6uyece65by3vgoxxhlqlsvkmacw6a7m7kiad.onion", "bookmarks.desc.mullvad"),
    ("bookmarks.group_privacy", "Internet Archive", "https://archive.org", "https://archivep75mbjunhxc6x4j5mwjmomyxb573v42baldlqu56ruil2oiad.onion", "bookmarks.desc.archive"),
    ("bookmarks.group_privacy", "Archive.today", "https://archive.today", "http://archiveiya74codqgiixo33q62qlrqtkgmcitqx5u2oeqnmn5bpcbiyd.onion", "bookmarks.desc.archive_today"),
    ("bookmarks.group_privacy", "Debian", "https://www.debian.org", "http://jvgypgbnfyvfopg5msp6nwr2sl2fd6xmnguq35n7rfkw3yungjn2i4yd.onion", "bookmarks.desc.debian"),
    ("bookmarks.group_privacy", "Qubes OS", "https://www.qubes-os.org", "http://www.qubesosfasa4zl44o4tws22di6kepyzfeqv3tg4e3ztknltfxqrymdad.onion", "bookmarks.desc.qubes"),
    ("bookmarks.group_privacy", "Whonix", "https://www.whonix.org", "http://dds6qkxpwdeubwucdiaord2xgbbeyds25rbsgr73tbfpqpt4a6vjwsyd.onion", "bookmarks.desc.whonix"),
    ("bookmarks.group_social", "Reddit", "https://www.reddit.com", "https://www.reddittorjg6rue252oqsxryoxengawnmo46qy4kyii5wtqnwfj4ooad.onion", "bookmarks.desc.reddit"),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_and_urls() {
        assert_eq!(host_of("https://User@Ex.ample.org:8443/a?b").as_deref(), Some("ex.ample.org"));
        assert_eq!(host_of("example.org/path").as_deref(), Some("example.org"));
        assert_eq!(open_url("example.org").as_deref(), Some("https://example.org"));
        assert_eq!(open_url("abc.onion/x").as_deref(), Some("http://abc.onion/x"));
        assert_eq!(open_url("http://x.org").as_deref(), Some("http://x.org"));
        assert_eq!(open_url("example.org:8080/a").as_deref(), Some("https://example.org:8080/a"));
        for bad in [
            "file://attacker/share/x.exe",
            "FILE:///C:/Windows/System32/calc.exe",
            "ms-msdt://id",
            "ms-msdt:/id PCWDiagnostic",
            "search-ms:query=x",
            "smb://attacker/s",
            "javascript:alert(1)",
            "https://",
            "",
        ] {
            assert_eq!(open_url(bad), None, "{bad}");
        }
    }

    #[test]
    fn sha3_and_onion_checks() {
        assert_eq!(hex::encode(sha3_256(b"")), "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
        assert_eq!(hex::encode(sha3_256(b"abc")), "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
        let long = vec![b'a'; 200];
        assert_eq!(hex::encode(sha3_256(&long)).len(), 64);
        // The Tor Project's own onion service.
        let tp = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";
        assert_eq!(check_onion(tp), OnionCheck::Valid);
        assert_eq!(check_onion(&tp.replacen("2", "3", 1)), OnionCheck::BadChecksum);
        assert_eq!(check_onion("expyuzz4wqqyqhjn.onion"), OnionCheck::V2Retired);
        assert_eq!(check_onion("abc.onion"), OnionCheck::Malformed);
        assert_eq!(onion_id(&format!("www.{tp}")).as_deref(), Some(&tp[..56]));
    }

    #[test]
    fn official_onions_are_valid() {
        for (name, _, onion, _) in OFFICIAL_ONIONS {
            let host = host_of(onion).unwrap();
            assert_eq!(check_onion(&host), OnionCheck::Valid, "{name}");
        }
        for (_, name, _, onion, _) in RECOMMENDED_ONIONS {
            let host = host_of(onion).unwrap();
            assert_eq!(check_onion(&host), OnionCheck::Valid, "{name}");
        }
    }

    #[test]
    fn finds_icon_links() {
        let html = r#"<head><link rel="stylesheet" href="/a.css"><LINK REL='shortcut icon' href='/fav.ico'><link href="https://cdn.x/i.png" rel="icon"><link rel="icon" href="/i.svg"></head>"#;
        let l = icon_links(html, "https://x.org");
        // The icon on another site (a tracker, a CDN) is not fetched.
        assert_eq!(l, vec!["https://x.org/fav.ico".to_string()]);
    }
}

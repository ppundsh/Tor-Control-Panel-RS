use crate::models::{RouterFlags, RouterInfo, TorVersion};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::net::IpAddr;
use std::path::Path;
use thiserror::Error;

/// Zero-trust upper bound for consensus / descriptor file size (64 MiB).
const MAX_CONSENSUS_BYTES: u64 = 64 * 1024 * 1024;
const MAX_LINE_LEN: usize = 8192;

#[derive(Debug, Error)]
pub enum ParseError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("File exceeds maximum safe size ({0} bytes)")]
    FileTooLarge(u64),
}

#[derive(Debug, Default)]
pub struct ConsensusData {
    pub routers: Vec<RouterInfo>,
    /// `valid-after` time (unix seconds).
    pub valid_after: Option<i64>,
    pub client_versions: Vec<TorVersion>,
    pub server_versions: Vec<TorVersion>,
}

/// Parses Tor `cached-microdesc-consensus` with bounded memory and line limits.
pub fn parse_consensus_file(path: &Path) -> Result<ConsensusData, ParseError> {
    let file = File::open(path)?;
    let meta = file.metadata()?;
    if meta.len() > MAX_CONSENSUS_BYTES {
        return Err(ParseError::FileTooLarge(meta.len()));
    }
    let reader = BufReader::new(file);
    let mut out = ConsensusData::default();
    let mut current: Option<RouterInfo> = None;

    for line_res in reader.lines() {
        let line = line_res?;
        if line.len() > MAX_LINE_LEN {
            continue;
        }
        if let Some(rest) = line.strip_prefix("valid-after ") {
            out.valid_after = crate::clock::parse_utc_datetime(rest);
        } else if let Some(rest) = line.strip_prefix("client-versions ") {
            out.client_versions = rest.split(',').filter_map(TorVersion::parse).collect();
        } else if let Some(rest) = line.strip_prefix("server-versions ") {
            out.server_versions = rest.split(',').filter_map(TorVersion::parse).collect();
        } else if let Some(rest) = line.strip_prefix("r ") {
            if let Some(prev) = current.take() {
                out.routers.push(prev);
            }
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.len() >= 7 {
                let nickname = parts[0].to_string();
                let fingerprint =
                    base64_identity_to_hex(parts[1]).unwrap_or_else(|| parts[1].to_string());
                let ipv4 = parts[4].parse::<IpAddr>().ok();
                let or_port_v4 = parts[5].parse::<u16>().unwrap_or(0);
                let dir_port = parts[6].parse::<u16>().unwrap_or(0);
                let mut flags = RouterFlags::default();
                flags.insert(RouterFlags::RELAY);
                current = Some(RouterInfo {
                    fingerprint,
                    nickname,
                    ipv4,
                    or_port_v4,
                    ipv6: None,
                    or_port_v6: 0,
                    dir_port,
                    flags,
                    version: String::new(),
                    bandwidth_kb: 0,
                    country_code: String::new(),
                    ping_ms: None,
                    port_alive: None,
                    transport: String::new(),
                    is_bridge: false,
                    bridge_line: None,
                });
            }
        } else if let Some(rest) = line.strip_prefix("a ") {
            if let Some(r) = current.as_mut() {
                if let Some((ip_part, port_part)) = rest.trim().rsplit_once(':') {
                    let ip_clean = ip_part.trim_start_matches('[').trim_end_matches(']');
                    if let Ok(ip) = ip_clean.parse::<IpAddr>() {
                        r.ipv6 = Some(ip);
                        r.or_port_v6 = port_part.parse::<u16>().unwrap_or(0);
                    }
                }
            }
        } else if let Some(rest) = line.strip_prefix("s ") {
            if let Some(r) = current.as_mut() {
                for flag in rest.split_whitespace() {
                    match flag {
                        "Authority" => r.flags.insert(RouterFlags::AUTHORITY),
                        "BadExit" => r.flags.insert(RouterFlags::BAD_EXIT),
                        "Exit" => r.flags.insert(RouterFlags::EXIT),
                        "Fast" => r.flags.insert(RouterFlags::FAST),
                        "Guard" => r.flags.insert(RouterFlags::GUARD),
                        "HSDir" => r.flags.insert(RouterFlags::HS_DIR),
                        "Stable" => r.flags.insert(RouterFlags::STABLE),
                        "V2Dir" => r.flags.insert(RouterFlags::V2_DIR),
                        "MiddleOnly" => r.flags.insert(RouterFlags::MIDDLE_ONLY),
                        _ => {}
                    }
                }
            }
        } else if let Some(rest) = line.strip_prefix("v ") {
            if let Some(r) = current.as_mut() {
                r.version = rest.trim().to_string();
            }
        } else if let Some(rest) = line.strip_prefix("pr ") {
            if let Some(r) = current.as_mut() {
                if rest.contains("Conflux=") {
                    r.flags.insert(RouterFlags::CONFLUX);
                }
            }
        } else if let Some(rest) = line.strip_prefix("w ") {
            if let Some(r) = current.as_mut() {
                for tok in rest.split_whitespace() {
                    if let Some(bw) = tok.strip_prefix("Bandwidth=") {
                        r.bandwidth_kb = bw.parse::<u64>().unwrap_or(0);
                    }
                }
            }
        }
    }
    if let Some(prev) = current.take() {
        out.routers.push(prev);
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedBridgeLine {
    pub transport: String,
    pub endpoint: String,
    pub fingerprint: Option<String>,
}

/// Validates and parses a Tor bridge line (`obfs4`, `webtunnel`, `snowflake`, `meek_lite`, `conjure`, or vanilla).
pub fn parse_bridge_line(line: &str) -> Option<ParsedBridgeLine> {
    let trimmed = line.trim().trim_start_matches("Bridge ").trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if parts.is_empty() {
        return None;
    }
    let known_pts = ["obfs4", "obfs3", "obfs2", "scramblesuit", "meek_lite", "snowflake", "webtunnel", "conjure"];
    if known_pts.contains(&parts[0]) {
        if parts.len() < 2 {
            return None;
        }
        let fp = parts
            .get(2)
            .filter(|s| s.len() == 40 && s.chars().all(|c| c.is_ascii_hexdigit()))
            .map(|s| s.to_ascii_uppercase());
        Some(ParsedBridgeLine {
            transport: parts[0].to_string(),
            endpoint: parts[1].to_string(),
            fingerprint: fp,
        })
    } else {
        // Vanilla bridge: <IP>:<PORT> [FINGERPRINT]
        if !parts[0].contains(':') {
            return None;
        }
        let fp = parts
            .get(1)
            .filter(|s| s.len() == 40 && s.chars().all(|c| c.is_ascii_hexdigit()))
            .map(|s| s.to_ascii_uppercase());
        Some(ParsedBridgeLine {
            transport: "vanilla".to_string(),
            endpoint: parts[0].to_string(),
            fingerprint: fp,
        })
    }
}

/// Decodes a Tor consensus Base64 SHA-1 identity (27-28 chars) into a 40-char uppercase HEX fingerprint.
pub fn base64_identity_to_hex(b64: &str) -> Option<String> {
    let s = b64.trim().trim_end_matches('=');
    if s.len() != 27 {
        return None;
    }
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    let mut bytes = Vec::with_capacity(20);
    for b in s.bytes() {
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
    let mut hex = String::with_capacity(40);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{byte:02X}");
    }
    Some(hex)
}

/// Normalizes a torrc node-list token (e.g. converts legacy `$<27-char-base64>` to `$<40-char-hex>`).
pub fn normalize_tor_node_entry(entry: &str) -> String {
    let trimmed = entry.trim();
    if let Some(rest) = trimmed.strip_prefix('$') {
        if let Some(hex) = base64_identity_to_hex(rest) {
            return format!("${hex}");
        }
    } else if let Some(hex) = base64_identity_to_hex(trimmed) {
        return format!("${hex}");
    }
    trimmed.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_modern_pt_bridge_lines() {
        let wt = "webtunnel 192.0.2.5:443 url=https://example.com/secret";
        let p = parse_bridge_line(wt).unwrap();
        assert_eq!(p.transport, "webtunnel");
        assert_eq!(p.endpoint, "192.0.2.5:443");

        let ob = "obfs4 5.45.103.192:2828 EE6B1DE5DEEAD9CFFE970360C3306C81BC6E8030 cert=abc iat-mode=0";
        let p2 = parse_bridge_line(ob).unwrap();
        assert_eq!(p2.transport, "obfs4");
        assert_eq!(
            p2.fingerprint.as_deref(),
            Some("EE6B1DE5DEEAD9CFFE970360C3306C81BC6E8030")
        );
    }

    #[test]
    fn decodes_consensus_base64_identity_to_hex() {
        let hex = base64_identity_to_hex("zbJfpazFDxm6JDteT17tTld+RSs").unwrap();
        assert_eq!(hex.len(), 40);
        assert!(hex.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(
            normalize_tor_node_entry("$zbJfpazFDxm6JDteT17tTld+RSs"),
            format!("${hex}")
        );
    }
}

use std::path::{Component, Path, PathBuf};
use thiserror::Error;

/// Maximum allowed length for single-line torrc values and paths.
pub const MAX_TORRC_VALUE_LEN: usize = 4096;
pub const MAX_LOCAL_PATH_LEN: usize = 260;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SanitizeError {
    #[error("Value contains forbidden control, newline, or null characters")]
    ForbiddenControlChars,
    #[error("Value exceeds maximum allowed length ({0} chars)")]
    TooLong(usize),
    #[error("Path contains parent traversal (..)")]
    PathTraversal,
    #[error("UNC or device paths (\\\\) are forbidden")]
    UncPathForbidden,
    #[error("NTFS alternate data streams (:) are forbidden")]
    AlternateDataStream,
    #[error("Path contains Unicode spoofing characters (RTLO / zero-width)")]
    UnicodeSpoofing,
    #[error("Path must be absolute")]
    NotAbsolute,
    #[error("Windows reserved device name is forbidden")]
    ReservedDeviceName,
    #[error("Executable path is inside an untrusted temporary or downloads directory")]
    UntrustedExecutableDir,
}

/// Returns true if a character is a Unicode bidi override or zero-width spoofing character.
#[inline]
pub fn is_spoofing_char(c: char) -> bool {
    matches!(
        c,
        '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

/// Strips C0/C1 control characters (except optional space) and Unicode spoofing chars.
pub fn strip_dangerous_chars(input: &str) -> String {
    input
        .chars()
        .filter(|&c| !c.is_control() && !is_spoofing_char(c))
        .collect()
}

/// Validates a single-line `torrc` option value against newline / null / control injection.
pub fn validate_torrc_value(input: &str) -> Result<String, SanitizeError> {
    if input.len() > MAX_TORRC_VALUE_LEN {
        return Err(SanitizeError::TooLong(MAX_TORRC_VALUE_LEN));
    }
    for c in input.chars() {
        if c == '\r' || c == '\n' || c == '\0' || c.is_control() {
            return Err(SanitizeError::ForbiddenControlChars);
        }
        if is_spoofing_char(c) {
            return Err(SanitizeError::UnicodeSpoofing);
        }
    }
    Ok(input.trim().to_string())
}

/// C-style escapes `\\` and `"` and wraps the value in double quotes.
fn c_quote(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for c in input.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Encodes an already-validated value so that tor's torrc parser reads it back verbatim.
///
/// Unquoted torrc values have two pitfalls that newline filtering alone does not cover:
/// a trailing `\` continues the entry onto the next line (swallowing the next directive),
/// and `#` starts a comment (silently truncating the value). A value starting with `"` is
/// parsed as a quoted string. In any of these cases the value is emitted as a C-escaped
/// quoted string, which tor decodes before handing it to the option parser.
pub fn encode_torrc_value(value: &str) -> String {
    if value.ends_with('\\') || value.contains('#') || value.starts_with('"') {
        c_quote(value)
    } else {
        value.to_string()
    }
}

/// Encodes a value as a control-spec `QuotedString` (escaping `\\` and `"`).
/// Callers must reject CR/LF/NUL beforehand (see [`validate_torrc_value`]).
pub fn control_quoted_string(value: &str) -> String {
    c_quote(value)
}

/// Validates a local filesystem path under zero-trust rules.
pub fn validate_safe_local_path(path: &Path, is_executable: bool) -> Result<PathBuf, SanitizeError> {
    let raw = path.to_string_lossy();
    if raw.len() > MAX_LOCAL_PATH_LEN {
        return Err(SanitizeError::TooLong(MAX_LOCAL_PATH_LEN));
    }
    if raw.starts_with(r"\\") || raw.starts_with("//") {
        return Err(SanitizeError::UncPathForbidden);
    }
    for c in raw.chars() {
        if c.is_control() {
            return Err(SanitizeError::ForbiddenControlChars);
        }
        if is_spoofing_char(c) {
            return Err(SanitizeError::UnicodeSpoofing);
        }
    }
    if !path.is_absolute() {
        return Err(SanitizeError::NotAbsolute);
    }

    let mut seen_prefix = false;
    for comp in path.components() {
        match comp {
            Component::Prefix(_) => {
                seen_prefix = true;
            }
            Component::ParentDir => return Err(SanitizeError::PathTraversal),
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s.contains(':') {
                    return Err(SanitizeError::AlternateDataStream);
                }
                let stem = s.split('.').next().unwrap_or("").to_ascii_uppercase();
                if matches!(
                    stem.as_str(),
                    "CON"
                        | "PRN"
                        | "AUX"
                        | "NUL"
                        | "COM1"
                        | "COM2"
                        | "COM3"
                        | "COM4"
                        | "COM5"
                        | "COM6"
                        | "COM7"
                        | "COM8"
                        | "COM9"
                        | "LPT1"
                        | "LPT2"
                        | "LPT3"
                        | "LPT4"
                        | "LPT5"
                        | "LPT6"
                        | "LPT7"
                        | "LPT8"
                        | "LPT9"
                ) {
                    return Err(SanitizeError::ReservedDeviceName);
                }
            }
            _ => {}
        }
    }

    if !seen_prefix && cfg!(windows) {
        return Err(SanitizeError::NotAbsolute);
    }

    if is_executable {
        let lower = raw.to_ascii_lowercase();
        if lower.contains(r"\appdata\local\temp\")
            || lower.contains(r"\windows\temp\")
            || lower.contains(r"\downloads\")
        {
            return Err(SanitizeError::UntrustedExecutableDir);
        }
    }

    Ok(path.to_path_buf())
}

/// Checks whether a host/address string is strictly loopback.
pub fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim();
    trimmed == "127.0.0.1" || trimmed.eq_ignore_ascii_case("localhost") || trimmed == "::1" || trimmed == "[::1]"
}

fn split_host_port(raw: &str) -> (&str, &str) {
    if raw.starts_with('[') {
        if let Some(close) = raw.find(']') {
            let after = &raw[close + 1..];
            if let Some(port) = after.strip_prefix(':') {
                if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
                    return (&raw[..=close], after);
                }
            }
            return (&raw[..=close], "");
        }
    }
    if let Some((host, port)) = raw.rsplit_once(':') {
        if !host.contains(':') && !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
            return (host, &raw[host.len()..]);
        }
    }
    (raw, "")
}

/// Masks a stream target (`host`, `host:port`, `.onion:port`, IP) down to its first
/// 2 characters + `***` (preserving `.onion`, clearnet TLD, and `:port`) so browsing
/// destinations are never stored or shown in plain text in monitoring memory or UI.
pub fn mask_target(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let (host, port_suffix) = split_host_port(trimmed);
    if is_loopback_host(host) {
        return trimmed.to_string();
    }
    let host_lower = host.trim_end_matches('.').to_ascii_lowercase();
    if host_lower.ends_with(".onion") {
        let stem_owned: String;
        let stem = if let Some(id) = crate::favicon::onion_id(&host_lower) {
            stem_owned = id;
            stem_owned.as_str()
        } else {
            let without = host_lower.trim_end_matches(".onion");
            let stripped = without.strip_prefix("www.").unwrap_or(without);
            stripped.rsplit('.').next().unwrap_or(stripped)
        };
        let prefix: String = stem.chars().take(2).collect();
        return format!("{prefix}***.onion{port_suffix}");
    }
    if host_lower.parse::<std::net::Ipv4Addr>().is_ok() {
        let prefix: String = host_lower.chars().take(2).collect();
        return format!("{prefix}***{port_suffix}");
    }
    let bare_v6 = host_lower.trim_matches(|c| c == '[' || c == ']');
    if bare_v6.parse::<std::net::Ipv6Addr>().is_ok() {
        let prefix: String = bare_v6.chars().take(2).collect();
        return format!("[{prefix}***]{port_suffix}");
    }
    let stripped = match host_lower.strip_prefix("www.") {
        Some(rest) if rest.contains('.') => rest,
        _ => host_lower.as_str(),
    };
    if let Some((stem, tld)) = stripped.rsplit_once('.') {
        if (2..=12).contains(&tld.len()) && tld.chars().all(|c| c.is_ascii_alphabetic()) {
            let prefix: String = stem.chars().take(2).collect();
            return format!("{prefix}***.{tld}{port_suffix}");
        }
    }
    let prefix: String = host_lower.chars().take(2).collect();
    format!("{prefix}***{port_suffix}")
}

/// Masks a `SOCKS` username used for Tor Browser first-party site isolation while keeping
/// internal address-book isolation tokens (`bm` + 16 hex digits) intact.
pub fn mask_socks_username(user: &str) -> String {
    let trimmed = user.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.len() == 18 && trimmed.starts_with("bm") && trimmed[2..].chars().all(|c| c.is_ascii_hexdigit()) {
        return trimmed.to_string();
    }
    mask_target(trimmed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_torrc_newline_injection() {
        let bad = "127.0.0.1:9050\nControlPort 0.0.0.0:9051";
        assert_eq!(validate_torrc_value(bad), Err(SanitizeError::ForbiddenControlChars));
    }

    #[test]
    fn rejects_unicode_rtlo_spoofing() {
        let bad = "obfs4\u{202E}exe.txt";
        assert_eq!(validate_torrc_value(bad), Err(SanitizeError::UnicodeSpoofing));
    }

    #[cfg(windows)]
    #[test]
    fn rejects_unc_and_traversal_paths() {
        assert_eq!(
            validate_safe_local_path(Path::new(r"\\evil-server\share\tor.exe"), true),
            Err(SanitizeError::UncPathForbidden)
        );
        assert_eq!(
            validate_safe_local_path(Path::new(r"C:\Tor\..\Temp\tor.exe"), true),
            Err(SanitizeError::PathTraversal)
        );
        assert_eq!(
            validate_safe_local_path(Path::new(r"C:\Tor\tor.exe:hidden"), true),
            Err(SanitizeError::AlternateDataStream)
        );
        assert_eq!(
            validate_safe_local_path(Path::new(r"C:\Users\someone\Downloads\tor.exe"), true),
            Err(SanitizeError::UntrustedExecutableDir)
        );
    }

    #[test]
    fn torrc_encoding_quotes_only_when_needed() {
        assert_eq!(encode_torrc_value("127.0.0.1:9050"), "127.0.0.1:9050");
        assert_eq!(encode_torrc_value(r"C:\Tor\data"), r"C:\Tor\data");
        assert_eq!(encode_torrc_value(r"D:\hs\site\"), r#""D:\\hs\\site\\""#);
        assert_eq!(encode_torrc_value("a #b"), r#""a #b""#);
        assert_eq!(encode_torrc_value(r#""x"#), r#""\"x""#);
    }

    #[test]
    fn control_quoting_escapes_backslash_and_quote() {
        assert_eq!(control_quoted_string(r#"a\b"c"#), r#""a\\b\"c""#);
    }

    #[cfg(windows)]
    #[test]
    fn accepts_valid_tor_path() {
        let p = Path::new(r"C:\Program Files\Tor\tor.exe");
        assert!(validate_safe_local_path(p, true).is_ok());
    }

    #[test]
    fn masks_targets_preserving_prefix_and_type() {
        assert_eq!(mask_target(""), "");
        assert_eq!(
            mask_target("bbcnewsd73hkzno2ini43t4gblxvycyac5aw4gnv7t2rccijh7745uqd.onion:443"),
            "bb***.onion:443"
        );
        assert_eq!(
            mask_target("www.bbcnewsd73hkzno2ini43t4gblxvycyac5aw4gnv7t2rccijh7745uqd.onion"),
            "bb***.onion"
        );
        assert_eq!(mask_target("www.example.com:443"), "ex***.com:443");
        assert_eq!(mask_target("sub.github.com:443"), "su***.com:443");
        assert_eq!(mask_target("162.159.152.4:443"), "16***:443");
        assert_eq!(mask_target("[2606:4700::1]:443"), "[26***]:443");
        assert_eq!(mask_target("127.0.0.1:9050"), "127.0.0.1:9050");
        assert_eq!(mask_socks_username("bm0123456789abcdef"), "bm0123456789abcdef");
        assert_eq!(mask_socks_username("www.example.com"), "ex***.com");
        assert_eq!(
            mask_socks_username("duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion"),
            "du***.onion"
        );
    }
}

//! Temporary onion services (`ADD_ONION` / `DEL_ONION` on the control port).
//!
//! A temporary service exists only while this panel's control connection is open: it
//! needs no torrc change and no Tor restart, and it disappears when the panel or Tor
//! stops (unless its key was kept and it is added again).
//!
//! The API is shared by every feature that publishes something for a short time:
//! a service made by hand on the Hidden Services page ([`EphemeralOwner::User`]) and,
//! later, temporary file sharing ([`EphemeralOwner::FileShare`]), which will run a
//! local web server on 127.0.0.1 and publish it with an [`EphemeralSpec`] of its own.

use zeroize::Zeroizing;

/// Who made a temporary service (shown on the page; only the owner stops it
/// automatically).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EphemeralOwner {
    /// Made by hand on the Hidden Services page.
    User,
    /// Reserved for temporary file sharing: the share's local web server.
    FileShare,
}

/// One forwarded port: `virt` on the .onion address goes to `127.0.0.1:target`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EphemeralPort {
    pub virt: u16,
    pub target: u16,
}

/// What to publish.
#[derive(Debug, Clone)]
pub struct EphemeralSpec {
    pub owner: EphemeralOwner,
    /// Name shown on the page (never sent to tor).
    pub label: String,
    pub ports: Vec<EphemeralPort>,
    /// Client authorization: x25519 public keys (base32). Empty: anyone with the address.
    pub client_auth_v3: Vec<String>,
    /// Keep the service key (to publish the same address again later). Off: tor
    /// discards it and the address is used once.
    pub keep_key: bool,
    /// An earlier kept key (`ED25519-V3:<base64>`), to publish the same address again.
    pub reuse_key: Option<Zeroizing<String>>,
    /// Streams per rendezvous circuit (0 = unlimited).
    pub max_streams: u32,
}

/// A published temporary service.
#[derive(Debug, Clone)]
pub struct EphemeralService {
    /// The 56-character service id (address without `.onion`).
    pub service_id: String,
    pub owner: EphemeralOwner,
    pub label: String,
    pub ports: Vec<EphemeralPort>,
    pub client_auth: usize,
    /// The key, when `keep_key` was set (`ED25519-V3:<base64>`).
    pub private_key: Option<Zeroizing<String>>,
    pub created_unix: u64,
}

impl EphemeralService {
    pub fn onion_address(&self) -> String {
        format!("{}.onion", self.service_id)
    }
}

/// Largest number of ports and authorized clients in one service.
pub const MAX_PORTS: usize = 16;
pub const MAX_CLIENTS: usize = 64;

/// The `ADD_ONION` line for `spec` (validated: only ports, known flags and checked
/// keys are written).
pub fn add_onion_command(spec: &EphemeralSpec) -> Result<Zeroizing<String>, String> {
    if spec.ports.is_empty() || spec.ports.len() > MAX_PORTS {
        return Err("1 to 16 ports".to_string());
    }
    if spec.client_auth_v3.len() > MAX_CLIENTS {
        return Err("too many authorized clients".to_string());
    }
    let key = match &spec.reuse_key {
        Some(k) => {
            let blob = k.strip_prefix("ED25519-V3:").ok_or_else(|| "unsupported key type".to_string())?;
            if blob.is_empty() || !blob.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=')) {
                return Err("invalid key".to_string());
            }
            format!("ED25519-V3:{blob}")
        }
        None => "NEW:ED25519-V3".to_string(),
    };
    let mut flags = Vec::new();
    if !spec.keep_key || spec.reuse_key.is_some() {
        flags.push("DiscardPK");
    }
    if !spec.client_auth_v3.is_empty() {
        flags.push("V3Auth");
    }
    let mut line = format!("ADD_ONION {key}");
    if !flags.is_empty() {
        line.push_str(&format!(" Flags={}", flags.join(",")));
    }
    if spec.max_streams > 0 {
        line.push_str(&format!(" MaxStreams={}", spec.max_streams.min(65_535)));
    }
    for p in &spec.ports {
        if p.virt == 0 || p.target == 0 {
            return Err("invalid port".to_string());
        }
        line.push_str(&format!(" Port={},127.0.0.1:{}", p.virt, p.target));
    }
    for k in &spec.client_auth_v3 {
        let key = crate::hs_auth::parse_public_key(k).ok_or_else(|| "invalid client public key".to_string())?;
        line.push_str(&format!(" ClientAuthV3={key}"));
    }
    line.push_str("\r\n");
    Ok(Zeroizing::new(line))
}

/// Reads the `ServiceID` (and `PrivateKey`) of an `ADD_ONION` reply.
pub fn parse_add_onion_reply(spec: &EphemeralSpec, pairs: &[(String, String)]) -> Result<EphemeralService, String> {
    let id = pairs
        .iter()
        .find(|(k, _)| k == "ServiceID")
        .map(|(_, v)| v.trim().to_ascii_lowercase())
        .filter(|v| v.len() == 56 && v.chars().all(|c| c.is_ascii_lowercase() || ('2'..='7').contains(&c)))
        .ok_or_else(|| "no service id in the reply".to_string())?;
    let private_key = pairs
        .iter()
        .find(|(k, _)| k == "PrivateKey")
        .map(|(_, v)| Zeroizing::new(v.trim().to_string()))
        .or_else(|| spec.reuse_key.clone());
    Ok(EphemeralService {
        service_id: id,
        owner: spec.owner,
        label: spec.label.clone(),
        ports: spec.ports.clone(),
        client_auth: spec.client_auth_v3.len(),
        private_key: if spec.keep_key { private_key } else { None },
        created_unix: crate::clock::unix_now_u64(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> EphemeralSpec {
        EphemeralSpec {
            owner: EphemeralOwner::User,
            label: "test".into(),
            ports: vec![EphemeralPort { virt: 80, target: 8080 }],
            client_auth_v3: vec![],
            keep_key: false,
            reuse_key: None,
            max_streams: 0,
        }
    }

    #[test]
    fn command_lines() {
        assert_eq!(add_onion_command(&spec()).unwrap().as_str(), "ADD_ONION NEW:ED25519-V3 Flags=DiscardPK Port=80,127.0.0.1:8080\r\n");
        let mut s = spec();
        s.keep_key = true;
        s.client_auth_v3 = vec!["N2NU7BSRL6YODZCYPN4CREB54TYLKGIE2KYOQWLFYC23ZJVCE5DQ".into()];
        s.max_streams = 10;
        assert_eq!(
            add_onion_command(&s).unwrap().as_str(),
            "ADD_ONION NEW:ED25519-V3 Flags=V3Auth MaxStreams=10 Port=80,127.0.0.1:8080 ClientAuthV3=N2NU7BSRL6YODZCYPN4CREB54TYLKGIE2KYOQWLFYC23ZJVCE5DQ\r\n" // gitleaks:allow (a public key, for this test)
        );
    }

    #[test]
    fn rejects_bad_input() {
        let mut s = spec();
        s.ports.clear();
        assert!(add_onion_command(&s).is_err());
        let mut s = spec();
        s.client_auth_v3 = vec!["x Port=1".into()];
        assert!(add_onion_command(&s).is_err());
        let mut s = spec();
        s.reuse_key = Some(Zeroizing::new("ED25519-V3:abc def\r\nSIGNAL".into()));
        assert!(add_onion_command(&s).is_err());
    }

    #[test]
    fn reply() {
        let pairs = vec![
            ("ServiceID".to_string(), "a".repeat(56)),
            ("PrivateKey".to_string(), "ED25519-V3:QUJD".to_string()),
        ];
        let mut s = spec();
        s.keep_key = true;
        let svc = parse_add_onion_reply(&s, &pairs).unwrap();
        assert_eq!(svc.onion_address(), format!("{}.onion", "a".repeat(56)));
        assert_eq!(svc.private_key.as_deref().map(|k| k.as_str()), Some("ED25519-V3:QUJD"));
        assert!(parse_add_onion_reply(&spec(), &[("ServiceID".into(), "bad".into())]).is_err());
    }
}

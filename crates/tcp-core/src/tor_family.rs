//! Relay families from Tor's own directory data, read from the local data folder.
//!
//! Tor downloads a microdescriptor for every relay; each one carries the relay's
//! family: the older `family` line (relays it declares, `MyFamily`) and, with Happy
//! Families, a `family-ids` line (family keys the relay proved it holds). Reading these
//! local files gives the same family information Tor uses for path selection without
//! downloading anything, so the Onionoo request can leave the large family fields out.
//!
//! * `cached-microdesc-consensus`: maps each relay to its microdescriptor digest
//!   (`m` line) — the base64 SHA-256 of the microdescriptor text.
//! * `cached-microdescs` and `cached-microdescs.new`: the microdescriptors.
//!
//! Families:
//! * effective: both relays list each other (`family`), or they share a family ID
//!   (`family-ids`, cryptographically proven);
//! * alleged: listed by this relay, but not listing it back.

use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::Path;

/// Largest microdescriptor file read.
const MAX_MD_FILE_BYTES: u64 = 128 * 1024 * 1024;
/// Largest consensus file read.
const MAX_CONSENSUS_BYTES: u64 = 64 * 1024 * 1024;

/// A relay's family in compact form: member counts and a key the family shares.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FamilyInfo {
    pub effective: u32,
    pub alleged: u32,
    /// Smallest fingerprint of the relay and its effective members.
    pub key: Option<String>,
}

/// Families of every relay in the current consensus.
#[derive(Debug, Default, Clone)]
pub struct TorFamilies {
    /// Upper-case hex fingerprint → family (only relays with any family).
    pub family: HashMap<String, FamilyInfo>,
    /// Relays whose microdescriptor was found.
    pub relays_with_md: usize,
    /// Relays in the consensus.
    pub relays_in_consensus: usize,
    /// Relays (upper-case hex) whose microdescriptor was found: only for these is an
    /// empty family a real "no family".
    pub covered: HashSet<String>,
}

impl TorFamilies {
    /// Enough microdescriptors were found to rely on these families instead of Onionoo's.
    pub fn usable(&self) -> bool {
        self.relays_in_consensus > 0 && self.relays_with_md * 10 >= self.relays_in_consensus * 9
    }
}

/// What one microdescriptor says about families.
#[derive(Debug, Default)]
struct MdFamily {
    listed: Vec<String>,
    ids: Vec<String>,
    rsa_id: Option<String>,
}

fn b64_encode_nopad(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let chars = chunk.len() + 1;
        for i in 0..chars {
            out.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

fn read_capped(path: &Path, cap: u64) -> Option<Vec<u8>> {
    let meta = std::fs::metadata(path).ok()?;
    if meta.len() > cap {
        return None;
    }
    std::fs::read(path).ok()
}

/// `$HEX` (40 hex digits, any `=name` / `~name` suffix removed) → upper-case hex.
fn family_entry_hex(tok: &str) -> Option<String> {
    let t = tok.strip_prefix('$')?;
    let hex: String = t.chars().take_while(char::is_ascii_hexdigit).collect();
    (hex.len() == 40).then(|| hex.to_ascii_uppercase())
}

/// Splits microdescriptor files into (digest, family data). A microdescriptor starts
/// at its `onion-key` line and ends before the next `@` annotation or `onion-key` line;
/// its digest covers exactly that text.
fn parse_microdescs(data: &[u8], out: &mut HashMap<String, MdFamily>) {
    let mut start: Option<usize> = None;
    let mut cur = MdFamily::default();
    let finish = |start: usize, end: usize, cur: &mut MdFamily, out: &mut HashMap<String, MdFamily>| {
        let digest = b64_encode_nopad(&Sha256::digest(&data[start..end]));
        out.insert(digest, std::mem::take(cur));
    };
    let mut pos = 0usize;
    while pos < data.len() {
        let end = data[pos..].iter().position(|&b| b == b'\n').map_or(data.len(), |i| pos + i + 1);
        let line = &data[pos..end];
        let text = std::str::from_utf8(line).unwrap_or("").trim_end_matches(['\n', '\r']);
        let is_start = text == "onion-key" || text.starts_with("onion-key ");
        if text.starts_with('@') || is_start {
            if let Some(s) = start.take() {
                finish(s, pos, &mut cur, out);
            }
            if is_start {
                start = Some(pos);
            }
        } else if start.is_some() {
            if let Some(rest) = text.strip_prefix("family ") {
                cur.listed = rest.split_whitespace().filter_map(family_entry_hex).collect();
            } else if let Some(rest) = text.strip_prefix("family-ids ") {
                cur.ids = rest.split_whitespace().map(str::to_string).collect();
            } else if let Some(rest) = text.strip_prefix("id rsa1024 ") {
                cur.rsa_id = crate::parsers::base64_identity_to_hex(rest.trim());
            }
        }
        pos = end;
    }
    if let Some(s) = start {
        finish(s, data.len(), &mut cur, out);
    }
}

/// Relay fingerprint (hex) → microdescriptor digest, from the microdesc consensus.
fn parse_consensus_digests(data: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut cur: Option<String> = None;
    for line in data.lines() {
        if let Some(rest) = line.strip_prefix("r ") {
            cur = rest.split_whitespace().nth(1).and_then(crate::parsers::base64_identity_to_hex);
        } else if let Some(rest) = line.strip_prefix("m ") {
            if let (Some(fp), Some(d)) = (cur.take(), rest.split_whitespace().next()) {
                out.push((fp.to_ascii_uppercase(), d.trim_end_matches('=').to_string()));
            }
        }
    }
    out
}

/// Builds the families from per-relay microdescriptor data.
fn compute(relays: &HashMap<String, MdFamily>) -> HashMap<String, FamilyInfo> {
    let mut by_id: HashMap<&str, Vec<&str>> = HashMap::new();
    for (fp, md) in relays {
        for id in &md.ids {
            by_id.entry(id.as_str()).or_default().push(fp.as_str());
        }
    }
    let listed: HashMap<&str, HashSet<&str>> =
        relays.iter().map(|(fp, md)| (fp.as_str(), md.listed.iter().map(String::as_str).collect())).collect();
    let mut out = HashMap::new();
    for (fp, md) in relays {
        let mut eff: HashSet<&str> = HashSet::new();
        for id in &md.ids {
            if let Some(members) = by_id.get(id.as_str()) {
                eff.extend(members.iter().copied());
            }
        }
        let mut alleged: HashSet<&str> = HashSet::new();
        for other in &md.listed {
            if other == fp {
                continue;
            }
            if listed.get(other.as_str()).is_some_and(|their| their.contains(fp.as_str())) {
                eff.insert(other.as_str());
            } else {
                alleged.insert(other.as_str());
            }
        }
        eff.remove(fp.as_str());
        alleged.retain(|h| !eff.contains(h));
        if eff.is_empty() && alleged.is_empty() {
            continue;
        }
        let key = (!eff.is_empty()).then(|| eff.iter().copied().chain(std::iter::once(fp.as_str())).min().unwrap_or(fp).to_string());
        out.insert(fp.clone(), FamilyInfo { effective: eff.len() as u32, alleged: alleged.len() as u32, key });
    }
    out
}

/// Reads the families from Tor's data folder.
pub fn load(data_dir: &Path) -> Result<TorFamilies, String> {
    let cons = read_capped(&data_dir.join("cached-microdesc-consensus"), MAX_CONSENSUS_BYTES)
        .ok_or_else(|| "cached-microdesc-consensus".to_string())?;
    let cons = String::from_utf8_lossy(&cons);
    let digests = parse_consensus_digests(&cons);
    let mut mds: HashMap<String, MdFamily> = HashMap::new();
    for name in ["cached-microdescs", "cached-microdescs.new"] {
        if let Some(data) = read_capped(&data_dir.join(name), MAX_MD_FILE_BYTES) {
            parse_microdescs(&data, &mut mds);
        }
    }
    if mds.is_empty() {
        return Err("cached-microdescs".to_string());
    }
    let mut relays: HashMap<String, MdFamily> = HashMap::new();
    for (fp, d) in &digests {
        if let Some(md) = mds.remove(d) {
            relays.insert(fp.clone(), md);
        }
    }
    // Microdescriptors with an `id rsa1024` line can also be matched directly.
    for md in mds.into_values() {
        if let Some(fp) = md.rsa_id.clone() {
            relays.entry(fp).or_insert(md);
        }
    }
    let family = compute(&relays);
    let in_consensus: HashSet<&str> = digests.iter().map(|(fp, _)| fp.as_str()).collect();
    let covered: HashSet<String> = relays.into_keys().filter(|fp| in_consensus.contains(fp.as_str())).collect();
    Ok(TorFamilies { family, relays_with_md: covered.len(), relays_in_consensus: digests.len(), covered })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_known_vectors() {
        assert_eq!(b64_encode_nopad(b""), "");
        assert_eq!(b64_encode_nopad(b"f"), "Zg");
        assert_eq!(b64_encode_nopad(b"fo"), "Zm8");
        assert_eq!(b64_encode_nopad(b"foo"), "Zm9v");
        assert_eq!(b64_encode_nopad(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn families_from_microdescs() {
        let a = "A".repeat(40);
        let b = "B".repeat(40);
        let c = "C".repeat(40);
        let d = "D".repeat(40);
        let md_a = format!("onion-key\nntor-onion-key x\nfamily ${a} ${b} ${c}\nid rsa1024 x\n");
        let md_b = format!("onion-key\nntor-onion-key y\nfamily ${a} ${b}\n");
        let md_c = "onion-key\nntor-onion-key z\nfamily-ids ed25519:K1\n".to_string();
        let md_d = "onion-key\nntor-onion-key w\nfamily-ids ed25519:K1 ed25519:K2\n".to_string();
        let file = format!("@last-listed 2026-12-10\n{md_a}@last-listed 2026-12-10\n{md_b}{md_c}{md_d}");
        let mut mds = HashMap::new();
        parse_microdescs(file.as_bytes(), &mut mds);
        assert_eq!(mds.len(), 4);
        let dig = |t: &str| b64_encode_nopad(&Sha256::digest(t.as_bytes()));
        assert!(mds.contains_key(&dig(&md_a)) && mds.contains_key(&dig(&md_b)) && mds.contains_key(&dig(&md_c)));
        let mut relays = HashMap::new();
        for (fp, md) in [(&a, &md_a), (&b, &md_b), (&c, &md_c), (&d, &md_d)] {
            relays.insert(fp.clone(), mds.remove(&dig(md)).unwrap());
        }
        let f = compute(&relays);
        assert_eq!(f[&a], FamilyInfo { effective: 1, alleged: 1, key: Some(a.clone()) });
        assert_eq!(f[&b], FamilyInfo { effective: 1, alleged: 0, key: Some(a.clone()) });
        assert_eq!(f[&c], FamilyInfo { effective: 1, alleged: 0, key: Some(c.clone()) });
        assert_eq!(f[&d].key, Some(c.clone()));
        let cons = format!("r n1 {} x\nm {}\n", "qqqqqqqqqqqqqqqqqqqqqqqqqqq", dig(&md_a));
        let pairs = parse_consensus_digests(&cons);
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].1, dig(&md_a));
    }
}

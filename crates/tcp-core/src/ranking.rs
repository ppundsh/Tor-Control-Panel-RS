//! Country weight ranking and AS concentration ranking, computed locally.
//!
//! Tor Metrics' Relay Search aggregates (`#aggregate/cc`, `#aggregate/as`) add up
//! each relay's consensus weight fraction and guard / middle / exit probabilities
//! per country and per autonomous system. The same fields are already in the
//! downloaded Onionoo relay list, so the rankings are computed here without any
//! extra request (and without telling anyone which view is being looked at).

use crate::metrics::OnionooRelayIntel;
use crate::models::RouterInfo;
use std::collections::HashMap;

/// One relay's input.
#[derive(Debug, Clone, Copy, Default)]
struct Share {
    weight: f64,
    guard: f64,
    middle: f64,
    exit: f64,
}

/// One line of a ranking.
#[derive(Debug, Clone, Default)]
pub struct RankRow {
    /// Country code (lower case) or AS number (`AS1234`).
    pub key: String,
    /// AS name (AS ranking only).
    pub name: String,
    pub relays: usize,
    pub guards: usize,
    pub exits: usize,
    /// Fractions of the whole network (0.0 – 1.0).
    pub weight: f64,
    pub guard: f64,
    pub middle: f64,
    pub exit: f64,
}

/// Both rankings, highest consensus weight first.
#[derive(Debug, Clone, Default)]
pub struct RelayRanking {
    pub by_country: Vec<RankRow>,
    pub by_as: Vec<RankRow>,
    /// Relays counted, and how many had Onionoo data (the rest use the consensus
    /// bandwidth as weight and have no guard / middle / exit probabilities).
    pub relays: usize,
    pub with_onionoo: usize,
}

impl RelayRanking {
    /// Rank (0-based) and row of an AS (`AS1234`).
    pub fn as_rank(&self, as_number: &str) -> Option<(usize, &RankRow)> {
        self.by_as.iter().enumerate().find(|(_, r)| r.key == as_number)
    }

    /// Rank (0-based) and row of a country code.
    pub fn country_rank(&self, cc: &str) -> Option<(usize, &RankRow)> {
        let cc = cc.to_ascii_lowercase();
        self.by_country.iter().enumerate().find(|(_, r)| r.key == cc)
    }

}

/// Builds the rankings from the consensus relays and the Onionoo entries
/// (`intel`: upper-case hex fingerprint → data).
pub fn build(routers: &[RouterInfo], intel: &HashMap<String, &OnionooRelayIntel>) -> RelayRanking {
    let total_bw: f64 = routers.iter().map(|r| r.bandwidth_kb as f64).sum::<f64>().max(1.0);
    let mut cc: HashMap<String, RankRow> = HashMap::new();
    let mut asn: HashMap<String, RankRow> = HashMap::new();
    let mut with_onionoo = 0usize;
    let mut relays = 0usize;
    for r in routers.iter().filter(|r| !r.is_bridge) {
        let Some(hex) = crate::metrics::fingerprint_to_hex40(&r.fingerprint) else { continue };
        relays += 1;
        let i = intel.get(&hex).copied();
        let share = match i.and_then(|i| i.consensus_weight_fraction.map(|w| (i, w))) {
            Some((i, w)) => {
                with_onionoo += 1;
                Share {
                    weight: w,
                    guard: i.guard_probability.unwrap_or(0.0),
                    middle: i.middle_probability.unwrap_or(0.0),
                    exit: i.exit_probability.unwrap_or(0.0),
                }
            }
            None => Share { weight: r.bandwidth_kb as f64 / total_bw, ..Default::default() },
        };
        let country = if r.country_code.is_empty() {
            i.and_then(|i| i.country.clone()).unwrap_or_default()
        } else {
            r.country_code.to_ascii_lowercase()
        };
        let (as_key, as_name) = match i.and_then(|i| i.as_number.clone()) {
            Some(a) => (a, i.and_then(|i| i.as_name.clone()).unwrap_or_default()),
            None => (String::new(), String::new()),
        };
        let is_guard = r.flags.contains(crate::models::RouterFlags::GUARD);
        let is_exit = r.flags.contains(crate::models::RouterFlags::EXIT);
        for (map, key, name) in [(&mut cc, &country, ""), (&mut asn, &as_key, as_name.as_str())] {
            if key.is_empty() {
                continue;
            }
            let row = map.entry(key.clone()).or_insert_with(|| RankRow { key: key.clone(), ..Default::default() });
            if row.name.is_empty() && !name.is_empty() {
                row.name = name.to_string();
            }
            row.relays += 1;
            row.guards += usize::from(is_guard);
            row.exits += usize::from(is_exit);
            row.weight += share.weight;
            row.guard += share.guard;
            row.middle += share.middle;
            row.exit += share.exit;
        }
    }
    let sort = |m: HashMap<String, RankRow>| {
        let mut v: Vec<RankRow> = m.into_values().collect();
        v.sort_by(|a, b| b.weight.total_cmp(&a.weight).then_with(|| a.key.cmp(&b.key)));
        v
    };
    let by_country = sort(cc);
    let by_as = sort(asn);
    RelayRanking { by_country, by_as, relays, with_onionoo }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::RouterFlags;

    fn router(fp: char, cc: &str, bw: u64, guard: bool) -> RouterInfo {
        let mut flags = RouterFlags::default();
        if guard {
            flags.insert(RouterFlags::GUARD);
        }
        RouterInfo {
            fingerprint: fp.to_string().repeat(40),
            nickname: String::new(),
            ipv4: None,
            or_port_v4: 0,
            ipv6: None,
            or_port_v6: 0,
            dir_port: 0,
            flags,
            version: String::new(),
            bandwidth_kb: bw,
            country_code: cc.to_string(),
            ping_ms: None,
            port_alive: None,
            transport: String::new(),
            is_bridge: false,
            bridge_line: None,
        }
    }

    #[test]
    fn ranks_countries_and_as() {
        let routers = vec![router('A', "de", 10, true), router('B', "de", 10, false), router('C', "nl", 80, true)];
        let ia = OnionooRelayIntel { consensus_weight_fraction: Some(0.1), guard_probability: Some(0.2), as_number: Some("AS1".into()), as_name: Some("One".into()), ..Default::default() };
        let ic = OnionooRelayIntel { consensus_weight_fraction: Some(0.7), guard_probability: Some(0.5), as_number: Some("AS2".into()), ..Default::default() };
        let mut m = HashMap::new();
        m.insert("A".repeat(40), &ia);
        m.insert("C".repeat(40), &ic);
        let r = build(&routers, &m);
        assert_eq!(r.relays, 3);
        assert_eq!(r.with_onionoo, 2);
        assert_eq!(r.by_country[0].key, "nl");
        assert!((r.by_country[1].weight - 0.2).abs() < 1e-9); // 0.1 + B's 10/100
        assert_eq!(r.by_country[1].guards, 1);
        assert_eq!(r.by_as[0].key, "AS2");
        assert_eq!(r.by_as[1].name, "One");
        assert_eq!(r.as_rank("AS1").map(|(i, _)| i), Some(1));
        assert_eq!(r.country_rank("NL").map(|(i, _)| i), Some(0));
    }
}

use crate::config::{
    AppConfig, AutoSelectPriority, ExitPolicyMode, ListsConfig, LogSplitMode,
    ScannerConfig, ServerMode,
};
use crate::metrics::fingerprint_to_hex40;
use crate::models::{RouterFlags, RouterInfo, TorVersion};
use rand::seq::SliceRandom;
use rand::Rng;
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

/// Kind of Tor guard state entry to reset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardResetKind {
    All,
    Bridges,
    Restricted,
    Default,
}

impl GuardResetKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::All => crate::i18n::tr("core.tools.all_guard_relays"),
            Self::Bridges => crate::i18n::tr("core.tools.bridge_relays"),
            Self::Restricted => crate::i18n::tr("core.tools.selected_entry_relays"),
            Self::Default => crate::i18n::tr("core.tools.default_entry_relays"),
        }
    }
}

/// Removes matching `Guard` lines from Tor's `state` file when Tor is stopped.
pub fn reset_guards_in_state_file(state_path: &Path, kind: GuardResetKind) -> std::io::Result<usize> {
    if !state_path.exists() {
        return Ok(0);
    }
    let content = fs::read_to_string(state_path)?;
    let filter_tag = match kind {
        GuardResetKind::All => None,
        GuardResetKind::Bridges => Some(" in=bridges"),
        GuardResetKind::Restricted => Some(" in=restricted"),
        GuardResetKind::Default => Some(" in=default"),
    };
    let mut removed = 0usize;
    let mut kept = Vec::new();
    for line in content.lines() {
        let is_guard = line.starts_with("Guard ");
        let matches = is_guard
            && match filter_tag {
                None => true,
                Some(tag) => line.contains(tag),
            };
        if matches {
            removed += 1;
        } else {
            kept.push(line);
        }
    }
    if removed > 0 {
        let mut out = kept.join("\n");
        if !out.is_empty() {
            out.push('\n');
        }
        fs::write(state_path, out)?;
    }
    Ok(removed)
}

/// Generates a random alphanumeric+symbol password suitable for Tor ControlPort hashing.
pub fn generate_random_password(len: usize) -> String {
    const CHARSET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_";
    let mut rng = rand::thread_rng();
    (0..len.max(12))
        .map(|_| {
            let idx = rng.gen_range(0..CHARSET.len());
            CHARSET[idx] as char
        })
        .collect()
}

/// Computes the target log file path inside `logs_dir` according to `LogSplitMode`.
pub fn log_file_path_for_mode(logs_dir: &Path, mode: LogSplitMode) -> PathBuf {
    let now = crate::clock::now_local();
    let name = match mode {
        LogSplitMode::Monthly => format!("tor-control-panel-{:04}-{:02}.log", now.year(), u8::from(now.month())),
        LogSplitMode::Weekly => {
            let (year, week, _) = now.to_iso_week_date();
            format!("tor-control-panel-{year:04}-W{week:02}.log")
        }
        LogSplitMode::Daily => {
            format!("tor-control-panel-{:04}-{:02}-{:02}.log", now.year(), u8::from(now.month()), now.day())
        }
    };
    logs_dir.join(name)
}

/// Most of a log file that is read back at start.
const LOG_TAIL_BYTES: u64 = 8 * 1024 * 1024;

/// Appends a single log line to the active rotated log file.
pub fn append_log_line(logs_dir: &Path, mode: LogSplitMode, line: &str) -> std::io::Result<()> {
    fs::create_dir_all(logs_dir)?;
    let path = log_file_path_for_mode(logs_dir, mode);
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    writeln!(file, "{line}")
}

/// The last `max_lines` lines of a log file (none when it does not exist). Only the end
/// of a large file is read.
pub fn read_log_tail(path: &Path, max_lines: usize) -> Vec<String> {
    let read = || -> std::io::Result<Vec<u8>> {
        let mut f = fs::File::open(path)?;
        let skip = f.metadata()?.len().saturating_sub(LOG_TAIL_BYTES);
        f.seek(SeekFrom::Start(skip))?;
        let mut buf = Vec::new();
        f.take(LOG_TAIL_BYTES).read_to_end(&mut buf)?;
        if skip > 0 {
            // The first line is probably cut.
            let end = buf.iter().position(|b| *b == b'\n').map_or(buf.len(), |i| i + 1);
            buf.drain(..end);
        }
        Ok(buf)
    };
    let buf = read().unwrap_or_default();
    let text = String::from_utf8_lossy(&buf);
    let mut lines: Vec<String> = text.lines().rev().filter(|l| !l.is_empty()).take(max_lines).map(str::to_string).collect();
    lines.reverse();
    lines
}

/// Deletes rotated `.log` files in `logs_dir` according to `auto_delete_hours`:
/// `-1` = never, `0` = delete all on startup, `>0` = delete files older than N hours.
pub fn cleanup_old_logs(logs_dir: &Path, auto_delete_hours: i64) -> usize {
    if auto_delete_hours < 0 || !logs_dir.exists() {
        return 0;
    }
    let Ok(entries) = fs::read_dir(logs_dir) else {
        return 0;
    };
    let now = SystemTime::now();
    let max_age = Duration::from_secs((auto_delete_hours as u64) * 3600);
    let mut deleted = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("log") {
            continue;
        }
        let should_delete = if auto_delete_hours == 0 {
            true
        } else if let Ok(meta) = entry.metadata() {
            meta.modified()
                .ok()
                .and_then(|m| now.duration_since(m).ok())
                .is_some_and(|age| age > max_age)
        } else {
            false
        };
        if should_delete && fs::remove_file(&path).is_ok() {
            deleted += 1;
        }
    }
    deleted
}

/// Optional Onionoo-enriched security metadata per uppercase 40-char HEX fingerprint.
#[derive(Debug, Clone, Default)]
pub struct RelaySecurityIntel {
    pub as_number: Option<String>,
    pub as_name: Option<String>,
    pub family_key: Option<String>,
    pub uptime_1m_pct: Option<f32>,
    pub recommended_version: Option<bool>,
    /// Share (0–1) of the network's consensus weight held by this relay's AS.
    pub as_weight: Option<f64>,
}

/// Summary counters showing how many consensus relays were filtered out by each criterion.
#[derive(Debug, Clone, Default)]
pub struct SafeRelayGroupStats {
    /// Relays that qualify per role (guard, middle, exit).
    pub role_pool: [usize; 3],
    /// Relays picked per role.
    pub role_picked: [usize; 3],
    /// The share asked for would exceed [`MAX_PICKS_PER_ROLE`]; picks were spread over the
    /// countries in proportion to their qualifying relays instead of taking the top ranks.
    pub role_capped: [bool; 3],
    pub total_routers: usize,
    pub excluded_user_list: usize,
    pub excluded_bad_flags: usize,
    pub excluded_low_bw: usize,
    pub excluded_high_ping: usize,
    pub excluded_low_version: usize,
    pub excluded_low_uptime: usize,
    /// Relays in an AS above the concentration limit.
    pub excluded_high_as: usize,
    pub excluded_country: usize,
    pub excluded_duplicate_diversity: usize,
    pub onionoo_enriched_count: usize,
}

/// Upper limit of recommended relays per role (keeps the torrc lists manageable).
pub const MAX_PICKS_PER_ROLE: usize = 500;

/// Diversified, security-filtered Guard / Middle / Exit relay groups produced by the unified engine.
#[derive(Debug, Clone, Default)]
pub struct SafeRelayGroups {
    pub guard_fps: Vec<String>,
    pub middle_fps: Vec<String>,
    pub exit_fps: Vec<String>,
    pub stats: SafeRelayGroupStats,
}

fn relay_matches_exclude_list(r: &RouterInfo, exclude_nodes: &[String]) -> bool {
    if exclude_nodes.is_empty() {
        return false;
    }
    let r_hex = fingerprint_to_hex40(&r.fingerprint)
        .unwrap_or_else(|| r.fingerprint.trim_start_matches('$').to_ascii_uppercase());
    for raw in exclude_nodes {
        let s = raw.trim();
        if s.is_empty() {
            continue;
        }
        if let Some(cc) = s.strip_prefix('{').and_then(|x| x.strip_suffix('}')) {
            if r.country_code.eq_ignore_ascii_case(cc.trim()) {
                return true;
            }
            continue;
        }
        if let Some(ex_hex) = fingerprint_to_hex40(s) {
            if ex_hex == r_hex {
                return true;
            }
        } else if s.trim_start_matches('$').eq_ignore_ascii_case(r.fingerprint.trim_start_matches('$')) {
            return true;
        }
        if let Ok(ip) = s.parse::<IpAddr>() {
            if r.ipv4 == Some(ip) || r.ipv6 == Some(ip) {
                return true;
            }
        } else if let Some((net_s, prefix_s)) = s.split_once('/') {
            if let (Ok(IpAddr::V4(net)), Ok(prefix), Some(IpAddr::V4(rip))) =
                (net_s.parse::<IpAddr>(), prefix_s.parse::<u32>(), r.ipv4)
            {
                if prefix <= 32 {
                    let mask = if prefix == 0 {
                        0u32
                    } else {
                        !0u32 << (32 - prefix)
                    };
                    if (u32::from(net) & mask) == (u32::from(rip) & mask) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn ipv4_slash16(ip: IpAddr) -> Option<u16> {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            Some(u16::from_be_bytes([o[0], o[1]]))
        }
        IpAddr::V6(_) => None,
    }
}

/// Builds security-filtered and AS/Family/`/16`/country-diversified Guard, Middle, and Exit groups.
///
/// When `auto_select_filter_countries_only` is on, each role is limited to the `{cc}`
/// entries of its own node list (an empty set means worldwide).
pub fn build_safe_relay_groups(
    relays: &[RouterInfo],
    scanner: &ScannerConfig,
    lists: &ListsConfig,
    intel_map: &HashMap<String, RelaySecurityIntel>,
) -> SafeRelayGroups {
    let empty: Vec<String> = Vec::new();
    let exclude_nodes: &[String] = if lists.use_exclude_nodes {
        &lists.exclude_nodes
    } else {
        &empty
    };
    let entry_ccs = ListsConfig::countries_in(&lists.entry_nodes);
    let middle_ccs = ListsConfig::countries_in(&lists.middle_nodes);
    let exit_ccs = ListsConfig::countries_in(&lists.exit_nodes);
    let mut stats = SafeRelayGroupStats {
        total_routers: relays.len(),
        ..Default::default()
    };
    let min_ver = if scanner.safe_group_min_version.trim().is_empty() {
        None
    } else {
        TorVersion::parse(scanner.safe_group_min_version.trim())
    };
    let min_count = scanner.auto_select_count.clamp(1, 100);
    let pct = scanner.auto_select_percent.min(100) as usize;

    let mut candidates: Vec<(&RouterInfo, String, Option<&RelaySecurityIntel>)> = Vec::new();
    for r in relays {
        if relay_matches_exclude_list(r, exclude_nodes) {
            stats.excluded_user_list += 1;
            continue;
        }
        if r.is_bridge
            || r.flags.contains(RouterFlags::BRIDGE)
            || r.flags.contains(RouterFlags::BAD_EXIT)
            || r.port_alive == Some(false)
            || (scanner.auto_select_stable_only && !r.flags.contains(RouterFlags::STABLE))
            || (scanner.auto_select_conflux_only && !r.flags.contains(RouterFlags::CONFLUX))
        {
            stats.excluded_bad_flags += 1;
            continue;
        }
        if r.bandwidth_kb < scanner.auto_select_min_weight_kb as u64 {
            stats.excluded_low_bw += 1;
            continue;
        }

        let hex_key = fingerprint_to_hex40(&r.fingerprint)
            .unwrap_or_else(|| r.fingerprint.trim_start_matches('$').to_ascii_uppercase());
        let intel = intel_map.get(&hex_key);
        if intel.is_some() {
            stats.onionoo_enriched_count += 1;
        }

        if let Some(mv) = min_ver {
            if TorVersion::parse(&r.version).is_some_and(|rv| rv < mv) {
                stats.excluded_low_version += 1;
                continue;
            }
        }
        if intel.and_then(|i| i.recommended_version) == Some(false) {
            stats.excluded_low_version += 1;
            continue;
        }
        if scanner.auto_select_with_ping_only || scanner.safe_group_min_uptime_pct > 0 {
            if let Some(up) = intel.and_then(|i| i.uptime_1m_pct) {
                if scanner.safe_group_min_uptime_pct > 0
                    && up < scanner.safe_group_min_uptime_pct as f32
                {
                    stats.excluded_low_uptime += 1;
                    continue;
                }
            }
        }
        if scanner.safe_group_max_as_weight_pct > 0.0 {
            if let Some(w) = intel.and_then(|i| i.as_weight) {
                if w * 100.0 >= f64::from(scanner.safe_group_max_as_weight_pct) {
                    stats.excluded_high_as += 1;
                    continue;
                }
            }
        }
        candidates.push((r, hex_key, intel));
    }

    // Latency is measured for entries only (the only relays this computer connects
    // to), so the latency threshold and the latency-based orders apply to guards; the
    // middles and exits are ordered by bandwidth instead.
    type Candidate<'r> = (&'r RouterInfo, String, Option<&'r RelaySecurityIntel>);
    let order = |list: &mut Vec<Candidate>, use_ping: bool| match scanner.auto_select_priority {
        AutoSelectPriority::Ping if use_ping => {
            list.sort_by_key(|(r, _, _)| r.ping_ms.unwrap_or(u32::MAX));
        }
        AutoSelectPriority::Balanced if use_ping => {
            list.sort_by(|(a, _, _), (b, _, _)| {
                let sa = (a.bandwidth_kb as f64) / (a.ping_ms.unwrap_or(400).max(20) as f64);
                let sb = (b.bandwidth_kb as f64) / (b.ping_ms.unwrap_or(400).max(20) as f64);
                sb.partial_cmp(&sa).unwrap_or(std::cmp::Ordering::Equal)
            });
        }
        AutoSelectPriority::Random => {
            let mut rng = rand::thread_rng();
            list.shuffle(&mut rng);
        }
        AutoSelectPriority::Weight | AutoSelectPriority::Ping | AutoSelectPriority::Balanced => {
            list.sort_by_key(|(a, _, _)| std::cmp::Reverse(a.bandwidth_kb));
        }
    };
    let mut guard_candidates = candidates.clone();
    order(&mut guard_candidates, true);
    order(&mut candidates, false);
    // The guard latency rules: over the limit is out; with "measured only", so is a
    // guard without a measurement.
    let guard_ping_ok = |r: &RouterInfo| match r.ping_ms {
        Some(p) => p <= scanner.auto_select_max_ping_ms,
        None => !scanner.auto_select_with_ping_only,
    };

    let mut used_fps: HashSet<String> = HashSet::new();
    let mut used_subnets: HashSet<u16> = HashSet::new();
    let mut used_asns: HashSet<String> = HashSet::new();
    let mut used_families: HashSet<String> = HashSet::new();

    #[allow(clippy::too_many_arguments)]
    let mut pick_role = |role: usize,
                         cands: &[Candidate],
                         role_pred: &dyn Fn(&RouterInfo) -> bool,
                         countries: &[String],
                         avoid_countries: Option<&HashSet<String>>|
     -> Vec<String> {
        // How many to pick: a share of the relays that qualify for this role (ranked by
        // the chosen priority), never fewer than `auto_select_count`.
        let in_pool = |r: &RouterInfo| {
            role_pred(r)
                && (role != 0 || guard_ping_ok(r))
                && (!scanner.auto_select_filter_countries_only
                    || countries.is_empty()
                    || countries.iter().any(|c| c.eq_ignore_ascii_case(&r.country_code)))
        };
        let mut per_country: HashMap<String, usize> = HashMap::new();
        let mut pool = 0usize;
        for (r, _, _) in cands {
            if in_pool(r) {
                pool += 1;
                *per_country.entry(r.country_code.to_ascii_lowercase()).or_default() += 1;
            }
        }
        let wanted = if pct == 0 { min_count } else { pool.saturating_mul(pct).div_ceil(100).max(min_count) };
        let capped = wanted > MAX_PICKS_PER_ROLE;
        let count = wanted.min(MAX_PICKS_PER_ROLE);
        // Over the limit, taking the top ranks would crowd the picks into the few
        // countries with the most bandwidth; instead each country gets a quota in
        // proportion to its qualifying relays (filled by rank), and any quota left unused
        // (diversity rules) is filled by rank afterwards.
        let quota: HashMap<String, usize> = if capped && pool > 0 {
            per_country
                .iter()
                .map(|(cc, n)| (cc.clone(), (n * MAX_PICKS_PER_ROLE).div_ceil(pool)))
                .collect()
        } else {
            HashMap::new()
        };
        let mut taken: HashMap<String, usize> = HashMap::new();
        stats.role_pool[role] = pool;
        stats.role_capped[role] = capped;
        let mut picked = Vec::new();
        for pass in 0..2 {
            if pass == 1 && ((avoid_countries.is_none() && !capped) || picked.len() >= count) {
                break;
            }
            for (r, hex_key, intel) in cands {
                if picked.len() >= count {
                    break;
                }
                if !role_pred(r) {
                    continue;
                }
                if role == 0 && !guard_ping_ok(r) {
                    if pass == 0 {
                        stats.excluded_high_ping += 1;
                    }
                    continue;
                }
                if scanner.auto_select_filter_countries_only && !countries.is_empty() {
                    let cc = r.country_code.to_ascii_lowercase();
                    if !countries.iter().any(|c| c.eq_ignore_ascii_case(&cc)) {
                        if pass == 0 {
                            stats.excluded_country += 1;
                        }
                        continue;
                    }
                }
                if pass == 0 {
                    if let Some(av) = avoid_countries {
                        if !r.country_code.is_empty()
                            && av.contains(&r.country_code.to_ascii_lowercase())
                        {
                            continue;
                        }
                    }
                }
                if pass == 0 && capped {
                    let cc = r.country_code.to_ascii_lowercase();
                    if taken.get(&cc).copied().unwrap_or(0) >= quota.get(&cc).copied().unwrap_or(0) {
                        continue;
                    }
                }
                if scanner.auto_select_unique_only {
                    if used_fps.contains(hex_key) {
                        continue;
                    }
                    if let Some(s16) = r.ipv4.and_then(ipv4_slash16) {
                        if used_subnets.contains(&s16) {
                            if pass == 0 {
                                stats.excluded_duplicate_diversity += 1;
                            }
                            continue;
                        }
                    }
                    if let Some(asn) = intel.and_then(|i| i.as_number.as_ref()) {
                        if used_asns.contains(asn) {
                            if pass == 0 {
                                stats.excluded_duplicate_diversity += 1;
                            }
                            continue;
                        }
                    }
                    if let Some(fam) = intel.and_then(|i| i.family_key.as_ref()) {
                        if used_families.contains(fam) {
                            if pass == 0 {
                                stats.excluded_duplicate_diversity += 1;
                            }
                            continue;
                        }
                    }
                } else if used_fps.contains(hex_key) {
                    continue;
                }

                used_fps.insert(hex_key.clone());
                if scanner.auto_select_unique_only {
                    if let Some(s16) = r.ipv4.and_then(ipv4_slash16) {
                        used_subnets.insert(s16);
                    }
                    if let Some(asn) = intel.and_then(|i| i.as_number.as_ref()) {
                        used_asns.insert(asn.clone());
                    }
                    if let Some(fam) = intel.and_then(|i| i.family_key.as_ref()) {
                        used_families.insert(fam.clone());
                    }
                }
                *taken.entry(r.country_code.to_ascii_lowercase()).or_default() += 1;
                picked.push(format!("${}", r.fingerprint.trim_start_matches('$')));
            }
        }
        stats.role_picked[role] = picked.len();
        picked
    };

    let guard_fps = pick_role(
        0,
        &guard_candidates,
        &|r| {
            r.flags.contains(RouterFlags::GUARD)
                && r.flags.contains(RouterFlags::FAST)
                && !r.flags.contains(RouterFlags::MIDDLE_ONLY)
        },
        &entry_ccs,
        None,
    );
    let mut guard_countries: HashSet<String> = HashSet::new();
    for gfp in &guard_fps {
        let clean = gfp.trim_start_matches('$');
        if let Some((r, _, _)) = candidates
            .iter()
            .find(|(r, _, _)| r.fingerprint.trim_start_matches('$').eq_ignore_ascii_case(clean))
        {
            if !r.country_code.is_empty() {
                guard_countries.insert(r.country_code.to_ascii_lowercase());
            }
        }
    }

    let exit_fps = pick_role(
        2,
        &candidates,
        &|r| {
            r.flags.contains(RouterFlags::EXIT)
                && r.flags.contains(RouterFlags::FAST)
                && !r.flags.contains(RouterFlags::BAD_EXIT)
                && !r.flags.contains(RouterFlags::MIDDLE_ONLY)
        },
        &exit_ccs,
        Some(&guard_countries),
    );
    let middle_fps = pick_role(
        1,
        &candidates,
        &|r| {
            !r.flags.contains(RouterFlags::EXIT)
                && (!scanner.auto_select_middle_without_dir || !r.flags.contains(RouterFlags::V2_DIR))
                && r.flags.contains(RouterFlags::FAST)
        },
        &middle_ccs,
        None,
    );

    SafeRelayGroups {
        guard_fps,
        middle_fps,
        exit_fps,
        stats,
    }
}

/// Lightweight UPnP IGD SSDP discovery to check whether any router on the LAN advertises UPnP port forwarding.
pub fn check_upnp_support(timeout_ms: u64) -> Result<String, String> {
    let sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| crate::trf!("core.tools.could_not_create_udp_socket", e = e))?;
    sock.set_read_timeout(Some(Duration::from_millis(timeout_ms.clamp(400, 5000))))
        .map_err(|e| crate::trf!("core.tools.failed_set_timeout", e = e))?;

    let req = "M-SEARCH * HTTP/1.1\r\n\
               HOST: 239.255.255.250:1900\r\n\
               MAN: \"ssdp:discover\"\r\n\
               MX: 2\r\n\
               ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";

    sock.send_to(req.as_bytes(), "239.255.255.250:1900")
        .map_err(|e| crate::trf!("core.tools.failed_send_ssdp_discovery_packet", e = e))?;

    let mut buf = [0u8; 2048];
    match sock.recv_from(&mut buf) {
        Ok((n, addr)) => {
            let reply = String::from_utf8_lossy(&buf[..n]);
            let server_line = reply
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("server:"))
                .map(|l| l.trim().to_string())
                .unwrap_or_else(|| "InternetGatewayDevice".to_string());
            Ok(crate::trf!("core.tools.found_gateway_supports_port_forwarding", addr = addr, server_line = server_line))
        }
        Err(_) => Err(crate::i18n::tr("core.tools.no_device_supporting_port_forwarding_upnp").to_string()),
    }
}

/// Fast in-memory GeoIP lookup table parsed from Tor's `geoip` and `geoip6` CSV files.
#[derive(Debug, Default)]
pub struct GeoIpDb {
    v4_ranges: Vec<(u32, u32, [u8; 2])>,
    v6_ranges: Vec<(u128, u128, [u8; 2])>,
}

impl GeoIpDb {
    pub fn load_from_paths(geoip4: Option<&Path>, geoip6: Option<&Path>) -> Self {
        let mut db = Self::default();
        if let Some(p) = geoip4 {
            if let Ok(content) = fs::read_to_string(p) {
                for line in content.lines() {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with('#') {
                        continue;
                    }
                    let mut parts = line.split(',');
                    if let (Some(a), Some(b), Some(cc)) = (parts.next(), parts.next(), parts.next()) {
                        if let (Ok(start), Ok(end)) = (a.trim().parse::<u32>(), b.trim().parse::<u32>()) {
                            let bytes = cc.trim().as_bytes();
                            if bytes.len() >= 2 {
                                db.v4_ranges.push((
                                    start,
                                    end,
                                    [bytes[0].to_ascii_uppercase(), bytes[1].to_ascii_uppercase()],
                                ));
                            }
                        }
                    }
                }
                db.v4_ranges.sort_unstable_by_key(|r| r.0);
            }
        }
        if let Some(p) = geoip6 {
            if let Ok(content) = fs::read_to_string(p) {
                for line in content.lines() {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with('#') {
                        continue;
                    }
                    let mut parts = line.split(',');
                    if let (Some(a), Some(b), Some(cc)) = (parts.next(), parts.next(), parts.next()) {
                        if let (Ok(sa), Ok(sb)) = (
                            a.trim().parse::<std::net::Ipv6Addr>(),
                            b.trim().parse::<std::net::Ipv6Addr>(),
                        ) {
                            let bytes = cc.trim().as_bytes();
                            if bytes.len() >= 2 {
                                db.v6_ranges.push((
                                    u128::from(sa),
                                    u128::from(sb),
                                    [bytes[0].to_ascii_uppercase(), bytes[1].to_ascii_uppercase()],
                                ));
                            }
                        }
                    }
                }
                db.v6_ranges.sort_unstable_by_key(|r| r.0);
            }
        }
        db
    }

    pub fn is_empty(&self) -> bool {
        self.v4_ranges.is_empty() && self.v6_ranges.is_empty()
    }

    pub fn lookup(&self, ip: std::net::IpAddr) -> Option<String> {
        match ip {
            std::net::IpAddr::V4(v4) => {
                let n = u32::from(v4);
                let idx = self.v4_ranges.partition_point(|r| r.0 <= n);
                if idx > 0 {
                    let (s, e, cc) = self.v4_ranges[idx - 1];
                    if n >= s && n <= e {
                        return Some(String::from_utf8_lossy(&cc).to_string());
                    }
                }
                None
            }
            std::net::IpAddr::V6(v6) => {
                let n = u128::from(v6);
                let idx = self.v6_ranges.partition_point(|r| r.0 <= n);
                if idx > 0 {
                    let (s, e, cc) = self.v6_ranges[idx - 1];
                    if n >= s && n <= e {
                        return Some(String::from_utf8_lossy(&cc).to_string());
                    }
                }
                None
            }
        }
    }

    pub fn populate_routers(&self, routers: &mut [RouterInfo]) {
        if self.is_empty() {
            return;
        }
        for r in routers {
            if r.country_code.is_empty() {
                if let Some(ip) = r.ipv4 {
                    if let Some(cc) = self.lookup(ip) {
                        r.country_code = cc;
                        continue;
                    }
                }
                if let Some(ip) = r.ipv6 {
                    if let Some(cc) = self.lookup(ip) {
                        r.country_code = cc;
                    }
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerCheckLevel {
    Ok,
    Warn,
    Error,
}

#[derive(Debug, Clone)]
pub struct ServerCheckItem {
    pub title: String,
    pub level: ServerCheckLevel,
    pub summary: String,
    pub remedy: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ServerSelfCheckReport {
    pub checked_at: String,
    pub local_ip: Option<String>,
    pub public_ip: Option<String>,
    pub items: Vec<ServerCheckItem>,
}

fn is_private_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_private() || ip.is_loopback() || ip.is_link_local()
}

fn is_cgnat_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 100 && (64..=127).contains(&o[1])
}

fn check_server_config_conflicts(cfg: &AppConfig) -> ServerCheckItem {
    let mut conflicts = Vec::new();
    if cfg.network.use_bridges {
        conflicts.push(crate::i18n::tr("core.tools.bridges_enabled_usebridges"));
    }
    if !cfg.network.reachable_addresses.trim().is_empty() {
        conflicts.push(crate::i18n::tr("core.tools.outgoing_address_restriction_reachableaddresses"));
    }
    if !cfg.network.client_use_ipv4 {
        conflicts.push(crate::i18n::tr("core.tools.ipv4_disabled_clientuseipv4_0"));
    }
    if !cfg.network.proxy_address.trim().is_empty() {
        conflicts.push(crate::i18n::tr("core.tools.upstream_proxy_configured_proxy"));
    }
    if cfg.network.client_only {
        conflicts.push(crate::i18n::tr("core.tools.client_only_enabled"));
    }

    if conflicts.is_empty() {
        ServerCheckItem {
            title: crate::i18n::tr("core.tools.1_configuration_conflicts_compatibility_torrc").to_string(),
            level: ServerCheckLevel::Ok,
            summary: crate::i18n::tr("core.tools.no_conflicting_client_settings_tor_can").to_string(),
            remedy: None,
        }
    } else {
        let has_proxy = !cfg.network.proxy_address.trim().is_empty();
        let has_bridges = cfg.network.use_bridges;
        let mut remedy_parts = vec![
            crate::i18n::tr("core.tools.when_tor_starts_automatically_ignores_usebridges").to_string(),
        ];
        if has_proxy {
            remedy_parts.push(
                crate::i18n::tr("core.tools.upstream_proxy_configured_public_relay_bridge")
                    .to_string(),
            );
        }
        if has_bridges {
            remedy_parts.push(
                crate::i18n::tr("core.tools.if_your_network_censored_you_must")
                    .to_string(),
            );
        }
        ServerCheckItem {
            title: crate::i18n::tr("core.tools.1_configuration_conflicts_compatibility_torrc").to_string(),
            level: ServerCheckLevel::Warn,
            summary: crate::trf!("core.tools.conflicting_settings_found", a0 = conflicts.join(crate::i18n::tr("core.tools.text"))),
            remedy: Some(remedy_parts.join(" ")),
        }
    }
}

fn check_server_local_ports(cfg: &AppConfig, pt_dir: &Path, tor_running: bool) -> ServerCheckItem {
    let mut used: HashMap<u16, &'static str> = HashMap::new();
    used.insert(cfg.network.socks_port, "SOCKS5 Port");
    if cfg.network.http_tunnel_port > 0 {
        used.insert(cfg.network.http_tunnel_port, "HTTP Tunnel Port");
    }
    used.insert(cfg.network.control_port, "ControlPort");
    if cfg.network.dns_port > 0 {
        used.insert(cfg.network.dns_port, "DNS Port");
    }
    if cfg.network.trans_port > 0 {
        used.insert(cfg.network.trans_port, "TransPort");
    }
    if let Some(m) = cfg.network.metrics_port.filter(|&p| p > 0) {
        used.insert(m, "MetricsPort");
    }

    if cfg.server.or_port == 0 {
        return ServerCheckItem {
            title: crate::i18n::tr("core.tools.2_local_ports_pluggable_transports_orport").to_string(),
            level: ServerCheckLevel::Error,
            summary: crate::i18n::tr("core.tools.orport_must_not_0").to_string(),
            remedy: Some(crate::i18n::tr("core.tools.set_orport_below_valid_tcp_port").to_string()),
        };
    }

    if let Some(owner) = used.get(&cfg.server.or_port) {
        return ServerCheckItem {
            title: crate::i18n::tr("core.tools.2_local_ports_pluggable_transports_orport").to_string(),
            level: ServerCheckLevel::Error,
            summary: crate::trf!("core.tools.orport_same_as", a0 = cfg.server.or_port, owner = owner),
            remedy: Some(crate::trf!("core.tools.change_orport_unused_port_9001_recommended", owner = owner)),
        };
    }

    let is_bridge_pt = cfg.server.mode == ServerMode::Bridge
        && cfg.server.bridge_transport != "none"
        && !cfg.server.bridge_transport.is_empty();

    if is_bridge_pt && cfg.server.transport_port > 0 {
        if cfg.server.transport_port == cfg.server.or_port {
            return ServerCheckItem {
                title: crate::i18n::tr("core.tools.2_local_ports_pluggable_transports_orport").to_string(),
                level: ServerCheckLevel::Error,
                summary: crate::trf!("core.tools.transport_port_same_as_orport", a0 = cfg.server.transport_port),
                remedy: Some(crate::i18n::tr("core.tools.set_bridge_transport_port_port_different").to_string()),
            };
        }
        if let Some(owner) = used.get(&cfg.server.transport_port) {
            return ServerCheckItem {
                title: crate::i18n::tr("core.tools.2_local_ports_pluggable_transports_orport").to_string(),
                level: ServerCheckLevel::Error,
                summary: crate::trf!("core.tools.transport_port_same_as", a0 = cfg.server.transport_port, owner = owner),
                remedy: Some(crate::trf!("core.tools.change_bridge_transport_port_so_does", owner = owner)),
            };
        }
    }

    if is_bridge_pt {
        let target_pt = cfg.server.bridge_transport.as_str();
        let has_pt_exe = cfg.transports.entries.iter().any(|pt| {
            let matches_proto = pt.protocols.split(',').any(|p| p.trim() == target_pt);
            let is_server = pt.role == "server" || pt.role == "both";
            let active = pt.state_mode == "enabled"
                || (pt.state_mode == "auto" && (pt.enabled || matches_proto));
            active
                && is_server
                && matches_proto
                && !pt.executable.trim().is_empty()
                && pt_dir.join(&pt.executable).exists()
        });
        if !has_pt_exe {
            return ServerCheckItem {
                title: crate::i18n::tr("core.tools.2_local_ports_pluggable_transports_orport").to_string(),
                level: ServerCheckLevel::Error,
                summary: crate::trf!("core.tools.server_transport_executable_was_not_found", target_pt = target_pt),
                remedy: Some(crate::trf!("core.tools.make_sure_pluggable_transport_executable_exists", a0 = pt_dir.display())),
            };
        }
    }

    if tor_running {
        return ServerCheckItem {
            title: crate::i18n::tr("core.tools.2_local_ports_pluggable_transports_orport").to_string(),
            level: ServerCheckLevel::Ok,
            summary: crate::trf!("core.tools.tor_running_no_port_conflicts_orport", a0 = cfg.server.or_port),
            remedy: None,
        };
    }

    if TcpListener::bind(("0.0.0.0", cfg.server.or_port)).is_err() {
        return ServerCheckItem {
            title: crate::i18n::tr("core.tools.2_local_ports_pluggable_transports_orport").to_string(),
            level: ServerCheckLevel::Error,
            summary: crate::trf!("core.tools.local_tcp_port_already_used_by", a0 = cfg.server.or_port),
            remedy: Some(crate::trf!("core.tools.close_program_using_tcp_change_orport", a0 = cfg.server.or_port)),
        };
    }
    if is_bridge_pt
        && cfg.server.transport_port > 0
        && TcpListener::bind(("0.0.0.0", cfg.server.transport_port)).is_err()
    {
        return ServerCheckItem {
            title: crate::i18n::tr("core.tools.2_local_ports_pluggable_transports_orport").to_string(),
            level: ServerCheckLevel::Error,
            summary: crate::trf!("core.tools.local_bridge_transport_port_already_used", a0 = cfg.server.transport_port),
            remedy: Some(crate::trf!("core.tools.close_program_using_tcp_change_bridge", a0 = cfg.server.transport_port)),
        };
    }

    ServerCheckItem {
        title: crate::i18n::tr("core.tools.2_local_ports_pluggable_transports_orport").to_string(),
        level: ServerCheckLevel::Ok,
        summary: crate::trf!("core.tools.orport_can_bound_no_local_port", a0 = cfg.server.or_port),
        remedy: None,
    }
}

fn fetch_public_ipv4() -> Option<Ipv4Addr> {
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(4))
        .user_agent(concat!("tor-control-panel-rs/", env!("CARGO_PKG_VERSION")))
        .build();
    for url in ["https://api.ipify.org", "https://checkip.amazonaws.com"] {
        if let Ok(resp) = agent.get(url).call() {
            if let Ok(body) = resp.into_string() {
                if let Ok(ip) = body.trim().parse::<Ipv4Addr>() {
                    return Some(ip);
                }
            }
        }
    }
    None
}

fn check_identity_and_policy(cfg: &AppConfig) -> ServerCheckItem {
    let nick = cfg.server.nickname.trim();
    let valid_nick = (1..=19).contains(&nick.len()) && nick.chars().all(|c| c.is_ascii_alphanumeric());
    let contact_empty = cfg.server.contact_info.trim().is_empty();
    let unreduced_exit = cfg.server.mode == ServerMode::Exit
        && cfg.server.exit_policy_mode == ExitPolicyMode::Default;

    let mut issues = Vec::new();
    let mut remedies = Vec::new();
    if !valid_nick {
        issues.push(crate::i18n::tr("core.tools.nickname_must_1_19_letters_digits"));
        remedies.push(crate::i18n::tr("core.tools.set_nickname_1_19_plain_letters"));
    }
    if contact_empty {
        issues.push(crate::i18n::tr("core.tools.contactinfo_empty"));
        remedies.push(crate::i18n::tr("core.tools.add_contact_e_mail_pgp_key"));
    }
    if unreduced_exit {
        issues.push(crate::i18n::tr("core.tools.exit_policy_default"));
        remedies.push(crate::i18n::tr("core.tools.home_ordinary_servers_we_strongly_recommend"));
    }

    if issues.is_empty() {
        ServerCheckItem {
            title: crate::i18n::tr("core.tools.5_relay_identity_policy").to_string(),
            level: ServerCheckLevel::Ok,
            summary: crate::trf!("core.tools.nickname_contact_exit_settings_follow_recommendations", nick = nick),
            remedy: None,
        }
    } else {
        ServerCheckItem {
            title: crate::i18n::tr("core.tools.5_relay_identity_policy").to_string(),
            level: ServerCheckLevel::Warn,
            summary: issues.join(crate::i18n::tr("core.tools.text_2")),
            remedy: Some(remedies.join(" ")),
        }
    }
}

/// Runs a multi-step diagnostic suite for Server Mode (Relay / Exit / Bridge) and returns actionable remedies.
/// Where the self-check gets the public IPv4 from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicIpSource {
    /// Address reported by the running tor (`GETINFO address`).
    Tor(Ipv4Addr),
    /// Address learned earlier (from tor or a lookup) and cached by the panel; used when
    /// the running tor cannot tell yet, e.g. right after a restart into server mode.
    Cached { ip: Ipv4Addr, age_secs: u64 },
    /// Ask third-party services directly (api.ipify.org, checkip.amazonaws.com).
    ThirdPartyDirect,
    /// Tor is running but does not know its public address yet (normal for a few
    /// minutes after a relay starts); the check is retried later.
    TorUnknown,
    /// Do not look it up.
    Skip,
}

pub fn run_server_self_check(
    cfg: &AppConfig,
    pt_dir: &Path,
    tor_running: bool,
    tor_reachability: Option<&Result<String, String>>,
    ip_source: PublicIpSource,
) -> ServerSelfCheckReport {
    let checked_at = crate::clock::format(crate::clock::now_local(), "%H:%M:%S");
    let mut items = Vec::with_capacity(6);

    // 1. Config compatibility
    items.push(check_server_config_conflicts(cfg));

    // 2. Local ports & Pluggable Transports
    items.push(check_server_local_ports(cfg, pt_dir, tor_running));

    // 3. Direct TCP test to known Tor directory endpoints (no bridges/proxy)
    let dir_targets: &[(&str, [u8; 4], u16)] = &[
        ("moria1 DirAuth", [128, 31, 0, 39], 9101),
        ("dannenberg DirAuth", [193, 23, 244, 244], 443),
        // From the official list of fallback directories.
        ("FallbackDir", [23, 129, 64, 169], 443),
    ];
    let mut ok_count = 0usize;
    let mut best_ms = u128::MAX;
    for &(_name, octets, port) in dir_targets {
        let addr = SocketAddr::from((Ipv4Addr::from(octets), port));
        let started = Instant::now();
        if TcpStream::connect_timeout(&addr, Duration::from_millis(2500)).is_ok() {
            ok_count += 1;
            best_ms = best_ms.min(started.elapsed().as_millis());
        }
    }
    items.push(if ok_count >= 2 {
        ServerCheckItem {
            title: crate::i18n::tr("core.tools.3_direct_connection_tor_directory_relays").to_string(),
            level: ServerCheckLevel::Ok,
            summary: crate::trf!("core.tools.reached_3_reference_tor_directory_relays", ok_count = ok_count, best_ms = best_ms),
            remedy: None,
        }
    } else if ok_count == 1 {
        ServerCheckItem {
            title: crate::i18n::tr("core.tools.3_direct_connection_tor_directory_relays").to_string(),
            level: ServerCheckLevel::Warn,
            summary: crate::trf!("core.tools.reached_only_1_3_reference_tor", best_ms = best_ms),
            remedy: Some(
                crate::i18n::tr("core.tools.some_ports_may_limited_by_firewall")
                    .to_string(),
            ),
        }
    } else {
        ServerCheckItem {
            title: crate::i18n::tr("core.tools.3_direct_connection_tor_directory_relays").to_string(),
            level: ServerCheckLevel::Error,
            summary: crate::i18n::tr("core.tools.could_not_reach_any_reference_tor").to_string(),
            remedy: Some(
                crate::i18n::tr("core.tools.your_network_isp_may_block_direct")
                    .to_string(),
            ),
        }
    });

    // 4. Local IP + Public IP / NAT / CGNAT check
    let local_ipv4 = UdpSocket::bind("0.0.0.0:0")
        .ok()
        .and_then(|sock| {
            sock.connect("1.1.1.1:80").ok()?;
            match sock.local_addr().ok()?.ip() {
                std::net::IpAddr::V4(v4) => Some(v4),
                std::net::IpAddr::V6(_) => None,
            }
        });
    let public_ipv4 = match ip_source {
        PublicIpSource::Tor(ip) | PublicIpSource::Cached { ip, .. } => Some(ip),
        PublicIpSource::ThirdPartyDirect => fetch_public_ipv4(),
        PublicIpSource::TorUnknown | PublicIpSource::Skip => None,
    };
    let local_ip = local_ipv4.map(|ip| ip.to_string());
    let public_ip = public_ipv4.map(|ip| ip.to_string());

    let nat_item = match (local_ipv4, public_ipv4) {
        (Some(loc), _) if is_cgnat_ipv4(loc) => ServerCheckItem {
            title: crate::i18n::tr("core.tools.4_public_ip_nat_cgnat").to_string(),
            level: ServerCheckLevel::Error,
            summary: crate::trf!("core.tools.outgoing_interface_has_cgnat_address_range", loc = loc),
            remedy: Some(
                crate::i18n::tr("core.tools.isp_level_cgnat_nobody_can_connect")
                    .to_string(),
            ),
        },
        (Some(loc), Some(pub_ip)) if is_private_ipv4(loc) => {
            let manual = cfg.server.address.trim();
            let manual_mismatch = manual
                .parse::<Ipv4Addr>()
                .ok()
                .is_some_and(|m| m != pub_ip);
            let mut rem = crate::trf!("core.tools.you_behind_router_nat_set_up", a0 = cfg.server.or_port, a1 = loc, a2 = cfg.server.or_port);
            if cfg.server.mode == ServerMode::Bridge
                && cfg.server.bridge_transport != "none"
                && cfg.server.transport_port > 0
            {
                rem.push_str(&crate::trf!("core.tools.bridges_also_need_transport_port_forwarded", a0 = cfg.server.transport_port, a1 = loc, a2 = cfg.server.transport_port));
            }
            if manual_mismatch {
                rem.push_str(&crate::trf!("core.tools.note_manual_address_differs_from_detected", manual = manual, pub_ip = pub_ip));
            }
            ServerCheckItem {
                title: crate::i18n::tr("core.tools.4_public_ip_nat_cgnat").to_string(),
                level: ServerCheckLevel::Warn,
                summary: crate::trf!("core.tools.behind_router_nat_lan_public", loc = loc, pub_ip = pub_ip),
                remedy: Some(rem),
            }
        }
        (_, Some(pub_ip)) => {
            let manual = cfg.server.address.trim();
            if let Ok(m) = manual.parse::<Ipv4Addr>() {
                if m != pub_ip {
                    ServerCheckItem {
                        title: crate::i18n::tr("core.tools.4_public_ip_nat_cgnat").to_string(),
                        level: ServerCheckLevel::Warn,
                        summary: crate::trf!("core.tools.manual_address_differs_from_detected_public", m = m, pub_ip = pub_ip),
                        remedy: Some(crate::i18n::tr("core.tools.clear_manual_public_address_so_tor").to_string()),
                    }
                } else {
                    ServerCheckItem {
                        title: crate::i18n::tr("core.tools.4_public_ip_nat_cgnat").to_string(),
                        level: ServerCheckLevel::Ok,
                        summary: crate::trf!("core.tools.direct_public_ip", pub_ip = pub_ip),
                        remedy: Some(crate::i18n::tr("core.tools.make_sure_windows_firewall_any_cloud").to_string()),
                    }
                }
            } else {
                ServerCheckItem {
                    title: crate::i18n::tr("core.tools.4_public_ip_nat_cgnat").to_string(),
                    level: ServerCheckLevel::Ok,
                    summary: crate::trf!("core.tools.public_ip", pub_ip = pub_ip),
                    remedy: Some(crate::i18n::tr("core.tools.make_sure_windows_firewall_allows_incoming").to_string()),
                }
            }
        }
        (Some(loc), None) => ServerCheckItem {
            title: crate::i18n::tr("core.tools.4_public_ip_nat_cgnat").to_string(),
            level: ServerCheckLevel::Warn,
            summary: if ip_source == PublicIpSource::TorUnknown {
                crate::trf!("core.tools.local_ip_tor_does_not_know", loc = loc)
            } else if ip_source == PublicIpSource::Skip {
                crate::trf!("core.tools.local_ip_tor_did_not_report", loc = loc)
            } else {
                crate::trf!("core.tools.local_ip_but_public_ip_could", loc = loc)
            },
            remedy: Some(crate::i18n::tr("core.tools.check_network_connection_forward_orport_tcp").to_string()),
        },
        (None, None) => ServerCheckItem {
            title: crate::i18n::tr("core.tools.4_public_ip_nat_cgnat").to_string(),
            level: ServerCheckLevel::Error,
            summary: crate::i18n::tr("core.tools.could_not_detect_outgoing_interface_public").to_string(),
            remedy: Some(crate::i18n::tr("core.tools.check_network_adapter_internet_connection").to_string()),
        },
    };
    let mut nat_item = nat_item;
    if let PublicIpSource::Cached { age_secs, .. } = ip_source {
        let hours = age_secs / 3600;
        let mins = (age_secs % 3600) / 60;
        nat_item.summary.push_str(&crate::trf!("core.tools.cached_public_ip_note", hours = hours, mins = mins));
    }
    items.push(nat_item);

    // 5. Identity & Exit Policy
    items.push(check_identity_and_policy(cfg));

    // 6. Tor ORPort Self-Testing Reachability
    let reach_item = match tor_reachability {
        Some(Ok(msg)) => ServerCheckItem {
            title: crate::i18n::tr("core.tools.6_tor_s_external_orport_reachability").to_string(),
            level: ServerCheckLevel::Ok,
            summary: crate::trf!("core.tools.passed_external_reachability_self_test", msg = msg),
            remedy: None,
        },
        Some(Err(msg)) => ServerCheckItem {
            title: crate::i18n::tr("core.tools.6_tor_s_external_orport_reachability").to_string(),
            level: ServerCheckLevel::Error,
            summary: crate::trf!("core.tools.orport_not_reachable_from_outside", msg = msg),
            remedy: Some(crate::trf!("core.tools.check_order_1_router_port_forwarding", a0 = cfg.server.or_port)),
        },
        None if tor_running => ServerCheckItem {
            title: crate::i18n::tr("core.tools.6_tor_s_external_orport_reachability").to_string(),
            level: ServerCheckLevel::Warn,
            summary: crate::i18n::tr("core.tools.about_1_20_minutes_after_starting").to_string(),
            remedy: Some(crate::i18n::tr("core.tools.watch_log_page_self_testing_indicates").to_string()),
        },
        None => ServerCheckItem {
            title: crate::i18n::tr("core.tools.6_tor_s_external_orport_reachability").to_string(),
            level: ServerCheckLevel::Warn,
            summary: crate::i18n::tr("core.tools.tor_not_running_so_external_orport").to_string(),
            remedy: Some(crate::i18n::tr("core.tools.fix_red_items_above_then_start").to_string()),
        },
    };
    items.push(reach_item);

    ServerSelfCheckReport {
        checked_at,
        local_ip,
        public_ip,
        items,
    }
}

/// Aggregated exit capability, speed, stability, and latency metrics for a country.
#[derive(Debug, Clone, PartialEq)]
pub struct ExitCountryQuality {
    pub country_code: String,
    pub exit_count: usize,
    pub fast_stable_count: usize,
    pub conflux_count: usize,
    pub total_bw_kb: u64,
    pub avg_bw_kb: u64,
    pub score: f64,
    pub signal_bars: u8,
}

fn is_eligible_exit_relay(r: &RouterInfo, excluded_fps: &HashSet<String>) -> bool {
    !r.is_bridge
        && r.flags.contains(RouterFlags::EXIT)
        && !r.flags.contains(RouterFlags::BAD_EXIT)
        && !r.flags.contains(RouterFlags::MIDDLE_ONLY)
        && !r.country_code.is_empty()
        && r.country_code != "??"
        && !excluded_fps.contains(&r.fingerprint.trim_start_matches('$').to_ascii_uppercase())
}

/// Evaluates all consensus countries that have eligible exit relays and scores them 0..100 (1..=4 signal bars).
pub fn evaluate_exit_countries(
    routers: &[RouterInfo],
    excluded_fps: &HashSet<String>,
) -> Vec<ExitCountryQuality> {
    let mut by_cc: HashMap<String, Vec<&RouterInfo>> = HashMap::new();
    for r in routers {
        if is_eligible_exit_relay(r, excluded_fps) {
            by_cc
                .entry(r.country_code.to_ascii_lowercase())
                .or_default()
                .push(r);
        }
    }

    let mut out = Vec::with_capacity(by_cc.len());
    for (cc, list) in by_cc {
        let exit_count = list.len();
        let mut total_bw_kb = 0u64;
        let mut fast_stable_count = 0usize;
        let mut conflux_count = 0usize;
        let mut bws: Vec<u64> = Vec::with_capacity(exit_count);

        for r in &list {
            total_bw_kb = total_bw_kb.saturating_add(r.bandwidth_kb);
            bws.push(r.bandwidth_kb);
            if r.flags.contains(RouterFlags::FAST) && r.flags.contains(RouterFlags::STABLE) {
                fast_stable_count += 1;
            }
            if r.flags.contains(RouterFlags::CONFLUX) {
                conflux_count += 1;
            }
        }

        bws.sort_unstable_by(|a, b| b.cmp(a));
        let top_k = bws.len().min(5);
        let top_avg_mb = if top_k > 0 {
            let sum: u64 = bws[..top_k].iter().sum();
            (sum as f64 / top_k as f64) / 1024.0
        } else {
            0.0
        };

        let avg_bw_kb = total_bw_kb / (exit_count.max(1) as u64);
        let total_bw_mb = total_bw_kb as f64 / 1024.0;
        // From the network's own data only (no latency: exits are never contacted
        // directly): capacity, speed of the best relays, stability, how many there are,
        // and the share that supports Conflux traffic splitting.
        let bw_cap = ((total_bw_mb + 1.0).log10() / 4.0).clamp(0.0, 1.0) * 25.0;
        let bw_speed = ((top_avg_mb + 1.0).log10() / 2.2).clamp(0.0, 1.0) * 25.0;
        let stability = (fast_stable_count as f64 / exit_count.max(1) as f64) * 25.0;
        let redundancy = ((exit_count as f64 + 1.0).log10() / 2.3).clamp(0.0, 1.0) * 15.0;
        let conflux = (conflux_count as f64 / exit_count.max(1) as f64) * 10.0;
        let score = (bw_cap + bw_speed + stability + redundancy + conflux).clamp(0.0, 100.0);
        let signal_bars = if score >= 72.0 {
            4
        } else if score >= 54.0 {
            3
        } else if score >= 36.0 {
            2
        } else {
            1
        };

        out.push(ExitCountryQuality {
            country_code: cc,
            exit_count,
            fast_stable_count,
            conflux_count,
            total_bw_kb,
            avg_bw_kb,
            score,
            signal_bars,
        });
    }

    out.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.total_bw_kb.cmp(&a.total_bw_kb))
            .then_with(|| b.exit_count.cmp(&a.exit_count))
            .then_with(|| a.country_code.cmp(&b.country_code))
    });
    out
}

/// Computes lowercase SHA-256 hex digest of a local file in 64 KiB chunks.
pub fn file_sha256_hex(path: &Path) -> Option<String> {
    let mut file = fs::File::open(path).ok()?;
    let mut hasher = <sha2::Sha256 as sha2::Digest>::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = std::io::Read::read(&mut file, &mut buf).ok()?;
        if n == 0 {
            break;
        }
        sha2::Digest::update(&mut hasher, &buf[..n]);
    }
    Some(hex::encode(sha2::Digest::finalize(hasher)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_files_always_rotate() {
        assert_eq!(AppConfig::default().general.log_auto_delete_hours, 730, "old files are kept for a month");
        // An unknown value in the settings file must not reject the whole file.
        for text in ["", "[general]\nlog_split_mode = \"None\"\n", "[general]\nlog_split_mode = \"x\"\n"] {
            let cfg: AppConfig = toml::from_str(text).unwrap();
            assert_eq!(cfg.general.log_split_mode, LogSplitMode::Daily, "{text}");
        }
        for mode in [LogSplitMode::Monthly, LogSplitMode::Weekly, LogSplitMode::Daily] {
            let mut cfg = AppConfig::default();
            cfg.general.log_split_mode = mode;
            let back: AppConfig = toml::from_str(&toml::to_string(&cfg).unwrap()).unwrap();
            assert_eq!(back.general.log_split_mode, mode);
        }
    }

    #[test]
    fn only_the_end_of_a_log_file_is_read() {
        let dir = std::env::temp_dir().join(format!("tcp_logtail_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("a.log");
        let _ = fs::remove_file(&p);
        assert!(read_log_tail(&p, 10).is_empty(), "missing file");
        fs::write(&p, "一\n\n二\r\n三").unwrap();
        assert_eq!(read_log_tail(&p, 10), ["一", "二", "三"]);
        assert_eq!(read_log_tail(&p, 2), ["二", "三"]);
        assert!(read_log_tail(&p, 0).is_empty());
        // Larger than the part that is read, starting inside a character; invalid bytes.
        let mut big = "字".repeat(LOG_TAIL_BYTES as usize / 3 + 10).into_bytes();
        big.extend_from_slice(b"\nlast \xff\n");
        fs::write(&p, big).unwrap();
        assert_eq!(read_log_tail(&p, 10), ["last \u{fffd}"], "a cut line is left out");
        fs::remove_dir_all(&dir).unwrap();
    }
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn server_self_check_flags_and_ip_classifiers() {
        assert!(is_cgnat_ipv4(Ipv4Addr::new(100, 64, 0, 1)));
        assert!(is_cgnat_ipv4(Ipv4Addr::new(100, 127, 255, 254)));
        assert!(!is_cgnat_ipv4(Ipv4Addr::new(100, 128, 0, 1)));
        assert!(is_private_ipv4(Ipv4Addr::new(192, 168, 1, 10)));
        assert!(!is_private_ipv4(Ipv4Addr::new(8, 8, 8, 8)));

        let mut cfg = AppConfig::default();
        cfg.server.mode = ServerMode::Relay;
        cfg.network.use_bridges = true;
        cfg.network.reachable_addresses = "*:443".to_string();
        let conflict = check_server_config_conflicts(&cfg);
        assert_eq!(conflict.level, ServerCheckLevel::Warn);
        assert!(conflict.summary.contains("UseBridges"));

        cfg.server.or_port = cfg.network.socks_port;
        let port_err = check_server_local_ports(&cfg, Path::new("."), false);
        assert_eq!(port_err.level, ServerCheckLevel::Error);
        assert!(port_err.summary.contains("SOCKS5 Port"));
    }

    #[test]
    fn capped_picks_are_spread_by_country() {
        let make = |i: u32, cc: &str, bw: u64| RouterInfo {
            nickname: format!("n{i}"),
            fingerprint: format!("{i:040X}"),
            ipv4: Some(IpAddr::V4(Ipv4Addr::new(10, (i >> 16) as u8, (i >> 8) as u8, i as u8))),
            or_port_v4: 443,
            ipv6: None,
            or_port_v6: 0,
            dir_port: 0,
            country_code: cc.to_string(),
            version: "0.4.9.16".to_string(),
            bandwidth_kb: bw,
            ping_ms: Some(100),
            port_alive: Some(true),
            transport: String::new(),
            is_bridge: false,
            bridge_line: None,
            flags: RouterFlags(RouterFlags::FAST.0 | RouterFlags::STABLE.0 | RouterFlags::GUARD.0),
        };
        let mut relays = Vec::new();
        for i in 0..1200 {
            relays.push(make(i, "de", 90_000 + i as u64));
        }
        for i in 1200..1600 {
            relays.push(make(i, "fi", 5_000));
        }
        let scanner = ScannerConfig {
            auto_select_count: 5,
            auto_select_percent: 100,
            auto_select_min_weight_kb: 1000,
            auto_select_max_ping_ms: 500,
            auto_select_unique_only: false,
            safe_group_min_uptime_pct: 0,
            ..Default::default()
        };
        let g = build_safe_relay_groups(&relays, &scanner, &ListsConfig::default(), &HashMap::new());
        assert!(g.stats.role_capped[0]);
        assert_eq!(g.guard_fps.len(), MAX_PICKS_PER_ROLE);
        let fi = g
            .guard_fps
            .iter()
            .filter(|fp| u32::from_str_radix(fp.trim_start_matches('$'), 16).unwrap() >= 1200)
            .count();
        // 400 of 1600 qualifying relays are in fi: about a quarter of the slots.
        assert!((120..=130).contains(&fi), "fi picks: {fi}");
    }

    #[test]
    fn reset_guards_filters_state_lines() {
        let dir = std::env::temp_dir().join("tcp_test_reset_guards");
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("state");
        fs::write(
            &path,
            "Guard in=default rsa_id=AAA\nGuard in=bridges rsa_id=BBB\nTorVersion 0.4.9.16\n",
        )
        .unwrap();
        let removed = reset_guards_in_state_file(&path, GuardResetKind::Bridges).unwrap();
        assert_eq!(removed, 1);
        let after = fs::read_to_string(&path).unwrap();
        assert!(after.contains("Guard in=default"));
        assert!(!after.contains("Guard in=bridges"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn exit_country_quality() {
        let make = |fp: &str, cc: &str, ip: Ipv4Addr, bw: u64, ping: Option<u32>, alive: Option<bool>, extra: RouterFlags| RouterInfo {
            nickname: format!("n_{cc}_{bw}"),
            fingerprint: fp.to_string(),
            ipv4: Some(IpAddr::V4(ip)),
            or_port_v4: 443,
            ipv6: None,
            or_port_v6: 0,
            dir_port: 0,
            country_code: cc.to_string(),
            version: "0.4.9.17".to_string(),
            bandwidth_kb: bw,
            ping_ms: ping,
            port_alive: alive,
            transport: String::new(),
            is_bridge: false,
            bridge_line: None,
            flags: RouterFlags(RouterFlags::FAST.0 | RouterFlags::STABLE.0 | extra.0),
        };
        let fp_g = "1111111111111111111111111111111111111111";
        let fp_m = "2222222222222222222222222222222222222222";
        let fp_nl_fast = "3333333333333333333333333333333333333333";
        let fp_nl_slow = "4444444444444444444444444444444444444444";
        let fp_jp_weak = "5555555555555555555555555555555555555555";
        let relays = vec![
            make(fp_g, "de", Ipv4Addr::new(10, 1, 0, 1), 80_000, Some(30), Some(true), RouterFlags::GUARD),
            make(fp_m, "ch", Ipv4Addr::new(10, 2, 0, 1), 60_000, Some(40), Some(true), RouterFlags::RELAY),
            make(fp_nl_fast, "nl", Ipv4Addr::new(10, 3, 0, 1), 150_000, Some(35), Some(true), RouterFlags(RouterFlags::EXIT.0 | RouterFlags::CONFLUX.0)),
            make(fp_nl_slow, "nl", Ipv4Addr::new(10, 4, 0, 1), 10_000, Some(220), Some(true), RouterFlags::EXIT),
            make(fp_jp_weak, "jp", Ipv4Addr::new(10, 5, 0, 1), 1_500, Some(380), Some(true), RouterFlags::EXIT),
        ];

        let q = evaluate_exit_countries(&relays, &HashSet::new());
        assert_eq!(q.len(), 2);
        assert_eq!(q[0].country_code, "nl");
        assert!(q[0].score > q[1].score);
        assert!(q[0].signal_bars >= 3);
        assert!(q[1].signal_bars <= 2);

    }

    #[test]
    fn safe_relay_groups_filters_version_uptime_and_diversity() {
        let make = |fp: &str, cc: &str, ip: Ipv4Addr, ver: &str, bw: u64, extra: RouterFlags| RouterInfo {
            nickname: format!("r_{fp}"),
            fingerprint: fp.to_string(),
            ipv4: Some(IpAddr::V4(ip)),
            or_port_v4: 443,
            ipv6: None,
            or_port_v6: 0,
            dir_port: 0,
            country_code: cc.to_string(),
            version: ver.to_string(),
            bandwidth_kb: bw,
            ping_ms: Some(40),
            port_alive: Some(true),
            transport: String::new(),
            is_bridge: false,
            bridge_line: None,
            flags: RouterFlags(RouterFlags::FAST.0 | RouterFlags::STABLE.0 | extra.0),
        };
        let fp_g1 = "1111111111111111111111111111111111111111";
        let fp_g_same_subnet = "2222222222222222222222222222222222222222";
        let fp_g_old_ver = "3333333333333333333333333333333333333333";
        let fp_g_low_uptime = "4444444444444444444444444444444444444444";
        let fp_e_same_cc_as_g = "5555555555555555555555555555555555555555";
        let fp_e_same_family = "6666666666666666666666666666666666666666";
        let fp_e_clean = "7777777777777777777777777777777777777777";
        let fp_m_clean = "8888888888888888888888888888888888888888";

        let relays = vec![
            make(fp_g1, "de", Ipv4Addr::new(10, 1, 0, 1), "0.4.9.16", 90_000, RouterFlags::GUARD),
            make(fp_g_same_subnet, "de", Ipv4Addr::new(10, 1, 0, 2), "0.4.9.16", 85_000, RouterFlags::GUARD),
            make(fp_g_old_ver, "ch", Ipv4Addr::new(10, 2, 0, 1), "0.4.7.1", 80_000, RouterFlags::GUARD),
            make(fp_g_low_uptime, "fi", Ipv4Addr::new(10, 3, 0, 1), "0.4.9.16", 80_000, RouterFlags::GUARD),
            make(fp_e_same_cc_as_g, "de", Ipv4Addr::new(10, 4, 0, 1), "0.4.9.16", 95_000, RouterFlags::EXIT),
            make(fp_e_same_family, "nl", Ipv4Addr::new(10, 5, 0, 1), "0.4.9.16", 92_000, RouterFlags::EXIT),
            make(fp_e_clean, "nl", Ipv4Addr::new(10, 6, 0, 1), "0.4.9.16", 70_000, RouterFlags::EXIT),
            make(fp_m_clean, "se", Ipv4Addr::new(10, 7, 0, 1), "0.4.9.16", 60_000, RouterFlags::RELAY),
        ];

        let mut intel = HashMap::new();
        intel.insert(
            fp_g1.to_string(),
            RelaySecurityIntel {
                as_number: Some("AS100".to_string()),
                family_key: Some("FAM_A".to_string()),
                uptime_1m_pct: Some(99.0),
                recommended_version: Some(true),
                ..Default::default()
            },
        );
        intel.insert(
            fp_g_low_uptime.to_string(),
            RelaySecurityIntel {
                as_number: Some("AS103".to_string()),
                uptime_1m_pct: Some(60.0),
                recommended_version: Some(true),
                ..Default::default()
            },
        );
        intel.insert(
            fp_e_same_family.to_string(),
            RelaySecurityIntel {
                as_number: Some("AS105".to_string()),
                family_key: Some("FAM_A".to_string()),
                uptime_1m_pct: Some(99.0),
                recommended_version: Some(true),
                ..Default::default()
            },
        );

        let scanner = ScannerConfig {
            auto_select_count: 1,
            auto_select_min_weight_kb: 1000,
            safe_group_min_version: "0.4.8.0".to_string(),
            safe_group_min_uptime_pct: 85,
            ..Default::default()
        };
        let res = build_safe_relay_groups(&relays, &scanner, &ListsConfig::default(), &intel);
        assert_eq!(res.guard_fps, vec![format!("${fp_g1}")]);
        // Pass 0 avoids "de" (Guard country) and FAM_A / AS100 diversity excludes fp_e_same_family -> picks fp_e_clean
        assert_eq!(res.exit_fps, vec![format!("${fp_e_clean}")]);
        assert_eq!(res.middle_fps, vec![format!("${fp_m_clean}")]);
        assert_eq!(res.stats.excluded_low_version, 1);
        assert_eq!(res.stats.excluded_low_uptime, 1);
        assert_eq!(res.stats.excluded_high_as, 0);

        // AS weight cap: the guard's AS holds 12% of the network; a 10% cap drops it.
        let mut capped_intel = intel.clone();
        if let Some(i) = capped_intel.get_mut(fp_g1) {
            i.as_weight = Some(0.12);
        }
        let capped = ScannerConfig { safe_group_max_as_weight_pct: 10.0, ..scanner.clone() };
        let res = build_safe_relay_groups(&relays, &capped, &ListsConfig::default(), &capped_intel);
        assert_eq!(res.stats.excluded_high_as, 1);
        assert!(!res.guard_fps.contains(&format!("${fp_g1}")));
    }

    #[test]
    fn latency_rules_apply_to_guards_only() {
        let make = |fp: &str, n: u8, ping: Option<u32>, extra: RouterFlags| RouterInfo {
            nickname: format!("r{n}"),
            fingerprint: fp.to_string(),
            ipv4: Some(IpAddr::V4(Ipv4Addr::new(10, n, 0, 1))),
            or_port_v4: 443,
            ipv6: None,
            or_port_v6: 0,
            dir_port: 0,
            country_code: format!("c{n}"),
            version: "0.4.9.17".to_string(),
            bandwidth_kb: 50_000 + n as u64,
            ping_ms: ping,
            port_alive: None,
            transport: String::new(),
            is_bridge: false,
            bridge_line: None,
            flags: RouterFlags(RouterFlags::FAST.0 | RouterFlags::STABLE.0 | extra.0),
        };
        let g_slow = "1111111111111111111111111111111111111111";
        let g_fast = "2222222222222222222222222222222222222222";
        let m_far = "3333333333333333333333333333333333333333";
        let e_far = "4444444444444444444444444444444444444444";
        let relays = vec![
            make(g_slow, 1, Some(900), RouterFlags::GUARD),
            make(g_fast, 2, Some(50), RouterFlags::GUARD),
            // Middles and exits with a (stale) high value are still picked: latency is
            // not used for them.
            make(m_far, 3, Some(5000), RouterFlags::RELAY),
            make(e_far, 4, Some(5000), RouterFlags::EXIT),
        ];
        let scanner = ScannerConfig {
            auto_select_count: 2,
            auto_select_percent: 0,
            auto_select_max_ping_ms: 800,
            safe_group_min_uptime_pct: 0,
            auto_select_unique_only: false,
            ..Default::default()
        };
        let res = build_safe_relay_groups(&relays, &scanner, &ListsConfig::default(), &HashMap::new());
        assert_eq!(res.guard_fps, vec![format!("${g_fast}")]);
        assert_eq!(res.stats.excluded_high_ping, 1);
        // Any non-exit relay may be a middle: the slow guard is fine there.
        assert!(res.middle_fps.contains(&format!("${m_far}")));
        assert!(res.middle_fps.contains(&format!("${g_slow}")));
        assert_eq!(res.exit_fps, vec![format!("${e_far}")]);
    }
}

/// Ports that programs commonly listen on (development servers, databases, proxies,
/// remote desktops, Tor's own defaults): not offered as a free local port.
const COMMON_LOCAL_PORTS: &[u16] = &[
    1080, 1433, 1434, 1521, 1723, 1883, 2049, 2375, 2376, 3000, 3001, 3128, 3306, 3389, 4000, 4200, 4443, 5000, 5001,
    5173, 5432, 5672, 5900, 5901, 5984, 6379, 6443, 7000, 7001, 8000, 8001, 8008, 8080, 8081, 8088, 8118, 8443, 8500,
    8888, 9000, 9001, 9030, 9040, 9050, 9051, 9053, 9090, 9150, 9151, 9200, 9300, 11211, 15672, 25565, 27017, 32400,
];

/// A free local TCP port for a service to listen on: picked at random among the
/// registered ports (not the system ports below 1024, the commonly used ones, or the
/// range the system hands out for outgoing connections), not in `avoid`, and
/// checked by binding it on 127.0.0.1. `None` when no such port was found.
pub fn pick_free_local_port(avoid: &[u16]) -> Option<u16> {
    let mut rng = rand::thread_rng();
    for _ in 0..200 {
        let port: u16 = rng.gen_range(10_000..=49_151);
        if COMMON_LOCAL_PORTS.contains(&port) || avoid.contains(&port) {
            continue;
        }
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return Some(port);
        }
    }
    None
}

#[cfg(test)]
mod free_port_tests {
    #[test]
    fn picked_port_is_free_and_outside_the_avoided_ones() {
        let held = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let busy = held.local_addr().unwrap().port();
        for _ in 0..20 {
            let p = super::pick_free_local_port(&[busy, 12345]).expect("a free port");
            assert!((10_000..=49_151).contains(&p));
            assert!(p != busy && p != 12345 && !super::COMMON_LOCAL_PORTS.contains(&p));
            assert!(std::net::TcpListener::bind(("127.0.0.1", p)).is_ok());
        }
    }
}

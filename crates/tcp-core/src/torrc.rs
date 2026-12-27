use crate::config::{
    is_fallback_dir_excluded, AppConfig, AutoBool, SocksOnionMode, ControlAuthMode, ExitPolicyMode,
    FallbackDirSource, ServerMode,
};
use crate::models::TorVersion;
use crate::sanitize::{encode_torrc_value, validate_torrc_value, SanitizeError};
use rand::RngCore;
use sha1::{Digest, Sha1};
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum TorrcError {
    #[error("Sanitization failed for directive `{directive}`: {source}")]
    Sanitize {
        directive: &'static str,
        #[source]
        source: SanitizeError,
    },
    #[error("Control port authentication is set to hashed password, but no password is configured")]
    EmptyControlPassword,
    #[error("Invalid value for `{directive}`: {reason}")]
    InvalidValue {
        directive: &'static str,
        reason: String,
    },
}

fn invalid(directive: &'static str, reason: impl Into<String>) -> TorrcError {
    TorrcError::InvalidValue {
        directive,
        reason: reason.into(),
    }
}

/// Path of a pluggable transport for a `*TransportPlugin ... exec` line.
///
/// tor splits that line on whitespace and launches the first word as the program, so a
/// path with spaces would run a different file (`D:\My Tools\pt.exe` → `D:\My.exe`).
/// The executable must be a bare file name inside `pt_dir`, and the joined path must
/// contain no whitespace (callers pass `pt_dir` relative to tor's working directory).
fn transport_exec_path(directive: &'static str, pt_dir: &Path, executable: &str) -> Result<String, TorrcError> {
    let exe = executable.trim();
    if exe.is_empty()
        || exe.contains(['/', '\\', ':'])
        || exe == "."
        || exe == ".."
        || exe.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(invalid(directive, format!("transport executable must be a plain file name: {exe}")));
    }
    let full = pt_dir.join(exe).to_string_lossy().to_string();
    if full.chars().any(char::is_whitespace) {
        return Err(invalid(directive, format!("transport path contains spaces: {full}")));
    }
    Ok(full)
}

/// `80,443,6660-6669` style list.
fn check_port_list(directive: &'static str, v: &str) -> Result<String, TorrcError> {
    let mut out = Vec::new();
    for tok in v.split(',').map(str::trim).filter(|t| !t.is_empty()) {
        let ok_port = |p: &str| p.parse::<u16>().is_ok_and(|n| n > 0);
        let ok = match tok.split_once('-') {
            Some((a, b)) => ok_port(a) && ok_port(b),
            None => ok_port(tok),
        };
        if !ok {
            return Err(invalid(directive, format!("`{tok}` is not a port or port range")));
        }
        out.push(tok.to_string());
    }
    Ok(out.join(","))
}

/// `accept 127.0.0.1/8, reject *` style policy list (SocksPolicy).
fn check_policy_list(directive: &'static str, v: &str) -> Result<String, TorrcError> {
    let mut out = Vec::new();
    for entry in v.split(',').map(str::trim).filter(|t| !t.is_empty()) {
        let (verb, target) = entry.split_once(char::is_whitespace).unwrap_or((entry, ""));
        let target = target.trim();
        let verb_ok = matches!(verb, "accept" | "reject" | "accept6" | "reject6");
        let target_ok = !target.is_empty()
            && target
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '/' | '*' | '[' | ']' | '-'));
        if !verb_ok || !target_ok {
            return Err(invalid(directive, format!("`{entry}` is not `accept|reject <address>`")));
        }
        out.push(format!("{verb} {target}"));
    }
    Ok(out.join(","))
}

fn check_ip(directive: &'static str, v: &str) -> Result<String, TorrcError> {
    let bare = v.trim().trim_start_matches('[').trim_end_matches(']');
    bare.parse::<std::net::IpAddr>()
        .map(|ip| ip.to_string())
        .map_err(|_| invalid(directive, format!("`{v}` is not an IP address")))
}

/// `day HH:MM`, `week <1-7> HH:MM`, `month <1-28> HH:MM`.
fn check_accounting_start(v: &str) -> Result<String, TorrcError> {
    let parts: Vec<&str> = v.split_whitespace().collect();
    let hhmm_ok = |t: &str| {
        t.split_once(':').is_some_and(|(h, m)| {
            h.parse::<u8>().is_ok_and(|h| h < 24) && m.len() == 2 && m.parse::<u8>().is_ok_and(|m| m < 60)
        })
    };
    let ok = match parts.as_slice() {
        ["day", t] => hhmm_ok(t),
        ["week", d, t] => d.parse::<u8>().is_ok_and(|d| (1..=7).contains(&d)) && hhmm_ok(t),
        ["month", d, t] => d.parse::<u8>().is_ok_and(|d| (1..=28).contains(&d)) && hhmm_ok(t),
        _ => false,
    };
    if ok {
        Ok(parts.join(" "))
    } else {
        Err(invalid("AccountingStart", format!("`{v}` must be `day HH:MM`, `week 1-7 HH:MM` or `month 1-28 HH:MM`")))
    }
}

fn check_family_id(v: &str) -> Result<String, TorrcError> {
    let ok = v == "*"
        || (!v.is_empty()
            && v.len() <= 128
            && v.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '-' | '_')));
    if ok {
        Ok(v.to_string())
    } else {
        Err(invalid("FamilyId", "must be `*` or a family key identity (base64)"))
    }
}

fn check_map_address(v: &str) -> Result<String, TorrcError> {
    let toks: Vec<&str> = v.split_whitespace().collect();
    let tok_ok = |t: &str| {
        t.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '*' | ':' | '[' | ']' | '$' | '~'))
    };
    if toks.len() == 2 && toks.iter().all(|t| tok_ok(t)) {
        Ok(toks.join(" "))
    } else {
        Err(invalid("MapAddress", format!("`{v}` must be `<old-address> <new-address>`")))
    }
}

/// `www.example.com,www.example.org` style hostname list.
fn check_hostname_list(directive: &'static str, v: &str) -> Result<String, TorrcError> {
    let mut out = Vec::new();
    for h in v.split(',').map(str::trim).filter(|t| !t.is_empty()) {
        let ok = h.len() <= 253
            && h.contains('.')
            && h.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
        if !ok {
            return Err(invalid(directive, format!("`{h}` is not a hostname")));
        }
        out.push(h.to_string());
    }
    Ok(out.join(","))
}

fn node_list(items: &[String]) -> String {
    items
        .iter()
        .map(|x| crate::parsers::normalize_tor_node_entry(x))
        .filter(|x| !x.is_empty())
        .collect::<Vec<_>>()
        .join(",")
}

/// Builds a `ServerTransportOptions` value. Tor requires the first token to be the
/// transport name (`obfs4 iat-mode=0`); values entered as bare `key=value` pairs get
/// `default_transport` prepended. Returns `None` when nothing valid can be emitted.
fn server_transport_options_value(default_transport: &str, raw: &str) -> Option<String> {
    let raw = raw.trim();
    let first = raw.split_whitespace().next()?;
    if first.contains('=') {
        let t = default_transport.trim();
        if t.is_empty() || t == "none" {
            None
        } else {
            Some(format!("{t} {raw}"))
        }
    } else {
        Some(raw.to_string())
    }
}

/// Generates a Tor RFC2440 S2K SHA-1 hashed control password: `16:<salt(16 hex) + 60 + sha1(40 hex)>`.
pub fn hash_control_password(password: &str) -> String {
    let mut salt = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut salt);

    const COUNT: usize = 16 << 12; // 65536 bytes (RFC2440 S2K count=96)
    let mut input = Vec::with_capacity(8 + password.len());
    input.extend_from_slice(&salt);
    input.extend_from_slice(password.as_bytes());

    let mut hasher = Sha1::new();
    let mut remaining = COUNT;
    while remaining > 0 {
        let chunk = remaining.min(input.len());
        hasher.update(&input[..chunk]);
        remaining -= chunk;
    }
    let digest = hasher.finalize();
    format!("16:{}60{}", hex::encode_upper(salt), hex::encode_upper(digest))
}

struct TorrcBuilder {
    lines: Vec<String>,
}

impl TorrcBuilder {
    fn new() -> Self {
        Self { lines: Vec::new() }
    }

    fn push_raw(&mut self, directive: &'static str, value: &str) -> Result<(), TorrcError> {
        let clean = validate_torrc_value(value).map_err(|source| TorrcError::Sanitize {
            directive,
            source,
        })?;
        self.lines
            .push(format!("{directive} {}", encode_torrc_value(&clean)));
        Ok(())
    }

    fn push_bool(&mut self, directive: &'static str, val: bool) {
        self.lines
            .push(format!("{directive} {}", if val { "1" } else { "0" }));
    }

    fn push_auto_bool(&mut self, directive: &'static str, val: AutoBool) {
        self.lines
            .push(format!("{directive} {}", val.as_torrc_val()));
    }
}

pub fn generate_torrc(
    cfg: &AppConfig,
    tor_ver: TorVersion,
    data_dir: &Path,
    geoip_path: Option<&Path>,
    geoip6_path: Option<&Path>,
    pt_dir: &Path,
) -> Result<String, TorrcError> {
    let mut b = TorrcBuilder::new();
    let is_server = cfg.server.mode != ServerMode::None;
    let effective_use_bridges = cfg.network.use_bridges && !is_server;
    b.lines.push("# Generated by Tor Control Panel RS (tor-control-panel-rs, Zero-Trust Sanitized)".into());

    b.push_raw("DataDirectory", &data_dir.to_string_lossy())?;
    let onion_auth_dir = data_dir.join("onion-auth");
    b.push_raw("ClientOnionAuthDir", &onion_auth_dir.to_string_lossy())?;

    if let Some(g4) = geoip_path {
        if g4.exists() {
            b.push_raw("GeoIPFile", &g4.to_string_lossy())?;
        }
    }
    if let Some(g6) = geoip6_path {
        if g6.exists() {
            b.push_raw("GeoIPv6File", &g6.to_string_lossy())?;
        }
    }

    b.push_bool("AvoidDiskWrites", cfg.general.avoid_disk_writes);
    b.push_raw("Log", &format!("{} stdout", cfg.general.log_level))?;
    b.push_bool("SafeLogging", cfg.general.safe_logging);

    // Control & Proxy ports (Zero-Trust loopback default)
    let ctrl_bind = if cfg.network.control_bind_loopback_only {
        format!("127.0.0.1:{}", cfg.network.control_port)
    } else {
        format!("{}", cfg.network.control_port)
    };
    b.push_raw("ControlPort", &ctrl_bind)?;

    match cfg.network.control_auth_mode {
        ControlAuthMode::Cookie => b.push_bool("CookieAuthentication", true),
        ControlAuthMode::HashedPassword => {
            // Never emit a ControlPort without any authentication method.
            if cfg.network.control_password.trim().is_empty() {
                return Err(TorrcError::EmptyControlPassword);
            }
            b.push_bool("CookieAuthentication", false);
            let hashed = hash_control_password(&cfg.network.control_password);
            b.push_raw("HashedControlPassword", &hashed)?;
        }
    }

    let n = &cfg.network;
    let onion_only = n.socks_onion_mode == SocksOnionMode::Only;
    if !onion_only && !n.socks_ipv4_traffic && !n.socks_ipv6_traffic {
        return Err(invalid(
            "SocksPort",
            "IPv4 and IPv6 destinations cannot both be disabled (use OnionTrafficOnly instead)",
        ));
    }
    let mut socks = format!("127.0.0.1:{}", n.socks_port);
    for (on, flag) in [
        (n.socks_isolate_dest_addr, "IsolateDestAddr"),
        (n.socks_isolate_dest_port, "IsolateDestPort"),
        (!n.socks_isolate_socks_auth, "NoIsolateSOCKSAuth"),
        (n.socks_keepalive_isolate_socks_auth, "KeepAliveIsolateSOCKSAuth"),
        (!n.socks_isolate_client_addr, "NoIsolateClientAddr"),
        (n.socks_isolate_client_protocol, "IsolateClientProtocol"),
        // OnionTrafficOnly already implies NoDNSRequest/NoIPv4Traffic/NoIPv6Traffic.
        (onion_only, "OnionTrafficOnly"),
        (n.socks_onion_mode == SocksOnionMode::Block, "NoOnionTraffic"),
        (!onion_only && n.socks_no_dns_request, "NoDNSRequest"),
        (!onion_only && !n.socks_ipv4_traffic, "NoIPv4Traffic"),
        (!onion_only && n.socks_ipv6_traffic, "IPv6Traffic"),
        (!onion_only && n.socks_prefer_ipv6, "PreferIPv6"),
        (n.socks_no_prefer_ipv6_automap, "NoPreferIPv6Automap"),
        (n.socks_prefer_socks_no_auth, "PreferSOCKSNoAuth"),
        (n.socks_extended_errors, "ExtendedErrors"),
    ] {
        if on {
            socks.push(' ');
            socks.push_str(flag);
        }
    }
    b.push_raw("SocksPort", &socks)?;
    if cfg.network.safe_socks {
        b.push_bool("SafeSocks", true);
    }
    if cfg.network.test_socks {
        b.push_bool("TestSocks", true);
    }
    if !cfg.network.warn_plaintext_ports.trim().is_empty() {
        let v = check_port_list("WarnPlaintextPorts", &cfg.network.warn_plaintext_ports)?;
        b.push_raw("WarnPlaintextPorts", &v)?;
    }
    if !cfg.network.reject_plaintext_ports.trim().is_empty() {
        let v = check_port_list("RejectPlaintextPorts", &cfg.network.reject_plaintext_ports)?;
        b.push_raw("RejectPlaintextPorts", &v)?;
    }
    if !cfg.network.socks_policy.trim().is_empty() {
        let v = check_policy_list("SocksPolicy", &cfg.network.socks_policy)?;
        b.push_raw("SocksPolicy", &v)?;
    }
    if !is_server && cfg.network.client_only {
        b.push_bool("ClientOnly", true);
    }
    if cfg.network.max_client_circuits_pending > 0 {
        b.push_raw(
            "MaxClientCircuitsPending",
            &cfg.network.max_client_circuits_pending.to_string(),
        )?;
    }
    if cfg.network.disable_network {
        b.push_bool("DisableNetwork", true);
    }
    if cfg.network.http_tunnel_port > 0 {
        b.push_raw(
            "HTTPTunnelPort",
            &format!("127.0.0.1:{}", cfg.network.http_tunnel_port),
        )?;
    }
    if cfg.network.dns_port > 0 {
        b.push_raw("DNSPort", &format!("127.0.0.1:{}", cfg.network.dns_port))?;
    }
    if crate::config::TRANS_PORT_SUPPORTED && cfg.network.trans_port > 0 {
        b.push_raw("TransPort", &format!("127.0.0.1:{}", cfg.network.trans_port))?;
    }
    if cfg.network.automap_hosts_on_resolve {
        b.push_bool("AutomapHostsOnResolve", true);
    }
    if cfg.network.hardware_accel {
        b.push_bool("HardwareAccel", true);
    }
    if cfg.network.bandwidth_rate_kb > 0 {
        b.push_raw("BandwidthRate", &format!("{} KB", cfg.network.bandwidth_rate_kb))?;
    }
    if cfg.network.bandwidth_burst_kb > 0 {
        b.push_raw("BandwidthBurst", &format!("{} KB", cfg.network.bandwidth_burst_kb))?;
    }
    // FascistFirewall/FirewallPorts are not written: FirewallPorts is deprecated and
    // both are expressed through ReachableAddresses (settings are migrated in v20).
    b.push_bool("UseEntryGuards", cfg.network.use_entry_guards);
    if cfg.network.num_primary_guards > 0 {
        b.push_raw("NumPrimaryGuards", &cfg.network.num_primary_guards.to_string())?;
    }
    if cfg.network.num_entry_guards > 0 {
        b.push_raw("NumEntryGuards", &cfg.network.num_entry_guards.to_string())?;
    }
    if cfg.network.guard_lifetime_days > 0 {
        b.push_raw(
            "GuardLifetime",
            &format!("{} days", cfg.network.guard_lifetime_days.clamp(30, 1800)),
        )?;
    }
    if cfg.network.paths_needed_to_build_circuits > 0.0 {
        b.push_raw(
            "PathsNeededToBuildCircuits",
            &format!("{:.2}", cfg.network.paths_needed_to_build_circuits.clamp(0.25, 0.95)),
        )?;
    }

    // IPv6 & Dormant client tuning (Tor 0.4.5+)
    b.push_bool("ClientUseIPv4", is_server || cfg.network.client_use_ipv4);
    b.push_bool("ClientUseIPv6", cfg.network.client_use_ipv6);
    b.push_auto_bool("ClientPreferIPv6ORPort", cfg.network.client_prefer_ipv6_orport);
    if let Some(dormant) = cfg.network.dormant_client_timeout {
        // Tor refuses less than 10 minutes.
        b.push_raw("DormantClientTimeout", &format!("{} minutes", dormant.max(10)))?;
    }
    if cfg.network.dormant_canceled_by_startup {
        b.push_bool("DormantCanceledByStartup", true);
    }
    if cfg.network.dormant_on_first_startup {
        b.push_bool("DormantOnFirstStartup", true);
    }
    if tor_ver >= TorVersion::V0_4_6 {
        if !cfg.network.dormant_timeout_enabled {
            b.push_bool("DormantTimeoutEnabled", false);
        }
        if !cfg.network.dormant_timeout_disabled_by_idle_streams {
            b.push_bool("DormantTimeoutDisabledByIdleStreams", false);
        }
    }
    if let Some(ka) = cfg.network.keepalive_period {
        b.push_raw("KeepalivePeriod", &ka.to_string())?;
    }

    // Prometheus MetricsPort (Tor 0.4.5+ / 0.4.9+)
    if let Some(mport) = cfg.network.metrics_port.filter(|_| tor_ver >= TorVersion::V0_4_5) {
        b.push_raw("MetricsPort", &format!("127.0.0.1:{mport}"))?;
        if !cfg.network.metrics_port_policy.trim().is_empty() {
            b.push_raw("MetricsPortPolicy", &cfg.network.metrics_port_policy)?;
        }
    }

    // Routing, Conflux, Padding
    b.push_bool("EnforceDistinctSubnets", cfg.network.enforce_distinct_subnets);
    b.push_bool("StrictNodes", cfg.network.strict_nodes);
    b.push_raw("MaxCircuitDirtiness", &cfg.network.max_circuit_dirtiness.to_string())?;
    b.push_raw("NewCircuitPeriod", &cfg.network.new_circuit_period.to_string())?;
    b.push_raw("SocksTimeout", &cfg.network.socks_timeout.to_string())?;
    b.push_raw("CircuitBuildTimeout", &cfg.network.circuit_build_timeout.to_string())?;
    b.push_bool("LearnCircuitBuildTimeout", cfg.network.learn_circuit_build_timeout);

    if tor_ver >= TorVersion::CONFLUX {
        b.push_auto_bool("ConfluxEnabled", cfg.network.conflux_enabled);
        b.push_raw("ConfluxClientUX", cfg.network.conflux_client_ux.as_torrc_str())?;
    }

    b.push_auto_bool("ConnectionPadding", cfg.network.connection_padding);
    b.push_bool("ReducedConnectionPadding", cfg.network.reduced_connection_padding);
    if tor_ver >= TorVersion::CIRCUIT_PADDING {
        b.push_bool("CircuitPadding", cfg.network.circuit_padding);
        b.push_bool("ReducedCircuitPadding", cfg.network.reduced_circuit_padding);
    }

    if !is_server && !cfg.network.reachable_addresses.trim().is_empty() {
        b.push_raw("ReachableAddresses", &cfg.network.reachable_addresses)?;
    }

    // Upstream Proxy
    if !cfg.network.proxy_address.trim().is_empty() {
        match cfg.network.proxy_type.as_str() {
            "SOCKS4" => b.push_raw("Socks4Proxy", &cfg.network.proxy_address)?,
            "SOCKS5" => {
                b.push_raw("Socks5Proxy", &cfg.network.proxy_address)?;
                if !cfg.network.proxy_username.trim().is_empty() {
                    b.push_raw("Socks5ProxyUsername", &cfg.network.proxy_username)?;
                }
                if !cfg.network.proxy_password.is_empty() {
                    b.push_raw("Socks5ProxyPassword", &cfg.network.proxy_password)?;
                }
            }
            "HTTPS" => {
                b.push_raw("HTTPSProxy", &cfg.network.proxy_address)?;
                if !cfg.network.proxy_username.trim().is_empty() {
                    let auth = format!(
                        "{}:{}",
                        cfg.network.proxy_username.trim(),
                        cfg.network.proxy_password.as_str()
                    );
                    b.push_raw("HTTPSProxyAuthenticator", &auth)?;
                }
            }
            _ => {}
        }
    }

    // FallbackDirs
    if cfg.network.use_fallback_dirs {
        let candidates: Vec<&str> = match cfg.network.fallback_dirs_source {
            FallbackDirSource::BuiltIn => crate::fallback_dirs::snapshot().lines.iter().map(String::as_str).collect(),
            FallbackDirSource::Custom => cfg.network.fallback_dirs.iter().map(String::as_str).collect(),
        };
        for fb in candidates {
            let trimmed = fb.trim();
            if trimmed.is_empty() || is_fallback_dir_excluded(trimmed, cfg) {
                continue;
            }
            b.push_raw("FallbackDir", trimmed)?;
        }
    } else {
        // Without this tor uses the list it is built with.
        b.push_bool("UseDefaultFallbackDirs", false);
    }

    // Bridges & Pluggable Transports
    if effective_use_bridges {
        b.push_bool("UseBridges", true);
        // The app passes the bridges it picked (starred ones first, then within the
        // limit); this limit only applies when the list is used as is.
        let pinned = cfg.network.bridges.iter().filter(|l| crate::bridges::is_pinned(l, &cfg.network.pinned_bridges)).count();
        let max_br = if cfg.network.use_bridges_limit && cfg.network.bridges_limit_max > 0 {
            (cfg.network.bridges_limit_max as usize).max(pinned)
        } else {
            usize::MAX
        };
        for br in cfg.network.bridges.iter().take(max_br) {
            b.push_raw("Bridge", br)?;
        }
        for pt in &cfg.transports.entries {
            let active = pt.state_mode == "enabled" || (pt.state_mode == "auto" && pt.enabled);
            let is_client = pt.role == "client" || pt.role == "both" || pt.role.is_empty();
            if active && is_client && !pt.protocols.trim().is_empty() && !pt.executable.trim().is_empty() {
                let exe_path = transport_exec_path("ClientTransportPlugin", pt_dir, &pt.executable)?;
                let mut line = format!("{} exec {}", pt.protocols, exe_path);
                if pt.use_args && !pt.args.trim().is_empty() {
                    line.push(' ');
                    line.push_str(pt.args.trim());
                }
                b.push_raw("ClientTransportPlugin", &line)?;
            }
        }
    }

    // Node lists ({cc}, $fingerprint, IP/CIDR, nickname) are the only node selection.
    {
        let fmt_list = |items: &[String]| -> String {
            items
                .iter()
                .map(|s| crate::parsers::normalize_tor_node_entry(s))
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(",")
        };
        if cfg.lists.use_entry_nodes && !effective_use_bridges {
            let v = fmt_list(&cfg.lists.entry_nodes);
            if !v.is_empty() {
                b.push_raw("EntryNodes", &v)?;
            }
        }
        if cfg.lists.use_middle_nodes {
            let v = fmt_list(&cfg.lists.middle_nodes);
            if !v.is_empty() {
                b.push_raw("MiddleNodes", &v)?;
            }
        }
        if cfg.lists.use_exit_nodes {
            let v = fmt_list(&cfg.lists.exit_nodes);
            if !v.is_empty() {
                b.push_raw("ExitNodes", &v)?;
            }
        }
    }

    if cfg.lists.use_exclude_nodes && !cfg.lists.exclude_nodes.is_empty() {
        let s = cfg
            .lists
            .exclude_nodes
            .iter()
            .map(|x| crate::parsers::normalize_tor_node_entry(x))
            .filter(|x| !x.is_empty())
            .collect::<Vec<_>>()
            .join(",");
        if !s.is_empty() {
            b.push_raw("ExcludeNodes", &s)?;
        }
    }

    if cfg.lists.use_exclude_exit_nodes {
        let s = node_list(&cfg.lists.exclude_exit_nodes);
        if !s.is_empty() {
            b.push_raw("ExcludeExitNodes", &s)?;
        }
    }
    if cfg.lists.geoip_exclude_unknown != AutoBool::Auto {
        b.push_auto_bool("GeoIPExcludeUnknown", cfg.lists.geoip_exclude_unknown);
    }
    if cfg.lists.use_map_address {
        for m in &cfg.lists.map_address {
            let v = check_map_address(m)?;
            b.push_raw("MapAddress", &v)?;
        }
    }
    if !cfg.lists.long_lived_ports.trim().is_empty() {
        let v = check_port_list("LongLivedPorts", &cfg.lists.long_lived_ports)?;
        b.push_raw("LongLivedPorts", &v)?;
    }

    if tor_ver >= TorVersion::VANGUARDS_LITE && cfg.lists.vanguards_lite_enabled {
        b.push_bool("VanguardsLiteEnabled", true);
        if !cfg.lists.hs_layer2_nodes.is_empty() {
            let s = cfg
                .lists
                .hs_layer2_nodes
                .iter()
                .map(|x| crate::parsers::normalize_tor_node_entry(x))
                .filter(|x| !x.is_empty())
                .collect::<Vec<_>>()
                .join(",");
            b.push_raw("HSLayer2Nodes", &s)?;
        }
        if !cfg.lists.hs_layer3_nodes.is_empty() {
            let s = cfg
                .lists
                .hs_layer3_nodes
                .iter()
                .map(|x| crate::parsers::normalize_tor_node_entry(x))
                .filter(|x| !x.is_empty())
                .collect::<Vec<_>>()
                .join(",");
            b.push_raw("HSLayer3Nodes", &s)?;
        }
    }

    if cfg.lists.use_track_host_exits && !cfg.lists.track_host_exits.is_empty() {
        b.push_raw("TrackHostExits", &cfg.lists.track_host_exits.join(","))?;
        if cfg.lists.track_host_exits_expire > 0 {
            b.push_raw(
                "TrackHostExitsExpire",
                &cfg.lists.track_host_exits_expire.to_string(),
            )?;
        }
    }

    // Server / Relay / Bridge Mode + Tor 0.4.9+ DoS Defenses
    if cfg.server.mode != ServerMode::None {
        if !cfg.server.nickname.is_empty() {
            b.push_raw("Nickname", &cfg.server.nickname)?;
        }
        if !cfg.server.contact_info.is_empty() {
            b.push_raw("ContactInfo", &cfg.server.contact_info)?;
        }
        if !cfg.server.address.is_empty() {
            b.push_raw("Address", &cfg.server.address)?;
        }
        if cfg.server.listen_ipv6 {
            b.push_raw("ORPort", &cfg.server.or_port.to_string())?;
            b.push_raw("ORPort", &format!("[::]:{}", cfg.server.or_port))?;
        } else {
            // A bare port makes tor >= 0.4.5 also bind and auto-discover IPv6.
            b.push_raw("ORPort", &format!("{} IPv4Only", cfg.server.or_port))?;
        }
        if cfg.server.mode != ServerMode::Bridge && !cfg.server.dir_cache {
            b.push_bool("DirCache", false);
        }
        if cfg.server.max_mem_in_queues_mb > 0 {
            b.push_raw("MaxMemInQueues", &format!("{} MB", cfg.server.max_mem_in_queues_mb))?;
        }
        let mut global_pt_options_emitted = false;
        if cfg.server.mode == ServerMode::Bridge
            && cfg.server.bridge_transport != "none"
            && !cfg.server.bridge_transport.is_empty()
        {
            if let Some(v) = server_transport_options_value(
                &cfg.server.bridge_transport,
                &cfg.server.server_transport_options,
            ) {
                b.push_raw("ServerTransportOptions", &v)?;
                global_pt_options_emitted = true;
            }
        }
        if cfg.server.relay_bandwidth_rate_kb > 0 {
            b.push_raw(
                "RelayBandwidthRate",
                &format!("{} KB", cfg.server.relay_bandwidth_rate_kb),
            )?;
        }
        if cfg.server.relay_bandwidth_burst_kb > 0 {
            b.push_raw(
                "RelayBandwidthBurst",
                &format!("{} KB", cfg.server.relay_bandwidth_burst_kb),
            )?;
        }
        if cfg.server.max_advertised_bandwidth_kb > 0 {
            b.push_raw(
                "MaxAdvertisedBandwidth",
                &format!("{} KB", cfg.server.max_advertised_bandwidth_kb),
            )?;
        }
        if cfg.server.mode != ServerMode::Bridge && !cfg.server.my_family.is_empty() {
            b.push_raw("MyFamily", &cfg.server.my_family)?;
        }
        b.push_bool("PublishServerDescriptor", cfg.server.publish_server_descriptor);
        b.push_bool("HiddenServiceStatistics", cfg.server.hs_dir_stats);
        b.push_bool("DirReqStatistics", cfg.server.dir_req_stats);
        if cfg.server.assume_reachable {
            b.push_bool("AssumeReachable", true);
        }
        if cfg.server.num_cpus > 0 {
            b.push_raw("NumCPUs", &cfg.server.num_cpus.to_string())?;
        }

        // Accounting / hibernation
        if cfg.server.accounting_max_gb > 0 {
            b.push_raw("AccountingMax", &format!("{} GBytes", cfg.server.accounting_max_gb))?;
            b.push_raw("AccountingRule", cfg.server.accounting_rule.as_torrc_str())?;
            if !cfg.server.accounting_start.trim().is_empty() {
                let v = check_accounting_start(&cfg.server.accounting_start)?;
                b.push_raw("AccountingStart", &v)?;
            }
        }
        if cfg.server.mode != ServerMode::Bridge
            && tor_ver >= TorVersion::HAPPY_FAMILIES
            && !cfg.server.family_id.trim().is_empty()
        {
            let v = check_family_id(cfg.server.family_id.trim())?;
            b.push_raw("FamilyId", &v)?;
        }
        if tor_ver >= TorVersion::V0_4_5 {
            if cfg.server.address_disable_ipv6 {
                b.push_bool("AddressDisableIPv6", true);
            }
            if cfg.server.assume_reachable_ipv6 != AutoBool::Auto {
                b.push_auto_bool("AssumeReachableIPv6", cfg.server.assume_reachable_ipv6);
            }
        }
        for (directive, value, gate) in [
            ("OutboundBindAddress", &cfg.server.outbound_bind_address, TorVersion::MIN_SUPPORTED),
            ("OutboundBindAddressOR", &cfg.server.outbound_bind_address_or, TorVersion::MIN_SUPPORTED),
            ("OutboundBindAddressExit", &cfg.server.outbound_bind_address_exit, TorVersion::MIN_SUPPORTED),
            ("OutboundBindAddressPT", &cfg.server.outbound_bind_address_pt, TorVersion::V0_4_5),
        ] {
            if tor_ver >= gate && !value.trim().is_empty() {
                let v = check_ip(directive, value)?;
                b.push_raw(directive, &v)?;
            }
        }
        if let Some(m) = cfg.server.heartbeat_period_min {
            b.push_raw("HeartbeatPeriod", &format!("{m} minutes"))?;
        }
        if cfg.server.offline_master_key {
            b.push_bool("OfflineMasterKey", true);
        }
        if cfg.server.signing_key_lifetime_days > 0 {
            b.push_raw(
                "SigningKeyLifetime",
                &format!("{} days", cfg.server.signing_key_lifetime_days),
            )?;
        }
        if !cfg.server.extra_info_statistics {
            b.push_bool("ExtraInfoStatistics", false);
        }
        // Extra statistics: only emitted when they differ from tor's defaults and apply
        // to the current role.
        let sv = &cfg.server;
        if sv.cell_statistics {
            b.push_bool("CellStatistics", true);
        }
        if sv.conn_direction_statistics {
            b.push_bool("ConnDirectionStatistics", true);
        }
        if sv.entry_statistics && sv.mode != ServerMode::Bridge {
            b.push_bool("EntryStatistics", true);
        }
        if sv.exit_port_statistics && sv.mode == ServerMode::Exit {
            b.push_bool("ExitPortStatistics", true);
        }
        if !sv.padding_statistics {
            b.push_bool("PaddingStatistics", false);
        }
        if !sv.bridge_record_usage_by_country && sv.mode == ServerMode::Bridge {
            b.push_bool("BridgeRecordUsageByCountry", false);
        }
        if let Some(secs) = sv.shutdown_wait_length_secs {
            b.push_raw("ShutdownWaitLength", &format!("{secs} seconds"))?;
        }
        if let Some(ms) = sv.max_onion_queue_delay_ms {
            b.push_raw("MaxOnionQueueDelay", &format!("{ms} msec"))?;
        }
        // Exit DNS resolver
        if sv.mode == ServerMode::Exit {
            if !sv.server_dns_resolv_conf_file.trim().is_empty() {
                b.push_raw("ServerDNSResolvConfFile", sv.server_dns_resolv_conf_file.trim())?;
            }
            for (on, default, directive) in [
                (sv.server_dns_search_domains, false, "ServerDNSSearchDomains"),
                (sv.server_dns_detect_hijacking, true, "ServerDNSDetectHijacking"),
                (sv.server_dns_allow_non_rfc953_hostnames, false, "ServerDNSAllowNonRFC953Hostnames"),
                (sv.server_dns_allow_broken_config, true, "ServerDNSAllowBrokenConfig"),
                (sv.server_dns_randomize_case, true, "ServerDNSRandomizeCase"),
            ] {
                if on != default {
                    b.push_bool(directive, on);
                }
            }
            if !sv.server_dns_test_addresses.trim().is_empty() {
                let v = check_hostname_list("ServerDNSTestAddresses", &sv.server_dns_test_addresses)?;
                b.push_raw("ServerDNSTestAddresses", &v)?;
            }
        }
        if tor_ver >= TorVersion::V0_4_6 && !cfg.server.overload_statistics {
            b.push_bool("OverloadStatistics", false);
        }

        match cfg.server.mode {
            ServerMode::Relay => {
                b.push_bool("ExitRelay", false);
            }
            ServerMode::Exit => {
                b.push_bool("ExitRelay", true);
                b.push_bool("IPv6Exit", cfg.server.listen_ipv6 && cfg.server.ipv6_exit);
                if !cfg.server.exit_policy_reject_private {
                    b.push_bool("ExitPolicyRejectPrivate", false);
                }
                if cfg.server.exit_policy_reject_local_interfaces {
                    b.push_bool("ExitPolicyRejectLocalInterfaces", true);
                }
                if cfg.server.reevaluate_exit_policy && tor_ver >= TorVersion::HAPPY_FAMILIES {
                    b.push_bool("ReevaluateExitPolicy", true);
                }
                match cfg.server.exit_policy_mode {
                    ExitPolicyMode::Default => {}
                    ExitPolicyMode::Reduced => {
                        b.push_bool("ReducedExitPolicy", true);
                    }
                    ExitPolicyMode::Custom => {
                        if !cfg.server.custom_exit_policy.trim().is_empty() {
                            b.push_raw("ExitPolicy", cfg.server.custom_exit_policy.trim())?;
                        }
                    }
                }
            }
            ServerMode::Bridge => {
                b.push_bool("BridgeRelay", true);
                let dist = if cfg.server.bridge_distribution == "settings"
                    && tor_ver < TorVersion::BRIDGE_DIST_SETTINGS
                {
                    "moat"
                } else {
                    cfg.server.bridge_distribution.as_str()
                };
                b.push_raw("BridgeDistribution", dist)?;
                if cfg.server.bridge_transport != "none"
                    && !cfg.server.bridge_transport.is_empty()
                    && cfg.server.transport_port > 0
                {
                    b.push_raw(
                        "ServerTransportListenAddr",
                        &format!("{} 0.0.0.0:{}", cfg.server.bridge_transport, cfg.server.transport_port),
                    )?;
                }
                let mut server_pt_emitted = false;
                for pt in &cfg.transports.entries {
                    let matches_bridge_pt = cfg.server.bridge_transport != "none"
                        && pt.protocols.split(',').any(|p| p.trim() == cfg.server.bridge_transport);
                    // "auto" only launches the server side for the transport selected for
                    // this bridge; a client-enabled entry must not open extra listeners.
                    let active = pt.state_mode == "enabled"
                        || (pt.state_mode == "auto" && matches_bridge_pt);
                    let is_server = pt.role == "server" || pt.role == "both";
                    if active && is_server && !pt.protocols.trim().is_empty() && !pt.executable.trim().is_empty() {
                        let exe_path = transport_exec_path("ServerTransportPlugin", pt_dir, &pt.executable)?;
                        let mut line = format!("{} exec {}", pt.protocols, exe_path);
                        if pt.use_args && !pt.args.trim().is_empty() {
                            line.push(' ');
                            line.push_str(pt.args.trim());
                        }
                        b.push_raw("ServerTransportPlugin", &line)?;
                        server_pt_emitted = true;
                        if !global_pt_options_emitted {
                            let pt_name = if matches_bridge_pt {
                                cfg.server.bridge_transport.as_str()
                            } else {
                                pt.protocols.split(',').next().unwrap_or("").trim()
                            };
                            if let Some(v) =
                                server_transport_options_value(pt_name, &pt.server_options)
                            {
                                b.push_raw("ServerTransportOptions", &v)?;
                            }
                        }
                    }
                }
                if server_pt_emitted {
                    // Lets the PT report client addresses/transport to tor (as the original did).
                    b.push_raw("ExtORPort", "auto")?;
                }
            }
            ServerMode::None => {}
        }

        // DoS Defenses
        b.push_auto_bool(
            "DoSCircuitCreationEnabled",
            cfg.server.dos_circuit_creation_enabled,
        );
        b.push_auto_bool("DoSConnectionEnabled", cfg.server.dos_connection_enabled);
        b.push_auto_bool(
            "DoSStreamCreationEnabled",
            cfg.server.dos_stream_creation_enabled,
        );
        let sv = &cfg.server;
        for (directive, value) in [
            ("DoSCircuitCreationRate", sv.dos_circuit_creation_rate),
            ("DoSCircuitCreationBurst", sv.dos_circuit_creation_burst),
            ("DoSCircuitCreationMinConnections", sv.dos_circuit_creation_min_connections),
            ("DoSCircuitCreationDefenseType", sv.dos_circuit_creation_defense_type.map(u32::from)),
            ("DoSConnectionMaxConcurrentCount", sv.dos_connection_max_concurrent_count),
            ("DoSConnectionDefenseType", sv.dos_connection_defense_type.map(u32::from)),
            ("DoSConnectionConnectRate", sv.dos_connection_connect_rate),
            ("DoSConnectionConnectBurst", sv.dos_connection_connect_burst),
            ("DoSStreamCreationRate", sv.dos_stream_creation_rate),
            ("DoSStreamCreationBurst", sv.dos_stream_creation_burst),
            ("DoSStreamCreationDefenseType", sv.dos_stream_creation_defense_type.map(u32::from)),
        ] {
            if let Some(v) = value {
                b.push_raw(directive, &v.to_string())?;
            }
        }
        for (directive, value) in [
            ("DoSCircuitCreationDefenseTimePeriod", sv.dos_circuit_creation_defense_time_period_secs),
            ("DoSConnectionConnectDefenseTimePeriod", sv.dos_connection_connect_defense_time_period_secs),
        ] {
            if let Some(v) = value {
                b.push_raw(directive, &format!("{v} seconds"))?;
            }
        }
        if sv.dos_refuse_single_hop_client_rendezvous != AutoBool::Auto {
            b.push_auto_bool(
                "DoSRefuseSingleHopClientRendezvous",
                sv.dos_refuse_single_hop_client_rendezvous,
            );
        }
        if tor_ver >= TorVersion::DOS_BEGIN_DIR {
            b.push_bool("DoSBeginDirRateEnabled", cfg.server.dos_begin_dir_rate_enabled);
            b.push_raw("DoSBeginDirRate", &cfg.server.dos_begin_dir_rate.to_string())?;
            b.push_raw("DoSBeginDirBurst", &cfg.server.dos_begin_dir_burst.to_string())?;
            b.push_raw(
                "DoSBeginDirDefenseType",
                &(cfg.server.dos_begin_dir_defense_type as u8).to_string(),
            )?;
        }
    }

    // Hidden Services (v3 + Tor 0.4.8+ PoW Defenses)
    for hs in &cfg.hidden_services.services {
        if !hs.enabled {
            continue;
        }
        let hs_dir = hs.resolved_dir(data_dir);
        b.push_raw("HiddenServiceDir", &hs_dir.to_string_lossy())?;
        b.push_raw("HiddenServiceVersion", "3")?;
        for port in &hs.ports {
            b.push_raw("HiddenServicePort", port)?;
        }
        b.push_raw(
            "HiddenServiceNumIntroductionPoints",
            &hs.num_intro_points.to_string(),
        )?;
        if hs.max_streams > 0 {
            b.push_raw("HiddenServiceMaxStreams", &hs.max_streams.to_string())?;
        }
        if tor_ver >= TorVersion::HIDDEN_SERVICE_POW && hs.pow_defenses_enabled {
            b.push_bool("HiddenServicePoWDefensesEnabled", true);
            if let Some(rate) = hs.pow_queue_rate {
                b.push_raw("HiddenServicePoWQueueRate", &rate.to_string())?;
            }
            if let Some(burst) = hs.pow_queue_burst {
                b.push_raw("HiddenServicePoWQueueBurst", &burst.to_string())?;
            }
        }
        if hs.enable_intro_dos_defense {
            b.push_bool("HiddenServiceEnableIntroDoSDefense", true);
            if let Some(r) = hs.intro_dos_rate_per_sec {
                b.push_raw("HiddenServiceEnableIntroDoSRatePerSec", &r.to_string())?;
            }
            if let Some(b_val) = hs.intro_dos_burst_per_sec {
                b.push_raw("HiddenServiceEnableIntroDoSBurstPerSec", &b_val.to_string())?;
            }
        }
        if hs.allow_unknown_ports {
            b.push_bool("HiddenServiceAllowUnknownPorts", true);
        }
        if hs.max_streams_close_circuit {
            b.push_bool("HiddenServiceMaxStreamsCloseCircuit", true);
        }
        if !hs.export_circuit_id.trim().is_empty() {
            b.push_raw("HiddenServiceExportCircuitID", hs.export_circuit_id.trim())?;
        }
        if hs.onion_balance_instance {
            b.push_bool("HiddenServiceOnionBalanceInstance", true);
        }
    }
    if !cfg.hidden_services.publish_descriptors && cfg.hidden_services.services.iter().any(|h| h.enabled) {
        b.push_bool("PublishHidServDescriptors", false);
    }

    Ok(b.lines.join("\r\n") + "\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::HiddenServiceEntry;

    #[test]
    fn generates_version_gated_torrc_for_049_17() {
        let mut cfg = AppConfig::default();
        cfg.server.mode = ServerMode::Relay;
        cfg.network.metrics_port = Some(9035);
        cfg.hidden_services.services.push(HiddenServiceEntry {
            pow_defenses_enabled: true,
            pow_queue_rate: Some(250),
            pow_queue_burst: Some(2500),
            ..Default::default()
        });

        let torrc = generate_torrc(
            &cfg,
            TorVersion::new(0, 4, 9, 17),
            Path::new(r"C:\TorData"),
            None,
            None,
            Path::new(r"C:\TorPT"),
        )
        .unwrap();

        assert!(torrc.contains("ConfluxEnabled auto"));
        assert!(torrc.contains("DoSBeginDirRateEnabled 1"));
        assert!(torrc.contains("DoSBeginDirDefenseType 3"));
        assert!(torrc.contains("HiddenServicePoWDefensesEnabled 1"));
        assert!(torrc.contains("HiddenServicePoWQueueRate 250"));
        assert!(torrc.contains("MetricsPort 127.0.0.1:9035"));
    }

    #[test]
    fn s2k_hash_format_is_valid() {
        let h = hash_control_password("secret");
        assert!(h.starts_with("16:"));
        assert_eq!(h.len(), 3 + 16 + 2 + 40);
    }

    #[test]
    fn server_mode_guards_prevent_conflicting_directives() {
        let mut cfg = AppConfig::default();
        cfg.server.mode = ServerMode::Bridge;
        cfg.server.dir_cache = false;
        cfg.server.my_family = "$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string();
        cfg.server.bridge_transport = "none".to_string();
        cfg.server.server_transport_options = "obfs4 iat-mode=0".to_string();
        let bridge_torrc = generate_torrc(
            &cfg,
            TorVersion::new(0, 4, 9, 17),
            Path::new(r"C:\TorData"),
            None,
            None,
            Path::new(r"C:\TorPT"),
        )
        .unwrap();
        assert!(bridge_torrc.contains("BridgeRelay 1"));
        assert!(!bridge_torrc.contains("MyFamily"));
        assert!(!bridge_torrc.contains("DirCache 0"));
        assert!(!bridge_torrc.contains("ExitRelay"));
        assert!(!bridge_torrc.contains("ServerTransportOptions"));

        cfg.server.mode = ServerMode::Relay;
        cfg.server.bridge_transport = "obfs4".to_string();
        let relay_torrc = generate_torrc(
            &cfg,
            TorVersion::new(0, 4, 9, 17),
            Path::new(r"C:\TorData"),
            None,
            None,
            Path::new(r"C:\TorPT"),
        )
        .unwrap();
        assert!(relay_torrc.contains("ExitRelay 0"));
        assert!(relay_torrc.contains("MyFamily"));
        assert!(!relay_torrc.contains("BridgeRelay"));
        assert!(!relay_torrc.contains("ServerTransportOptions"));

        // ExitPolicyMode 3-way behavior
        cfg.server.mode = ServerMode::Exit;
        cfg.server.exit_policy_mode = ExitPolicyMode::Default;
        cfg.server.custom_exit_policy = "accept *:80,reject *:*".to_string();
        let exit_def = generate_torrc(
            &cfg,
            TorVersion::new(0, 4, 9, 17),
            Path::new(r"C:\TorData"),
            None,
            None,
            Path::new(r"C:\TorPT"),
        )
        .unwrap();
        assert!(exit_def.contains("ExitRelay 1"));
        assert!(!exit_def.lines().any(|l| l.starts_with("ReducedExitPolicy ")));
        assert!(!exit_def.lines().any(|l| l.starts_with("ExitPolicy ")));

        cfg.server.exit_policy_mode = ExitPolicyMode::Reduced;
        let exit_red = generate_torrc(
            &cfg,
            TorVersion::new(0, 4, 9, 17),
            Path::new(r"C:\TorData"),
            None,
            None,
            Path::new(r"C:\TorPT"),
        )
        .unwrap();
        assert!(exit_red.lines().any(|l| l == "ReducedExitPolicy 1"));
        assert!(!exit_red.lines().any(|l| l.starts_with("ExitPolicy ")));

        cfg.server.exit_policy_mode = ExitPolicyMode::Custom;
        let exit_cust = generate_torrc(
            &cfg,
            TorVersion::new(0, 4, 9, 17),
            Path::new(r"C:\TorData"),
            None,
            None,
            Path::new(r"C:\TorPT"),
        )
        .unwrap();
        assert!(!exit_cust.lines().any(|l| l.starts_with("ReducedExitPolicy ")));
        assert!(exit_cust.lines().any(|l| l == "ExitPolicy accept *:80,reject *:*"));
    }

    #[test]
    fn list_enable_toggles_suppress_disabled_lists() {
        let mut cfg = AppConfig::default();
        cfg.lists.entry_nodes = vec!["$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string()];
        cfg.lists.middle_nodes = vec!["$BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".to_string()];
        cfg.lists.exit_nodes = vec!["$CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC".to_string()];
        cfg.lists.exclude_nodes = vec!["{CN}".to_string()];
        cfg.lists.track_host_exits = vec!["example.com".to_string()];
        cfg.lists.track_host_exits_expire = 1800;

        cfg.lists.use_exit_nodes = false;
        cfg.lists.use_exclude_nodes = false;
        cfg.lists.use_track_host_exits = false;

        let torrc = generate_torrc(
            &cfg,
            TorVersion::new(0, 4, 9, 17),
            Path::new(r"C:\TorData"),
            None,
            None,
            Path::new(r"C:\TorPT"),
        )
        .unwrap();
        assert!(torrc.contains("EntryNodes"));
        assert!(torrc.contains("MiddleNodes"));
        assert!(!torrc.contains("ExitNodes"));
        assert!(!torrc.contains("ExcludeNodes"));
        assert!(!torrc.contains("TrackHostExits"));
    }

    #[test]
    fn fallback_dirs_builtin_and_custom_work() {
        let mut cfg = AppConfig::default();
        cfg.network.use_fallback_dirs = true;
        cfg.network.fallback_dirs_source = FallbackDirSource::BuiltIn;
        cfg.network.exclude_unsuitable_fallback_dirs = true;
        cfg.lists.use_exclude_nodes = true;
        cfg.lists.exclude_nodes = vec!["$5E31D455EB9E6ED5429EC682156DC38A3EBD0E1E".to_string()];

        let builtin_torrc = generate_torrc(
            &cfg,
            TorVersion::new(0, 4, 9, 17),
            Path::new(r"C:\TorData"),
            None,
            None,
            Path::new(r"C:\TorPT"),
        )
        .unwrap();
        assert!(!builtin_torrc.contains("3.109.114.194 orport=9001"));
        assert!(builtin_torrc.contains("FallbackDir 193.105.134.18 orport=9001"));
        assert_eq!(builtin_torrc.matches("FallbackDir ").count(), 199);
        assert!(!builtin_torrc.contains("UseDefaultFallbackDirs"));

        cfg.network.fallback_dirs_source = FallbackDirSource::Custom;
        cfg.network.fallback_dirs = vec![
            "1.2.3.4 orport=9001 id=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
        ];
        let custom_torrc = generate_torrc(
            &cfg,
            TorVersion::new(0, 4, 9, 17),
            Path::new(r"C:\TorData"),
            None,
            None,
            Path::new(r"C:\TorPT"),
        )
        .unwrap();
        assert!(custom_torrc.contains("FallbackDir 1.2.3.4 orport=9001"));
        assert!(!custom_torrc.contains("193.105.134.18 orport=9001"));

        // Nothing usable in the custom list: tor keeps the ones it is built with.
        for (dirs, excluded) in [(vec![], vec![]), (cfg.network.fallback_dirs.clone(), vec![format!("${}", "A".repeat(40))])] {
            let mut c = cfg.clone();
            c.network.fallback_dirs = dirs;
            c.lists.exclude_nodes = excluded;
            let none = generate_torrc(&c, TorVersion::new(0, 4, 9, 17), Path::new(r"C:\TorData"), None, None, Path::new(r"C:\TorPT")).unwrap();
            assert!(!none.contains("\nFallbackDir ") && !none.contains("UseDefaultFallbackDirs"));
        }

        // Switched off: none at all, not the ones tor is built with.
        cfg.network.use_fallback_dirs = false;
        let off = generate_torrc(&cfg, TorVersion::new(0, 4, 9, 17), Path::new(r"C:\TorData"), None, None, Path::new(r"C:\TorPT")).unwrap();
        assert!(!off.contains("\nFallbackDir ") && off.contains("UseDefaultFallbackDirs 0"));
    }

    #[test]
    fn server_mode_suppresses_incompatible_client_directives() {
        let mut cfg = AppConfig::default();
        cfg.server.mode = ServerMode::Relay;
        cfg.server.or_port = 9001;
        cfg.network.use_bridges = true;
        cfg.network.bridges = vec![
            "obfs4 1.2.3.4:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA cert=abc iat-mode=0"
                .to_string(),
        ];
        cfg.network.reachable_addresses = "*:443".to_string();
        cfg.network.client_use_ipv4 = false;

        let torrc = generate_torrc(
            &cfg,
            TorVersion::new(0, 4, 9, 17),
            Path::new(r"C:\TorData"),
            None,
            None,
            Path::new(r"C:\TorPT"),
        )
        .unwrap();

        assert!(torrc.contains("ORPort 9001"));
        assert!(torrc.contains("ExitRelay 0"));
        assert!(torrc.contains("ClientUseIPv4 1"));
        assert!(!torrc.contains("UseBridges"));
        assert!(!torrc.contains("Bridge "));
        assert!(!torrc.contains("ClientTransportPlugin"));
        assert!(!torrc.contains("FascistFirewall"));
        assert!(!torrc.contains("FirewallPorts"));
        assert!(!torrc.contains("ReachableAddresses"));
    }
}

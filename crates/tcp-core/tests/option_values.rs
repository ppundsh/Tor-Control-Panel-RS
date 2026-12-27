//! Every value offered in a menu has an effect of its own: no two values of one option
//! give the same torrc.

use std::path::Path;

use tcp_core::config::*;
use tcp_core::models::TorVersion;
use tcp_core::torrc::generate_torrc;

const AUTO_BOOL: [AutoBool; 3] = [AutoBool::Auto, AutoBool::Enabled, AutoBool::Disabled];

fn torrc(cfg: &AppConfig) -> String {
    let dir = std::env::temp_dir().join("tcp_option_values");
    generate_torrc(cfg, TorVersion::new(0, 4, 9, 18), &dir, None, None, Path::new("pt")).unwrap()
}

fn all_differ<T: std::fmt::Debug>(name: &str, base: &AppConfig, values: &[T], set: impl Fn(&mut AppConfig, &T)) {
    let mut seen: Vec<(String, String)> = Vec::new();
    for v in values {
        let mut cfg = base.clone();
        set(&mut cfg, v);
        // A stored value also survives the clean-up done when the settings are loaded.
        cfg.sanitize();
        let out = torrc(&cfg);
        if let Some((other, _)) = seen.iter().find(|(_, t)| *t == out) {
            panic!("{name}: {v:?} does the same as {other}");
        }
        seen.push((format!("{v:?}"), out));
    }
}

#[test]
fn client_option_values_all_reach_tor() {
    let base = AppConfig::default();
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    all_differ("log_level", &base, &s(&["err", "warn", "notice", "info", "debug"]), |c, v| c.general.log_level = v.clone());
    all_differ("conflux_enabled", &base, &AUTO_BOOL, |c, v| c.network.conflux_enabled = *v);
    all_differ(
        "conflux_client_ux",
        &base,
        &[ConfluxUx::Throughput, ConfluxUx::Latency, ConfluxUx::ThroughputLowMem, ConfluxUx::LatencyLowMem],
        |c, v| c.network.conflux_client_ux = *v,
    );
    all_differ("connection_padding", &base, &AUTO_BOOL, |c, v| c.network.connection_padding = *v);
    all_differ("client_prefer_ipv6_orport", &base, &AUTO_BOOL, |c, v| c.network.client_prefer_ipv6_orport = *v);
    all_differ(
        "socks_onion_mode",
        &base,
        &[SocksOnionMode::Allow, SocksOnionMode::Block, SocksOnionMode::Only],
        |c, v| c.network.socks_onion_mode = *v,
    );
    all_differ("control_auth_mode", &base, &[ControlAuthMode::Cookie, ControlAuthMode::HashedPassword], |c, v| {
        c.network.control_password = "test".to_string().into();
        c.network.control_auth_mode = *v;
    });
    all_differ("proxy_type", &base, &s(&["None", "SOCKS4", "SOCKS5", "HTTPS"]), |c, v| {
        c.network.proxy_address = "127.0.0.1:1".into();
        c.network.proxy_type = v.clone();
    });
    all_differ("fallback_dirs_source", &base, &[FallbackDirSource::BuiltIn, FallbackDirSource::Custom], |c, v| {
        c.network.use_fallback_dirs = true;
        c.network.fallback_dirs_source = *v;
    });
}

#[test]
fn server_option_values_all_reach_tor() {
    let mut base = AppConfig::default();
    base.server.contact_info = "nobody".into();
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let mode = |m: ServerMode| {
        let mut c = base.clone();
        c.server.mode = m;
        c
    };
    all_differ("mode", &base, &[ServerMode::None, ServerMode::Relay, ServerMode::Exit, ServerMode::Bridge], |c, v| c.server.mode = *v);
    all_differ(
        "exit_policy_mode",
        &mode(ServerMode::Exit),
        &[ExitPolicyMode::Default, ExitPolicyMode::Reduced, ExitPolicyMode::Custom],
        |c, v| {
            c.server.custom_exit_policy = "accept *:443".into();
            c.server.exit_policy_mode = *v;
        },
    );
    all_differ(
        "bridge_distribution",
        &mode(ServerMode::Bridge),
        &s(&["any", "https", "email", "settings", "none"]),
        |c, v| c.server.bridge_distribution = v.clone(),
    );
    all_differ("bridge_transport", &mode(ServerMode::Bridge), &s(&["none", "obfs4"]), |c, v| c.server.bridge_transport = v.clone());
    let relay = mode(ServerMode::Relay);
    all_differ(
        "accounting_rule",
        &relay,
        &[AccountingRule::Sum, AccountingRule::Max, AccountingRule::In, AccountingRule::Out],
        |c, v| {
            c.server.accounting_max_gb = 10;
            c.server.accounting_rule = *v;
        },
    );
    all_differ(
        "dos_begin_dir_defense_type",
        &relay,
        &[DosDefenseType::LogOnly, DosDefenseType::RefuseStream, DosDefenseType::CloseCircuit],
        |c, v| c.server.dos_begin_dir_defense_type = *v,
    );
    all_differ("dos_circuit_creation_enabled", &relay, &AUTO_BOOL, |c, v| c.server.dos_circuit_creation_enabled = *v);
    all_differ("dos_connection_enabled", &relay, &AUTO_BOOL, |c, v| c.server.dos_connection_enabled = *v);
    all_differ("dos_stream_creation_enabled", &relay, &AUTO_BOOL, |c, v| c.server.dos_stream_creation_enabled = *v);
    all_differ("dos_refuse_single_hop", &relay, &AUTO_BOOL, |c, v| c.server.dos_refuse_single_hop_client_rendezvous = *v);
    let two = [None, Some(1u8), Some(2)];
    let three = [None, Some(1u8), Some(2), Some(3)];
    all_differ("dos_circuit_creation_defense_type", &relay, &two, |c, v| c.server.dos_circuit_creation_defense_type = *v);
    all_differ("dos_connection_defense_type", &relay, &two, |c, v| c.server.dos_connection_defense_type = *v);
    all_differ("dos_stream_creation_defense_type", &relay, &three, |c, v| c.server.dos_stream_creation_defense_type = *v);
}

/// Tor 0.4.9.1 renamed "moat" to "settings" and no longer knows the old name.
#[test]
fn the_bridge_distribution_uses_the_name_tor_knows() {
    for saved in ["moat", "settings"] {
        let mut c = AppConfig::default();
        c.server.mode = ServerMode::Bridge;
        c.server.bridge_distribution = saved.into();
        c.sanitize();
        assert!(torrc(&c).contains("BridgeDistribution settings"), "{saved}");
        let old = generate_torrc(&c, TorVersion::new(0, 4, 8, 10), &std::env::temp_dir(), None, None, Path::new("pt")).unwrap();
        assert!(old.contains("BridgeDistribution moat"), "{saved}");
    }
}

#[test]
fn transport_role_and_state_values_are_told_apart() {
    let lines = |role: &str, state: &str, enabled: bool| {
        let mut c = AppConfig::default();
        c.network.use_bridges = true;
        c.network.bridges = vec!["192.0.2.1:443".into()];
        c.transports.entries = vec![TransportEntry { role: role.into(), state_mode: state.into(), enabled, ..Default::default() }];
        let client = torrc(&c).contains("ClientTransportPlugin");
        c.network.use_bridges = false;
        c.server.mode = ServerMode::Bridge;
        c.server.bridge_transport = "obfs4".into();
        (client, torrc(&c).contains("ServerTransportPlugin"))
    };
    assert_eq!(lines("client", "enabled", false), (true, false));
    assert_eq!(lines("server", "enabled", false), (false, true));
    assert_eq!(lines("both", "enabled", false), (true, true));
    assert_eq!(lines("both", "disabled", true), (false, false));
    assert_eq!(lines("both", "auto", true), (true, true));
    assert_eq!(lines("both", "auto", false), (false, true), "auto follows the switch / the bridge type");
}

#[test]
fn old_log_files_are_deleted_as_chosen() {
    use std::time::{Duration, SystemTime};
    let dir = std::env::temp_dir().join(format!("tcp_logdel_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // (choice, files left of those 0, 2, 10, 40 and 400 days old)
    for (hours, left) in [(-1i64, 5), (0, 0), (24, 1), (168, 2), (730, 3), (8760, 4)] {
        for days in [0u64, 2, 10, 40, 400] {
            let f = std::fs::File::create(dir.join(format!("{days}.log"))).unwrap();
            f.set_modified(SystemTime::now() - Duration::from_secs(days * 86_400)).unwrap();
        }
        tcp_core::tools::cleanup_old_logs(&dir, hours);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), left, "{hours}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The list of transports is fixed in the interface, so every transport whose bridges
/// are accepted by default must be in it, once.
#[test]
fn the_default_transports_are_the_five_built_in_ones() {
    let names: Vec<String> = AppConfig::default().transports.entries.into_iter().map(|e| e.protocols).collect();
    assert_eq!(names, ["snowflake", "meek_lite", "obfs4", "webtunnel", "conjure"]);
}

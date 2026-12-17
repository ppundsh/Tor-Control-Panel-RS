//! torrc output of the advanced options (stream isolation, guards, dormant mode,
//! node selection, accounting, Happy Families, exit-policy hardening, DoS tuning,
//! onion-service extras) including validation and version gating.
use std::path::Path;
use tcp_core::config::*;
use tcp_core::models::TorVersion;
use tcp_core::torrc::{generate_torrc, TorrcError};

const NEW: TorVersion = TorVersion::new(0, 4, 9, 17);
const OLD: TorVersion = TorVersion::new(0, 4, 4, 9);

type Mutate = fn(&mut AppConfig);

fn gen_v(cfg: &AppConfig, v: TorVersion) -> Result<String, TorrcError> {
    generate_torrc(
        cfg,
        v,
        Path::new("/tor/data"),
        None,
        None,
        Path::new("/tor/pt"),
    )
}

fn lines(t: &str) -> Vec<&str> {
    t.split("\r\n").collect()
}

fn has(t: &str, line: &str) -> bool {
    lines(t).contains(&line)
}

#[test]
fn client_privacy_options() {
    let mut cfg = AppConfig::default();
    let n = &mut cfg.network;
    n.socks_isolate_dest_addr = true;
    n.socks_isolate_dest_port = true;
    n.socks_isolate_socks_auth = false;
    n.socks_keepalive_isolate_socks_auth = true;
    n.safe_socks = true;
    n.test_socks = true;
    n.warn_plaintext_ports = "23, 109,110".into();
    n.reject_plaintext_ports = "6660-6669".into();
    n.socks_policy = "accept 127.0.0.1/8, reject *".into();
    n.max_client_circuits_pending = 64;
    n.num_entry_guards = 2;
    n.guard_lifetime_days = 90;
    n.dormant_on_first_startup = true;
    n.dormant_timeout_enabled = false;
    n.dormant_timeout_disabled_by_idle_streams = false;
    n.disable_network = true;
    let t = gen_v(&cfg, NEW).unwrap();
    for l in [
        "SocksPort 127.0.0.1:9050 IsolateDestAddr IsolateDestPort NoIsolateSOCKSAuth KeepAliveIsolateSOCKSAuth ExtendedErrors",
        "SafeSocks 1",
        "TestSocks 1",
        "WarnPlaintextPorts 23,109,110",
        "RejectPlaintextPorts 6660-6669",
        "SocksPolicy accept 127.0.0.1/8,reject *",
        "ClientOnly 1",
        "MaxClientCircuitsPending 64",
        "NumEntryGuards 2",
        "GuardLifetime 90 days",
        "DormantOnFirstStartup 1",
        "DormantTimeoutEnabled 0",
        "DormantTimeoutDisabledByIdleStreams 0",
        "DisableNetwork 1",
    ] {
        assert!(has(&t, l), "missing `{l}`\n{t}");
    }
}

#[test]
fn defaults_emit_nothing_extra() {
    let t = gen_v(&AppConfig::default(), NEW).unwrap();
    assert!(has(&t, "SocksPort 127.0.0.1:9050 ExtendedErrors"));
    assert!(has(&t, "ClientOnly 1"));
    for k in [
        "SafeSocks",
        "TestSocks",
        "WarnPlaintextPorts",
        "SocksPolicy",
        "MaxClientCircuitsPending",
        "NumEntryGuards",
        "GuardLifetime",
        "Dormant",
        "DisableNetwork",
        "ExcludeExitNodes",
        "GeoIPExcludeUnknown",
        "MapAddress",
        "LongLivedPorts",
        "PublishHidServDescriptors",
    ] {
        assert!(!t.contains(k), "default torrc unexpectedly contains {k}");
    }
}

#[test]
fn invalid_values_are_rejected_not_written() {
    let cases: Vec<(Mutate, &str)> = vec![
        (
            |c| c.network.warn_plaintext_ports = "23,abc".into(),
            "WarnPlaintextPorts",
        ),
        (
            |c| c.network.socks_policy = "allow everything".into(),
            "SocksPolicy",
        ),
        (
            |c| c.lists.long_lived_ports = "70000".into(),
            "LongLivedPorts",
        ),
        (
            |c| c.lists.map_address = vec!["only-one-token".into()],
            "MapAddress",
        ),
        (
            |c| {
                c.server.mode = ServerMode::Relay;
                c.server.accounting_max_gb = 100;
                c.server.accounting_start = "month 31 00:00".into();
            },
            "AccountingStart",
        ),
        (
            |c| {
                c.server.mode = ServerMode::Relay;
                c.server.family_id = "bad id with spaces".into();
            },
            "FamilyId",
        ),
        (
            |c| {
                c.server.mode = ServerMode::Relay;
                c.server.outbound_bind_address = "not-an-ip".into();
            },
            "OutboundBindAddress",
        ),
    ];
    for (set, directive) in cases {
        let mut cfg = AppConfig::default();
        set(&mut cfg);
        match gen_v(&cfg, NEW) {
            Err(TorrcError::InvalidValue { directive: d, .. }) => assert_eq!(d, directive),
            other => panic!("{directive}: expected InvalidValue, got {other:?}"),
        }
    }
}

#[test]
fn node_selection_options() {
    let mut cfg = AppConfig::default();
    cfg.lists.exclude_exit_nodes = vec![
        "{us}".into(),
        "$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
    ];
    cfg.lists.geoip_exclude_unknown = AutoBool::Enabled;
    cfg.lists.map_address = vec![
        "www.example.com   www.example.com.$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.exit".into(),
    ];
    cfg.lists.long_lived_ports = "22,5222".into();
    let t = gen_v(&cfg, NEW).unwrap();
    assert!(has(
        &t,
        "ExcludeExitNodes {us},$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    ));
    assert!(has(&t, "GeoIPExcludeUnknown 1"));
    assert!(has(
        &t,
        "MapAddress www.example.com www.example.com.$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.exit"
    ));
    assert!(has(&t, "LongLivedPorts 22,5222"));

    cfg.lists.use_exclude_exit_nodes = false;
    cfg.lists.use_map_address = false;
    let t = gen_v(&cfg, NEW).unwrap();
    assert!(!t.contains("ExcludeExitNodes") && !t.contains("MapAddress"));
}

#[test]
fn relay_options_and_regressions_from_original() {
    let mut cfg = AppConfig::default();
    cfg.server.mode = ServerMode::Exit;
    cfg.server.or_port = 9001;
    let s = &mut cfg.server;
    s.accounting_max_gb = 500;
    s.accounting_rule = AccountingRule::Max;
    s.accounting_start = "month 3 15:00".into();
    s.family_id = "*".into();
    s.exit_policy_reject_private = false;
    s.exit_policy_reject_local_interfaces = true;
    s.reevaluate_exit_policy = true;
    s.address_disable_ipv6 = true;
    s.assume_reachable_ipv6 = AutoBool::Disabled;
    s.outbound_bind_address = "203.0.113.10".into();
    s.outbound_bind_address_pt = "[2001:db8::1]".into();
    s.heartbeat_period_min = Some(60);
    s.offline_master_key = true;
    s.signing_key_lifetime_days = 60;
    s.extra_info_statistics = false;
    s.overload_statistics = false;
    let t = gen_v(&cfg, NEW).unwrap();
    for l in [
        "ORPort 9001 IPv4Only",
        "AccountingMax 500 GBytes",
        "AccountingRule max",
        "AccountingStart month 3 15:00",
        "FamilyId *",
        "ExitPolicyRejectPrivate 0",
        "ExitPolicyRejectLocalInterfaces 1",
        "ReevaluateExitPolicy 1",
        "AddressDisableIPv6 1",
        "AssumeReachableIPv6 0",
        "OutboundBindAddress 203.0.113.10",
        "OutboundBindAddressPT 2001:db8::1",
        "HeartbeatPeriod 60 minutes",
        "OfflineMasterKey 1",
        "SigningKeyLifetime 60 days",
        "ExtraInfoStatistics 0",
        "OverloadStatistics 0",
    ] {
        assert!(has(&t, l), "missing `{l}`\n{t}");
    }
    assert!(
        !t.contains("ClientOnly"),
        "ClientOnly must not be set on a relay"
    );

    cfg.server.listen_ipv6 = true;
    let t = gen_v(&cfg, NEW).unwrap();
    assert!(has(&t, "ORPort 9001") && has(&t, "ORPort [::]:9001"));
}

#[test]
fn bridge_with_pt_gets_extorport_and_no_family() {
    let mut cfg = AppConfig::default();
    cfg.server.mode = ServerMode::Bridge;
    cfg.server.bridge_transport = "obfs4".into();
    cfg.server.transport_port = 4433;
    cfg.server.family_id = "*".into();
    let t = gen_v(&cfg, NEW).unwrap();
    assert!(has(&t, "ExtORPort auto"));
    assert!(!t.contains("FamilyId"), "bridges do not publish families");

    cfg.server.bridge_transport = "none".into();
    assert!(!gen_v(&cfg, NEW).unwrap().contains("ExtORPort"));
}

#[test]
fn dos_fine_tuning() {
    let mut cfg = AppConfig::default();
    cfg.server.mode = ServerMode::Relay;
    let s = &mut cfg.server;
    s.dos_circuit_creation_rate = Some(5);
    s.dos_circuit_creation_burst = Some(100);
    s.dos_circuit_creation_defense_type = Some(2);
    s.dos_circuit_creation_defense_time_period_secs = Some(1800);
    s.dos_connection_max_concurrent_count = Some(50);
    s.dos_connection_connect_defense_time_period_secs = Some(3600);
    s.dos_stream_creation_defense_type = Some(3);
    s.dos_refuse_single_hop_client_rendezvous = AutoBool::Enabled;
    let t = gen_v(&cfg, NEW).unwrap();
    for l in [
        "DoSCircuitCreationRate 5",
        "DoSCircuitCreationBurst 100",
        "DoSCircuitCreationDefenseType 2",
        "DoSCircuitCreationDefenseTimePeriod 1800 seconds",
        "DoSConnectionMaxConcurrentCount 50",
        "DoSConnectionConnectDefenseTimePeriod 3600 seconds",
        "DoSStreamCreationDefenseType 3",
        "DoSRefuseSingleHopClientRendezvous 1",
    ] {
        assert!(has(&t, l), "missing `{l}`");
    }
    // sanitize() drops out-of-range defense types
    cfg.server.dos_circuit_creation_defense_type = Some(3);
    cfg.sanitize();
    assert_eq!(cfg.server.dos_circuit_creation_defense_type, None);
    assert_eq!(cfg.server.dos_stream_creation_defense_type, Some(3));
}

#[test]
fn onion_service_extras() {
    let mut cfg = AppConfig::default();
    cfg.hidden_services.publish_descriptors = false;
    cfg.hidden_services.services.push(HiddenServiceEntry {
        enabled: true,
        name: "a".into(),
        ports: vec!["80 127.0.0.1:8080".into()],
        num_intro_points: 3,
        onion_balance_instance: true,
        ..Default::default()
    });
    let t = gen_v(&cfg, NEW).unwrap();
    assert!(has(&t, "HiddenServiceOnionBalanceInstance 1"));
    assert!(has(&t, "PublishHidServDescriptors 0"));
}

#[test]
fn version_gating_for_older_tor() {
    let mut cfg = AppConfig::default();
    cfg.network.metrics_port = Some(9035);
    cfg.network.dormant_timeout_enabled = false;
    cfg.server.mode = ServerMode::Exit;
    cfg.server.family_id = "*".into();
    cfg.server.reevaluate_exit_policy = true;
    cfg.server.address_disable_ipv6 = true;
    cfg.server.outbound_bind_address_pt = "192.0.2.1".into();
    cfg.server.overload_statistics = false;
    let t = gen_v(&cfg, OLD).unwrap();
    for k in [
        "MetricsPort",
        "DormantTimeoutEnabled",
        "FamilyId",
        "ReevaluateExitPolicy",
        "AddressDisableIPv6",
        "OutboundBindAddressPT",
        "OverloadStatistics",
    ] {
        assert!(!t.contains(k), "{k} must not be written for tor 0.4.4");
    }
}

#[test]
fn guard_and_heartbeat_bounds_are_clamped() {
    let mut cfg = AppConfig::default();
    cfg.network.guard_lifetime_days = 5;
    cfg.server.heartbeat_period_min = Some(5);
    cfg.sanitize();
    assert_eq!(cfg.network.guard_lifetime_days, 30);
    assert_eq!(cfg.server.heartbeat_period_min, Some(30));
    cfg.server.heartbeat_period_min = Some(0);
    cfg.sanitize();
    assert_eq!(
        cfg.server.heartbeat_period_min,
        Some(0),
        "0 = heartbeat disabled"
    );
}

#[test]
fn extra_socks_flags() {
    let mut cfg = AppConfig::default();
    let n = &mut cfg.network;
    n.socks_isolate_client_addr = false;
    n.socks_isolate_client_protocol = true;
    n.socks_onion_mode = SocksOnionMode::Block;
    n.socks_no_dns_request = true;
    n.socks_ipv6_traffic = true;
    n.socks_prefer_ipv6 = true;
    n.socks_no_prefer_ipv6_automap = true;
    n.socks_prefer_socks_no_auth = true;
    n.socks_extended_errors = true;
    let t = gen_v(&cfg, NEW).unwrap();
    assert!(has(
        &t,
        "SocksPort 127.0.0.1:9050 NoIsolateClientAddr IsolateClientProtocol NoOnionTraffic NoDNSRequest IPv6Traffic PreferIPv6 NoPreferIPv6Automap PreferSOCKSNoAuth ExtendedErrors"
    ), "{t}");
}

#[test]
fn onion_only_supersedes_destination_flags() {
    let mut cfg = AppConfig::default();
    cfg.network.socks_onion_mode = SocksOnionMode::Only;
    cfg.network.socks_no_dns_request = true;
    cfg.network.socks_ipv4_traffic = false;
    cfg.network.socks_ipv6_traffic = true;
    let t = gen_v(&cfg, NEW).unwrap();
    assert!(has(&t, "SocksPort 127.0.0.1:9050 OnionTrafficOnly ExtendedErrors"), "{t}");
}

#[test]
fn no_ip_destinations_without_onion_only_is_rejected() {
    let mut cfg = AppConfig::default();
    cfg.network.socks_ipv4_traffic = false;
    cfg.network.socks_ipv6_traffic = false;
    assert!(matches!(
        gen_v(&cfg, NEW),
        Err(TorrcError::InvalidValue {
            directive: "SocksPort",
            ..
        })
    ));
}

#[test]
fn exit_dns_shutdown_queue_and_statistics() {
    let mut cfg = AppConfig::default();
    cfg.server.mode = ServerMode::Exit;
    let s = &mut cfg.server;
    s.server_dns_resolv_conf_file = r"C:\Tor\resolv.conf".into();
    s.server_dns_detect_hijacking = false;
    s.server_dns_test_addresses = "www.example.com, www.example.org".into();
    s.server_dns_randomize_case = false;
    s.server_dns_search_domains = true;
    s.server_dns_allow_non_rfc953_hostnames = true;
    s.server_dns_allow_broken_config = false;
    s.shutdown_wait_length_secs = Some(5);
    s.max_onion_queue_delay_ms = Some(2000);
    s.cell_statistics = true;
    s.conn_direction_statistics = true;
    s.entry_statistics = true;
    s.exit_port_statistics = true;
    s.padding_statistics = false;
    let t = gen_v(&cfg, NEW).unwrap();
    for l in [
        r"ServerDNSResolvConfFile C:\Tor\resolv.conf",
        "ServerDNSDetectHijacking 0",
        "ServerDNSTestAddresses www.example.com,www.example.org",
        "ServerDNSRandomizeCase 0",
        "ServerDNSSearchDomains 1",
        "ServerDNSAllowNonRFC953Hostnames 1",
        "ServerDNSAllowBrokenConfig 0",
        "ShutdownWaitLength 5 seconds",
        "MaxOnionQueueDelay 2000 msec",
        "CellStatistics 1",
        "ConnDirectionStatistics 1",
        "EntryStatistics 1",
        "ExitPortStatistics 1",
        "PaddingStatistics 0",
    ] {
        assert!(has(&t, l), "missing `{l}`\n{t}");
    }
    // ServerDNS* only apply to exits; ExitPortStatistics only to exits.
    cfg.server.mode = ServerMode::Relay;
    let t = gen_v(&cfg, NEW).unwrap();
    assert!(!t.contains("ServerDNS") && !t.contains("ExitPortStatistics"));
    // bad test hostname
    cfg.server.mode = ServerMode::Exit;
    cfg.server.server_dns_test_addresses = "bad host".into();
    assert!(matches!(
        gen_v(&cfg, NEW),
        Err(TorrcError::InvalidValue {
            directive: "ServerDNSTestAddresses",
            ..
        })
    ));
}

#[test]
fn bridge_usage_statistics_only_for_bridges() {
    let mut cfg = AppConfig::default();
    cfg.server.mode = ServerMode::Bridge;
    cfg.server.bridge_record_usage_by_country = false;
    cfg.server.entry_statistics = true;
    let t = gen_v(&cfg, NEW).unwrap();
    assert!(has(&t, "BridgeRecordUsageByCountry 0"));
    assert!(!t.contains("EntryStatistics"));
}

#[test]
fn deprecated_options_are_never_written() {
    let cfg = AppConfig::default();
    let t = gen_v(&cfg, NEW).unwrap();
    for k in [
        "FascistFirewall",
        "FirewallPorts",
        "HTTPProxy ",
        "HTTPProxyAuthenticator",
        "ReachableDirAddresses",
        "ClientPreferIPv6DirPort",
        "ClientAutoIPv6ORPort",
        "DoSBeginDirLimitEnabled",
        "obfs2",
        "obfs3",
        "scramblesuit",
    ] {
        assert!(!t.contains(k), "deprecated `{k}` written");
    }
    let defaults = AppConfig::default();
    for pt in &defaults.transports.entries {
        for p in pt.protocols.split(',') {
            assert!(
                !["obfs2", "obfs3", "scramblesuit"].contains(&p),
                "default PT list contains retired {p}"
            );
        }
    }
}


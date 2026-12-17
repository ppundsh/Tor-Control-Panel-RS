//! Node lists are the single source of truth (v21) and recommendation updates only
//! replace the recommender's own entries.

use tcp_core::config::{ListsConfig, NodeRole};

fn fp(c: char) -> String {
    format!("${}", c.to_string().repeat(40))
}

#[test]
fn recommendation_keeps_manual_entries() {
    let mut l = ListsConfig {
        exit_nodes: vec!["{ch}".into(), fp('A')],
        ..Default::default()
    };
    let s = l.apply_recommendation(NodeRole::Exit, &[fp('B'), fp('C')]);
    assert_eq!(s.added, 2);
    assert_eq!(l.exit_nodes, vec!["{ch}".to_string(), fp('A'), fp('B'), fp('C')]);

    // Next update replaces only B/C.
    let s = l.apply_recommendation(NodeRole::Exit, &[fp('C'), fp('D')]);
    assert_eq!((s.added, s.removed), (1, 1));
    assert_eq!(l.exit_nodes, vec!["{ch}".to_string(), fp('A'), fp('C'), fp('D')]);
}

#[test]
fn pick_that_is_already_manual_stays_manual() {
    let mut l = ListsConfig {
        middle_nodes: vec![fp('A')],
        ..Default::default()
    };
    l.apply_recommendation(NodeRole::Middle, &[fp('A'), fp('B')]);
    l.apply_recommendation(NodeRole::Middle, &[]);
    assert_eq!(l.middle_nodes, vec![fp('A')]);
}

#[test]
fn manually_removed_recommendation_is_not_added_back() {
    let mut l = ListsConfig::default();
    l.apply_recommendation(NodeRole::Entry, &[fp('A'), fp('B')]);
    l.entry_nodes.retain(|e| *e != fp('A'));
    let s = l.apply_recommendation(NodeRole::Entry, &[fp('A'), fp('B'), fp('C')]);
    assert_eq!(s.newly_dismissed, 1);
    assert_eq!(l.entry_nodes, vec![fp('B'), fp('C')]);

    l.reset_dismissed_recommendations();
    l.apply_recommendation(NodeRole::Entry, &[fp('A')]);
    assert_eq!(l.entry_nodes, vec![fp('A')]);
}

#[test]
fn clear_role_does_not_dismiss() {
    let mut l = ListsConfig::default();
    l.apply_recommendation(NodeRole::Exit, &[fp('A')]);
    l.clear_role(NodeRole::Exit);
    l.apply_recommendation(NodeRole::Exit, &[fp('A')]);
    assert_eq!(l.exit_nodes, vec![fp('A')]);
    assert!(l.recommend.dismissed.is_empty());
}

#[test]
fn countries_in_reads_cc_entries_only() {
    let v = vec!["{DE}".into(), fp('A'), " {ch} ".into(), "{x}".into(), "10.0.0.0/8".into()];
    assert_eq!(ListsConfig::countries_in(&v), vec!["de".to_string(), "ch".to_string()]);
}


#[test]
fn tor_project_links_map_to_official_onions() {
    use tcp_core::metrics::tor_project_onion_url;
    assert_eq!(
        tor_project_onion_url("https://metrics.torproject.org/rs.html#search/x").as_deref(),
        Some("http://hctxrvjzfpvmzh2jllqhgvvkoepxb4kfzdjm6h7egcwlumggtktiftid.onion/rs.html#search/x")
    );
    assert_eq!(
        tor_project_onion_url("https://dist.torproject.org").as_deref(),
        Some("http://scpalcwstkydpa3y7dbpkjs2dtr7zvtvdbyj3dqwkucfrwyixcl5ptqd.onion/")
    );
    // No onion service: unchanged / None.
    assert_eq!(
        tor_project_onion_url("https://bridges.torproject.org/bridges?transport=obfs4&ipv6=yes").as_deref(),
        Some("http://yq5jjvr7drkjrelzhut7kgclfuro65jjlivyzfmxiq2kyv5lickrl4qd.onion/bridges?transport=obfs4&ipv6=yes")
    );
    assert_eq!(
        tor_project_onion_url(&tcp_core::metrics::exonerator_url("1.2.3.4", Some("2026-12-02"))).as_deref(),
        Some("http://hctxrvjzfpvmzh2jllqhgvvkoepxb4kfzdjm6h7egcwlumggtktiftid.onion/exonerator.html?ip=1.2.3.4&timestamp=2026-12-02")
    );
    assert!(tor_project_onion_url("https://onionoo.torproject.org/details").is_none());
    assert!(tor_project_onion_url("https://t.me/GetBridgesBot").is_none());
    assert!(tor_project_onion_url("https://evil.torproject.org.example.com/").is_none());
}

/// Settings written by earlier versions still load: keys that no longer exist are
/// ignored and the rest is kept.
#[test]
fn settings_with_removed_keys_still_load() {
    let old = r#"
[general]
custom_tor_path = "C:\\tor\\tor.exe"
check_ip_proxy_type = "Auto"
load_cached_routers_on_startup = true
disable_selection_unsuitable_as_bridge = true
max_log_lines = 1234

[lists]
vanguard_layer_mode = "Auto"

[scanner]
auto_select_no_dir_limit = true
"#;
    let cfg: tcp_core::config::AppConfig = toml::from_str(old).expect("old settings load");
    assert_eq!(cfg.general.max_log_lines, 1234);
}

/// Links opened in Tor Browser always use the official .onion address; the separate
/// switch only matters for the default browser.
#[test]
fn tor_browser_links_always_use_onion() {
    let mut g = tcp_core::config::GeneralConfig::default();
    assert!(!g.links_use_onion());
    g.open_links_in_tor_browser = true;
    assert!(g.links_use_onion());
    g.open_links_in_tor_browser = false;
    g.use_onion_links = true;
    assert!(g.links_use_onion());
}

//! Every connection the program makes itself (besides tor's own traffic and the local
//! control port): which are switched on to happen automatically, and which are made
//! only when the user asks. The GUI's outbound center lists them from here.

use crate::config::{AppConfig, FallbackDirSource, MoatRouteMode, OnionooRoute, ServerMode};

/// How a connection leaves this computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// Through this panel's tor (SOCKS).
    Tor,
    /// Straight from this computer: the destination sees its address.
    Direct,
    /// Through the meek transport (domain fronting), before tor is connected.
    Meek,
    /// Through tor when it is connected, otherwise meek.
    TorOrMeek,
    /// Only the local network (the router).
    Lan,
}

/// One outbound feature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Feature {
    // ---- automatic, each behind a switch
    /// Tor version check when the program starts.
    TorVersionAtStart,
    /// Tor version check once connected.
    TorVersionAfterConnect,
    /// Daily program update check.
    AppUpdateDaily,
    /// Onionoo relay details (lookups and scheduled updates).
    NodeDetails,
    /// Scheduled update of the built-in bridges from Moat.
    BuiltinBridgesAuto,
    /// Scheduled update of the built-in fallback directories.
    FallbackDirsAuto,
    /// Asks Moat for bridges when tor cannot connect.
    ConnectAssist,
    /// Downloads site icons of the address book.
    SiteIconsAuto,
    /// Scans new relays (reachability and latency).
    RelayScanAuto,
    /// Port forwarding on the router (UPnP).
    Upnp,
    // ---- only when the user asks
    TorVersionManual,
    AppUpdateManual,
    /// Moat: built-in bridges, recommended settings, bridge map.
    MoatManual,
    /// The official list of fallback directories.
    FallbackDirsManual,
    /// Address book: icons, site status, official .onion detection.
    AddressBookTools,
    /// Server self-check: directory authorities and the public address.
    ServerCheck,
    RelayScanManual,
    /// Diagnostics wizard: time to the first byte of the Tor Project's .onion site.
    Diagnostics,
}

/// A feature and how it connects with the current settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub feature: Feature,
    pub route: Route,
}

fn moat_route(cfg: &AppConfig) -> Route {
    match cfg.network.moat_route {
        MoatRouteMode::Auto => Route::TorOrMeek,
        MoatRouteMode::ViaTor => Route::Tor,
        MoatRouteMode::Meek => Route::Meek,
        MoatRouteMode::Direct => Route::Direct,
    }
}

/// The scanner may run now (it is held back while bridges are in use unless allowed).
fn scan_allowed(cfg: &AppConfig) -> bool {
    !cfg.network.use_bridges || cfg.scanner.allow_scan_with_bridges
}

/// The built-in fallback directories are in use and updated by themselves.
pub fn fallback_update_on(cfg: &AppConfig) -> bool {
    let n = &cfg.network;
    n.fallback_auto_update && n.use_fallback_dirs && n.fallback_dirs_source == FallbackDirSource::BuiltIn
}

/// Features switched on to connect without being asked, in display order.
pub fn automatic(cfg: &AppConfig) -> Vec<Entry> {
    let g = &cfg.general;
    let s = &cfg.scanner;
    let onionoo = if g.onionoo_route == OnionooRoute::Direct { Route::Direct } else { Route::Tor };
    [
        (g.check_tor_updates_on_start, Feature::TorVersionAtStart, Route::Direct),
        (g.check_tor_updates_on_connect, Feature::TorVersionAfterConnect, Route::Tor),
        (g.app_update.daily, Feature::AppUpdateDaily, Route::Tor),
        (g.enable_onionoo_api, Feature::NodeDetails, onionoo),
        (cfg.network.moat_auto_update, Feature::BuiltinBridgesAuto, Route::Tor),
        (fallback_update_on(cfg), Feature::FallbackDirsAuto, Route::Tor),
        (cfg.network.connect_assist && cfg.server.mode == ServerMode::None, Feature::ConnectAssist, Route::Meek),
        (cfg.bookmark_icons_auto, Feature::SiteIconsAuto, Route::Tor),
        (s.auto_scan_new_nodes && (s.enable_detect_alive || s.enable_ping_measure) && scan_allowed(cfg), Feature::RelayScanAuto, Route::Direct),
        (cfg.server.enable_upnp && cfg.server.mode != ServerMode::None, Feature::Upnp, Route::Lan),
    ]
    .into_iter()
    .filter(|(on, _, _)| *on)
    .map(|(_, feature, route)| Entry { feature, route })
    .collect()
}

/// Features that connect only when the user starts them, in display order.
pub fn on_request(cfg: &AppConfig) -> Vec<Entry> {
    let version = if cfg.general.route_queries_via_tor { Route::Tor } else { Route::Direct };
    let mut out = vec![
        Entry { feature: Feature::TorVersionManual, route: version },
        Entry { feature: Feature::AppUpdateManual, route: Route::Tor },
        Entry { feature: Feature::MoatManual, route: moat_route(cfg) },
        Entry { feature: Feature::FallbackDirsManual, route: Route::Tor },
        Entry { feature: Feature::AddressBookTools, route: Route::Tor },
        Entry { feature: Feature::ServerCheck, route: Route::Direct },
    ];
    if (cfg.scanner.enable_detect_alive || cfg.scanner.enable_ping_measure) && scan_allowed(cfg) {
        out.push(Entry { feature: Feature::RelayScanManual, route: Route::Direct });
    }
    out.push(Entry { feature: Feature::Diagnostics, route: Route::Tor });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn features(v: &[Entry]) -> Vec<Feature> {
        v.iter().map(|e| e.feature).collect()
    }

    #[test]
    fn defaults() {
        let cfg = AppConfig::default();
        assert_eq!(
            features(&automatic(&cfg)),
            [
                Feature::TorVersionAfterConnect,
                Feature::NodeDetails,
                Feature::BuiltinBridgesAuto,
                Feature::FallbackDirsAuto,
                Feature::ConnectAssist
            ]
        );
        assert!(automatic(&cfg).iter().all(|e| e.route != Route::Direct), "nothing direct by default");
        assert!(features(&on_request(&cfg)).contains(&Feature::RelayScanManual));
    }

    #[test]
    fn every_switch_is_followed() {
        let mut cfg = AppConfig::default();
        cfg.general.check_tor_updates_on_connect = false;
        cfg.general.enable_onionoo_api = false;
        cfg.network.moat_auto_update = false;
        let updates = |c: &AppConfig| features(&automatic(c)).contains(&Feature::FallbackDirsAuto);
        assert!(updates(&cfg));
        cfg.network.fallback_dirs_source = FallbackDirSource::Custom;
        assert!(!updates(&cfg));
        cfg.network.fallback_dirs_source = FallbackDirSource::BuiltIn;
        cfg.network.use_fallback_dirs = false;
        assert!(!updates(&cfg));
        cfg.network.use_fallback_dirs = true;
        cfg.network.fallback_auto_update = false;
        cfg.network.connect_assist = false;
        assert!(automatic(&cfg).is_empty());

        cfg.general.check_tor_updates_on_start = true;
        cfg.general.app_update.daily = true;
        cfg.bookmark_icons_auto = true;
        cfg.scanner.auto_scan_new_nodes = true;
        cfg.server.enable_upnp = true;
        cfg.server.mode = ServerMode::Relay;
        let got = automatic(&cfg);
        assert_eq!(
            features(&got),
            [Feature::TorVersionAtStart, Feature::AppUpdateDaily, Feature::SiteIconsAuto, Feature::RelayScanAuto, Feature::Upnp]
        );
        assert_eq!(got[0].route, Route::Direct);
    }

    #[test]
    fn routes_follow_the_settings() {
        let mut cfg = AppConfig::default();
        cfg.general.onionoo_route = OnionooRoute::Direct;
        let node = automatic(&cfg).into_iter().find(|e| e.feature == Feature::NodeDetails).unwrap();
        assert_eq!(node.route, Route::Direct);
        cfg.network.moat_route = MoatRouteMode::Direct;
        let moat = on_request(&cfg).into_iter().find(|e| e.feature == Feature::MoatManual).unwrap();
        assert_eq!(moat.route, Route::Direct);
        cfg.general.route_queries_via_tor = false;
        assert_eq!(on_request(&cfg)[0].route, Route::Direct);
    }

    #[test]
    fn scanner_held_back_with_bridges() {
        let mut cfg = AppConfig::default();
        cfg.scanner.auto_scan_new_nodes = true;
        cfg.network.use_bridges = true;
        assert!(!features(&automatic(&cfg)).contains(&Feature::RelayScanAuto));
        assert!(!features(&on_request(&cfg)).contains(&Feature::RelayScanManual));
        cfg.scanner.allow_scan_with_bridges = true;
        assert!(features(&automatic(&cfg)).contains(&Feature::RelayScanAuto));
        // Connect assist is for clients only.
        cfg.server.mode = ServerMode::Bridge;
        assert!(!features(&automatic(&cfg)).contains(&Feature::ConnectAssist));
    }
}

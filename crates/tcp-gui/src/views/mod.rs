pub mod about_sbom;
pub mod advanced;
pub mod bookmarks;
pub mod icons;
pub mod monitor;
pub mod outbound;
pub mod settings;
pub mod strategy;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavPage {
    Status,
    Log,
    Circuits,
    Relays,
    General,
    Network,
    HiddenServices,
    Lists,
    Bridges,
    AboutSbom,
    NodeSelection,
    Bookmarks,
}

/// Second-level pages of the General and Network settings (Windows Settings style: the
/// first level lists these as cards; each opens its own page with a breadcrumb).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsSub {
    Language,
    Notifications,
    Logging,
    Bookmarks,
    /// Outbound center: the program's own connections and where to switch them off.
    Outbound,
    LocalPorts,
    Proxy,
    CircuitTiming,
    BandwidthGuards,
    Scanner,
    ClientAdvanced,
    Server,
    ServerFlood,
    ServerAdvanced,
    ServerDos,
}

impl SettingsSub {
    pub fn page(self) -> NavPage {
        match self {
            Self::Language
            | Self::Notifications
            | Self::Logging
            | Self::Bookmarks
            | Self::Outbound
            | Self::Server
            | Self::ServerFlood
            | Self::ServerAdvanced
            | Self::ServerDos => NavPage::General,
            _ => NavPage::Network,
        }
    }

    /// The sub-page this one is opened from (a third level), if any.
    pub fn parent(self) -> Option<SettingsSub> {
        match self {
            Self::ServerFlood | Self::ServerAdvanced | Self::ServerDos => Some(Self::Server),
            _ => None,
        }
    }

    /// Level below the section page: 1 for a sub-page, 2 for one opened from a sub-page.
    pub fn depth(self) -> i32 {
        if self.parent().is_some() { 2 } else { 1 }
    }

    /// Sub-pages opened from this sub-page, in display order.
    pub fn children(self) -> &'static [SettingsSub] {
        match self {
            Self::Server => &[Self::ServerDos, Self::ServerAdvanced],
            _ => &[],
        }
    }

    /// Sub-pages of `page`, in display order.
    pub fn of(page: NavPage) -> &'static [SettingsSub] {
        match page {
            NavPage::General => &[Self::Language, Self::Notifications, Self::Logging, Self::Bookmarks, Self::Outbound, Self::Server],
            NavPage::Network => &[
                Self::LocalPorts,
                Self::CircuitTiming,
                Self::BandwidthGuards,
                Self::Scanner,
                Self::ClientAdvanced,
            ],
            _ => &[],
        }
    }

    pub fn title(self, t: &crate::i18n::Texts) -> &'static str {
        match self {
            Self::Language => t.card_lang_behavior,
            Self::Notifications => t.card_notifications,
            Self::Logging => crate::i18n::tr("settings.general.logging"),
            Self::Bookmarks => crate::i18n::tr("bookmarks.settings"),
            Self::Outbound => crate::i18n::tr("outbound.title"),
            Self::LocalPorts => t.card_local_ports,
            Self::Proxy => t.card_upstream_proxy,
            Self::CircuitTiming => t.card_circ_timing,
            Self::BandwidthGuards => t.card_bw_guard_tuning,
            Self::Scanner => crate::i18n::tr("settings.sub.scanner_title"),
            Self::ClientAdvanced => t.x("adv.client.title"),
            Self::Server => t.title_server,
            Self::ServerFlood => crate::i18n::tr("settings.server.dos_flood_defense_options_dosbegindir"),
            Self::ServerAdvanced => t.x("adv.server.title"),
            Self::ServerDos => crate::i18n::tr("settings.sub.server_dos_title"),
        }
    }

    /// One-line summary shown on the card of the first-level page.
    pub fn desc(self) -> &'static str {
        crate::i18n::tr(match self {
            Self::Language => "settings.sub.language_desc",
            Self::Notifications => "settings.sub.notifications_desc",
            Self::Logging => "settings.sub.logging_desc",
            Self::Bookmarks => "settings.sub.bookmarks_desc",
            Self::Outbound => "settings.sub.outbound_desc",
            Self::LocalPorts => "settings.sub.local_ports_desc",
            Self::Proxy => "settings.sub.proxy_desc",
            Self::CircuitTiming => "settings.sub.circuit_timing_desc",
            Self::BandwidthGuards => "settings.sub.bandwidth_desc",
            Self::Scanner => "settings.sub.scanner_desc",
            Self::ClientAdvanced => "settings.sub.client_advanced_desc",
            Self::Server => "settings.sub.server_desc",
            Self::ServerFlood => "settings.sub.server_flood_desc",
            Self::ServerAdvanced => "settings.sub.server_advanced_desc",
            Self::ServerDos => "settings.sub.server_dos_desc",
        })
    }

    pub fn icon(self) -> &'static str {
        match self {
            Self::Language => "🌐",
            Self::Notifications => "🔔",
            Self::Logging => "📄",
            Self::Bookmarks => "📖",
            Self::Outbound => "🌐",
            Self::LocalPorts => "🔌",
            Self::Proxy => "🔀",
            Self::CircuitTiming => "⏱",
            Self::BandwidthGuards => "📶",
            Self::Scanner => "📡",
            Self::ClientAdvanced => "🛡",
            Self::Server => "🖥",
            Self::ServerFlood => "🌊",
            Self::ServerAdvanced => "⚙",
            Self::ServerDos => "🛡",
        }
    }
}

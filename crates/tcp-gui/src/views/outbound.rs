//! Outbound center: every connection the program makes itself (`tcp_core::outbound`),
//! with a link to the setting that switches it off or to where it is started.

use crate::i18n::Texts;
use crate::theme_win11::FluentPalette;
use crate::views::settings::SettingsAction;
use crate::views::{NavPage, SettingsSub};
use crate::widgets::{fluent_card, fluent_card_divider, fluent_flat_text_button};
use egui::{Id, RichText, Ui};
use tcp_core::config::AppConfig;
use tcp_core::outbound::{Entry, Feature, Route};

fn tr(key: &'static str) -> &'static str {
    crate::i18n::tr(key)
}

/// Title and destination of a feature.
fn texts(f: Feature) -> (&'static str, &'static str) {
    let (title, dest) = match f {
        Feature::TorVersionAtStart => ("outbound.f.tor_version_start", "outbound.d.tor_version"),
        Feature::TorVersionAfterConnect => ("outbound.f.tor_version_connect", "outbound.d.tor_version"),
        Feature::TorVersionManual => ("outbound.f.tor_version_manual", "outbound.d.tor_version"),
        Feature::AppUpdateDaily => ("outbound.f.app_update_daily", "outbound.d.app_update"),
        Feature::AppUpdateManual => ("outbound.f.app_update_manual", "outbound.d.app_update"),
        Feature::NodeDetails => ("outbound.f.node_details", "outbound.d.onionoo"),
        Feature::BuiltinBridgesAuto => ("outbound.f.builtin_bridges", "outbound.d.moat"),
        Feature::FallbackDirsAuto => ("outbound.f.fallback_dirs", "outbound.d.fallback_dirs"),
        Feature::FallbackDirsManual => ("outbound.f.fallback_dirs_manual", "outbound.d.fallback_dirs"),
        Feature::ConnectAssist => ("outbound.f.connect_assist", "outbound.d.moat"),
        Feature::MoatManual => ("outbound.f.moat_manual", "outbound.d.moat"),
        Feature::SiteIconsAuto => ("outbound.f.site_icons", "outbound.d.sites"),
        Feature::AddressBookTools => ("outbound.f.address_book_tools", "outbound.d.sites"),
        Feature::RelayScanAuto => ("outbound.f.relay_scan_auto", "outbound.d.relays"),
        Feature::RelayScanManual => ("outbound.f.relay_scan_manual", "outbound.d.relays"),
        Feature::Upnp => ("outbound.f.upnp", "outbound.d.router"),
        Feature::ServerCheck => ("outbound.f.server_check", "outbound.d.server_check"),
        Feature::Diagnostics => ("outbound.f.diagnostics", "outbound.d.diagnostics"),
    };
    (tr(title), tr(dest))
}

fn route_text(r: Route) -> &'static str {
    tr(match r {
        Route::Tor => "outbound.route.tor",
        Route::Direct => "outbound.route.direct",
        Route::Meek => "outbound.route.meek",
        Route::TorOrMeek => "outbound.route.tor_or_meek",
        Route::Lan => "outbound.route.lan",
    })
}

/// Where a feature is switched off (automatic) or started (on request): the page, the
/// sub page and the title of the row to highlight (empty: the page only).
fn target(f: Feature, t: &Texts, cfg: &AppConfig) -> (NavPage, Option<SettingsSub>, String) {
    let general = |label: &str| (NavPage::General, Some(SettingsSub::Language), label.to_string());
    match f {
        Feature::TorVersionAtStart => general(t.tog_check_updates),
        Feature::TorVersionAfterConnect => general(t.tog_check_updates_connect),
        Feature::TorVersionManual => general(tr("settings.general.grp_updates")),
        Feature::NodeDetails => general(tr("settings.onionoo_setting.onionoo_relay_data_as_family_uptime")),
        Feature::AppUpdateDaily => (NavPage::AboutSbom, None, tr("update.daily").to_string()),
        Feature::AppUpdateManual => (NavPage::AboutSbom, None, tr("update.title").to_string()),
        Feature::BuiltinBridgesAuto => {
            (NavPage::Bridges, None, crate::trf!("settings.moat.auto_update", days = cfg.network.moat_update_days))
        }
        Feature::FallbackDirsAuto | Feature::FallbackDirsManual => (NavPage::Lists, None, t.tog_fallback_dirs.to_string()),
        Feature::ConnectAssist => (NavPage::Bridges, None, tr("settings.assist.toggle").to_string()),
        Feature::MoatManual => (NavPage::Bridges, None, String::new()),
        Feature::SiteIconsAuto => (NavPage::General, Some(SettingsSub::Bookmarks), tr("bookmarks.icons_auto").to_string()),
        Feature::AddressBookTools => (NavPage::Bookmarks, None, String::new()),
        Feature::RelayScanAuto => (NavPage::Network, Some(SettingsSub::Scanner), t.tog_auto_scan.to_string()),
        Feature::RelayScanManual => (NavPage::Network, Some(SettingsSub::Scanner), tr("settings.scanner.card_title").to_string()),
        Feature::Upnp => (NavPage::General, Some(SettingsSub::Server), t.tog_upnp.to_string()),
        Feature::ServerCheck => (NavPage::General, Some(SettingsSub::Server), String::new()),
        Feature::Diagnostics => (NavPage::Network, None, tr("diag.wizard.web_compare_toggle").to_string()),
    }
}

/// The card of automatic features (switched on) or of those made on request; returns
/// the feature whose link was clicked.
fn feature_card(ui: &mut Ui, palette: &FluentPalette, entries: &[Entry], automatic: bool) -> Option<Feature> {
    let (id, title, hint, empty, link) = if automatic {
        ("outbound_auto", "outbound.auto_title", "outbound.auto_hint", "outbound.auto_none", "outbound.go_setting")
    } else {
        ("outbound_manual", "outbound.manual_title", "outbound.manual_hint", "", "outbound.go_page")
    };
    let (id, title, hint, link) = (Id::new(id), tr(title), tr(hint), tr(link));
    let empty = if empty.is_empty() { "" } else { tr(empty) };
    let mut clicked = None;
    fluent_card(ui, palette, |ui| {
        crate::reflow::wrapped(ui, |ui| {
            crate::widgets::title_hint(ui, palette, title, 15.0, true, hint);
        });
        ui.add_space(4.0);
        if entries.is_empty() {
            ui.label(RichText::new(empty).size(12.5).color(palette.text_secondary));
        }
        for (i, e) in entries.iter().enumerate() {
            if i > 0 {
                fluent_card_divider(ui, palette);
            }
            let (name, dest) = texts(e.feature);
            crate::widgets::text_and_controls(
                ui,
                id.with(("row", i)),
                |ui| {
                    ui.label(RichText::new(name).size(13.5).color(palette.text_primary));
                    let route = RichText::new(route_text(e.route)).size(12.0);
                    let route = if e.route == Route::Direct { route.color(palette.status_warn) } else { route.color(palette.text_secondary) };
                    crate::reflow::wrapped(ui, |ui| {
                        ui.label(RichText::new(dest).size(12.0).color(palette.text_secondary));
                        ui.label(RichText::new("·").size(12.0).color(palette.text_secondary));
                        ui.label(route);
                    });
                },
                |ui| {
                    if fluent_flat_text_button(ui, palette, id.with(i), None, link).clicked() {
                        clicked = Some(e.feature);
                    }
                },
            );
        }
    });
    clicked
}

pub fn render(ui: &mut Ui, palette: &FluentPalette, t: &Texts, cfg: &AppConfig) -> Option<SettingsAction> {
    let auto = tcp_core::outbound::automatic(cfg);
    let manual = tcp_core::outbound::on_request(cfg);
    ui.label(RichText::new(tr("outbound.desc")).size(12.5).color(palette.text_secondary));
    ui.add_space(6.0);
    let a = feature_card(ui, palette, &auto, true);
    ui.add_space(8.0);
    let m = feature_card(ui, palette, &manual, false);
    let (page, sub, label) = target(a.or(m)?, t, cfg);
    Some(SettingsAction::JumpTo { page, sub, label })
}

/// A page or sub page opened from the outbound center.
pub type Level = (NavPage, Option<SettingsSub>);

/// The page "back to the outbound center" is offered on, for as long as it is the one
/// shown: going anywhere else (sidebar, breadcrumb, search) drops it.
pub fn keep_return(opened: Option<Level>, shown: Level) -> Option<Level> {
    opened.filter(|o| *o == shown)
}

/// "← Back to the outbound center", at the right end of the page header.
pub fn back_button(ui: &mut Ui, palette: &FluentPalette) -> bool {
    fluent_flat_text_button(ui, palette, Id::new("outbound_back"), Some("←"), tr("outbound.back")).clicked()
}

#[cfg(test)]
mod tests {
    use super::keep_return;
    use crate::views::{NavPage, SettingsSub};

    #[test]
    fn the_way_back_lasts_only_while_the_opened_page_is_shown() {
        let opened = (NavPage::Network, Some(SettingsSub::Scanner));
        assert_eq!(keep_return(Some(opened), opened), Some(opened));
        assert_eq!(keep_return(Some(opened), (NavPage::Network, None)), None);
        assert_eq!(keep_return(Some(opened), (NavPage::Status, None)), None);
        let page = (NavPage::Bridges, None);
        assert_eq!(keep_return(Some(page), page), Some(page));
        assert_eq!(keep_return(Some(page), (NavPage::General, Some(SettingsSub::Outbound))), None);
        assert_eq!(keep_return(None, opened), None);
    }
}

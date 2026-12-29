use crate::i18n::Texts;
use crate::widgets::HelpHint;
use crate::theme_win11::FluentPalette;
use crate::views::icons::{
    colored_icon_text, draw_country_flag, draw_ellipsis_button, paint_favorite_star, COL_MIDDLE,
};
use crate::views::{NavPage, SettingsSub};
use crate::widgets::{
    fluent_button, fluent_card, fluent_card_divider, fluent_checkbox, fluent_checkbox_compact,
    fluent_confirm_dialog, fluent_content_dialog, fluent_dropdown, fluent_flat_text_button,
    fluent_flat_text_button_sized, fluent_menu_item, fluent_popup_below, fluent_right_flat_button,
    fluent_section_heading, fluent_setting_edit_row, fluent_setting_expandable_toggle_row,
    fluent_setting_togglable_edit_row,
    fluent_setting_toggle_row, fluent_subcard_divider, fluent_text_edit, fluent_toggle,
    fluent_top_dialog, remaining_viewport_height, row_label, row_label_hint,
};
use egui::{Color32, Id, RichText, Ui};
use egui_extras::{Column, TableBuilder};
use std::collections::HashMap;
use std::path::Path;
use tcp_core::backup::{Group, Item};
use tcp_core::config::{
    fallback_dir_fingerprint, is_fallback_dir_excluded, AppConfig, AutoBool, BridgePriorityMode,
    ConfluxUx, ControlAuthMode, DosDefenseType, ExitPolicyMode, FallbackDirSource,
    FilterTemplate, FilterTemplateStore, HiddenServiceEntry, ServerMode,
    TorReleaseChannel,
};
use tcp_core::metrics::HsPrometheusMetrics;
use tcp_core::models::{CircuitInfo, RouterFlags, RouterInfo};
use tcp_core::tools::{
    check_upnp_support, generate_random_password, ServerCheckLevel, ServerSelfCheckReport,
};
use zeroize::Zeroizing;

pub struct OnionAuthDraft {
    pub onion_addr: String,
    pub private_key: Zeroizing<String>,
    pub status: String,
}

impl Default for OnionAuthDraft {
    fn default() -> Self {
        Self {
            onion_addr: String::new(),
            private_key: Zeroizing::new(String::new()),
            status: String::new(),
        }
    }
}

const COMMON_COUNTRIES: &[&str] = &[
    "us", "de", "nl", "fr", "gb", "se", "ch", "fi", "no", "at", "pl", "ro", "lu", "cz", "ca", "jp", "sg", "tw", "au", "dk", "es", "it", "hu", "bg", "lt", "hr", "md", "ua",
];

/// Shared explanation for every "use bridges" switch.
pub(crate) fn bridges_hint() -> &'static str {
    crate::i18n::tr("settings.bridges_hint.bridges_first_hop_anonymous_bridge_unlisted")
}

/// State of the Moat (Tor Project circumvention API) features on the Bridges page.
#[derive(Default)]
pub struct MoatView {
    pub busy: Option<MoatJobKind>,
    pub status: String,
    pub status_ok: bool,
    /// Last recommended settings and the country they were asked for.
    pub settings: Vec<tcp_core::moat::MoatSetting>,
    pub settings_for: Option<String>,
    /// Country → recommended transports.
    pub map: std::collections::BTreeMap<String, Vec<String>>,
    pub map_filter: String,
}

/// The built-in fallback directories and their update.
#[derive(Default)]
pub struct FallbackView {
    pub cache: tcp_core::fallback_dirs::FallbackCache,
    pub busy: bool,
    pub status: String,
    pub status_ok: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MoatJobKind {
    Builtin,
    Settings,
    Map,
}

pub enum SettingsAction {
    /// Client authorization keys were added or removed (resync with tor).
    OnionAuthChanged,
    /// Apply these items of an opened backup.
    ApplyBackup(std::sync::Arc<tcp_core::backup::Backup>, Vec<tcp_core::backup::Item>, tcp_core::backup::Mode),
    /// Fetch the current built-in bridges from Moat.
    MoatUpdateBuiltin,
    /// Fetch the official list of fallback directories.
    FallbackUpdate,
    /// Save the bridges the connection assist uses this run as the settings.
    KeepAssistBridges,
    /// Ask Moat for the recommended bridges of `network.moat_country`.
    MoatRequestSettings,
    /// Fetch the per-country recommendation map.
    MoatFetchMap,
    SaveConfig,
    SaveAndApplyConfig,
    RunServerSelfCheck,
    /// Replace the recommender's own list entries with the current recommendation.
    UpdateRecommendations,
    /// Recompute the picks without touching the lists.
    RecomputeRecommendations,
    /// Allow previously hand-removed recommendations to be added again.
    ResetDismissedRecommendations,
    /// Country picks changed node lists; recompute recommendations and save.
    ListsChanged,
    ReloadBridgesFile,
    ClearBridgeCache,
    SaveBridgeQueue(Vec<String>),
    ApplyNetworkPreset(bool),
    OpenDiagnosticsWizard,
    /// Open a page and highlight the setting whose title is `label` (outbound center).
    /// From the outbound center: the opened page offers the way back to it.
    JumpTo { page: NavPage, sub: Option<SettingsSub>, label: String },
    ExportTranslationTemplate,
    ReloadTranslations,
    /// Happy Families: create (or reuse) a family key and fill in FamilyId.
    GenerateFamilyKey,
    /// Publish a temporary onion service; the client's private key (if one was made)
    /// is shown once after the service is up.
    EphemeralStart(tcp_core::ephemeral::EphemeralSpec, Option<Zeroizing<String>>),
    EphemeralStop(String),
    /// The one-time private key display was closed.
    EphemeralKeyShown,
    /// Download the Onionoo relay list now.
    OnionooSync,
    /// Automatic Onionoo update: on/off and interval (hours).
    OnionooAuto(bool, u32),
    /// Uptime starting data: download now / automatic monthly refresh on or off.
    OnionooSyncUptime,
    /// Download the relays first seen since the last update now.
    OnionooSyncIncr,
    OnionooUptimeAuto(bool),
    /// Days between complete relay list downloads.
    OnionooFullDays(u32),
    /// Program update: check now / download and swap in / restart into the new version.
    AppUpdateCheck,
    AppUpdateInstall,
    AppUpdateRestart,
}

/// "Program updates": version, the daily check switch (off by default, through Tor),
/// check now, download and install, restart.
pub(crate) fn render_app_update_card(ui: &mut Ui, palette: &FluentPalette, cfg: &mut AppConfig) -> Option<SettingsAction> {
    use crate::self_update::UpdateState;
    let mut action = None;
    let st = crate::self_update::state(ui.ctx());
    fluent_card(ui, palette, |ui| {
        fluent_section_heading(ui, palette, crate::i18n::tr("update.title"));
        ui.label(
            RichText::new(crate::trf!("update.current", v = env!("CARGO_PKG_VERSION")))
                .size(12.5)
                .color(palette.text_secondary),
        );
        ui.add_space(2.0);
        let before = cfg.general.app_update.daily;
        fluent_setting_toggle_row(ui, palette, &mut cfg.general.app_update.daily, crate::i18n::tr("update.daily"))
            .help(crate::i18n::tr("update.daily_tip"));
        if cfg.general.app_update.daily != before {
            action = Some(SettingsAction::SaveConfig);
        }
        ui.add_space(4.0);
        let (msg, col) = match &st {
            UpdateState::Idle => (String::new(), palette.text_secondary),
            UpdateState::Checking => (crate::i18n::tr("update.checking").to_string(), palette.text_secondary),
            UpdateState::NoKey => (crate::i18n::tr("update.no_key").to_string(), palette.status_warn),
            UpdateState::NeedTor => (crate::i18n::tr("update.need_tor").to_string(), palette.status_warn),
            UpdateState::UpToDate(v) => (crate::trf!("update.up_to_date", v = v.clone()), palette.status_ok),
            UpdateState::Available(i) => (crate::trf!("update.available", v = i.latest.clone()), palette.accent),
            UpdateState::Downloading(v) => (crate::trf!("update.downloading", v = v.clone()), palette.text_secondary),
            UpdateState::Ready(v) => (crate::trf!("update.ready", v = v.clone()), palette.status_ok),
            UpdateState::Failed(e) => (crate::trf!("update.failed", e = e.clone()), palette.status_err),
        };
        if !msg.is_empty() {
            ui.add(egui::Label::new(RichText::new(msg).size(12.5).color(col)).wrap());
        }
        if let UpdateState::Available(i) = &st {
            if !i.notes.trim().is_empty() {
                egui::ScrollArea::vertical().id_salt("app_update_notes").max_height(120.0).show(ui, |ui| {
                    ui.add(egui::Label::new(RichText::new(i.notes.trim()).size(12.0).color(palette.text_secondary)).wrap());
                });
            }
        }
        ui.add_space(4.0);
        let busy = matches!(st, UpdateState::Checking | UpdateState::Downloading(_));
        crate::reflow::wrapped(ui, |ui| {
            match &st {
                UpdateState::Ready(_) => {
                    if fluent_flat_text_button(ui, palette, Id::new("app_upd_restart"), Some("↻"), crate::i18n::tr("update.restart")).clicked() {
                        action = Some(SettingsAction::AppUpdateRestart);
                    }
                }
                UpdateState::Available(i) => {
                    if fluent_flat_text_button(ui, palette, Id::new("app_upd_install"), Some("⬇"), crate::i18n::tr("update.install")).clicked() {
                        action = Some(SettingsAction::AppUpdateInstall);
                    }
                    if fluent_flat_text_button(ui, palette, Id::new("app_upd_page"), Some("🌐"), crate::i18n::tr("update.release_notes")).clicked() {
                        crate::widgets::open_link(ui.ctx(), &i.page);
                    }
                }
                _ => {
                    ui.add_enabled_ui(!busy, |ui| {
                        if fluent_flat_text_button(ui, palette, Id::new("app_upd_check"), Some("🔍"), crate::i18n::tr("update.check_now")).clicked() {
                            action = Some(SettingsAction::AppUpdateCheck);
                        }
                    });
                }
            }
        });
    });
    action
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn win11_dialog_footer_buttons(
    ui: &mut Ui,
    palette: &FluentPalette,
    id: Id,
    save_label: &str,
    cancel_label: &str,
) -> Option<bool> {
    let mut res = None;
    let btn_w = 136.0;
    let gap = 12.0;
    let pad = ((ui.available_width() - (btn_w * 2.0 + gap)) * 0.5).max(0.0);
    ui.horizontal(|ui| {
        ui.add_space(pad);
        if fluent_button(ui, palette, id.with("save"), save_label, btn_w).clicked() {
            res = Some(true);
        }
        ui.add_space(gap);
        if fluent_button(ui, palette, id.with("cancel"), cancel_label, btn_w).clicked() {
            res = Some(false);
        }
    });
    res
}

#[allow(clippy::too_many_arguments)]
fn win11_text_setting_row_inner(
    ui: &mut Ui,
    palette: &FluentPalette,
    t: &Texts,
    id: Id,
    title: &str,
    value: &mut String,
    hint: &str,
    password: bool,
    enabled_opt: Option<&mut bool>,
    default_display: Option<&str>,
    unit_suffix: Option<&str>,
) {
    let edit_lbl = crate::i18n::tr("settings.win11_text_setting_row_inner.edit");
    let unset_lbl = crate::i18n::tr("settings.win11_text_setting_row_inner.not_set");
    let trimmed = value.trim();
    let summary = if trimmed.is_empty() {
        default_display.unwrap_or(unset_lbl).to_string()
    } else if password {
        "••••••••".to_string()
    } else if let Some(unit) = unit_suffix {
        format!("{trimmed} {unit}")
    } else {
        value.clone()
    };
    let clicked = match enabled_opt {
        Some(en) => fluent_setting_togglable_edit_row(ui, palette, id.with("btn"), title, &summary, edit_lbl, en),
        None => fluent_setting_edit_row(ui, palette, id.with("btn"), title, &summary, edit_lbl),
    };
    if clicked {
        ui.ctx().data_mut(|d| d.insert_temp(id, Some(value.clone())));
    }
    if let Some(mut draft) = ui.ctx().data(|d| d.get_temp::<Option<String>>(id).flatten()) {
        let mut action: Option<bool> = None;
        let dlg_title = crate::trf!("settings.win11_text_setting_row_inner.edit_2", title = title);
        fluent_content_dialog(
            ui.ctx(),
            palette,
            id.with("dlg"),
            &dlg_title,
            460.0,
            |ui| {
                let lbl = if let Some(unit) = unit_suffix {
                    format!("{title} ({unit})")
                } else {
                    title.to_string()
                };
                ui.label(RichText::new(lbl).size(13.5).color(palette.text_primary));
                ui.add_space(4.0);
                fluent_text_edit(ui, palette, &mut draft, hint, password, ui.available_width());
            },
            |ui| {
                if let Some(res) = win11_dialog_footer_buttons(ui, palette, id, t.btn_save, t.btn_cancel) {
                    action = Some(res);
                }
            },
        );
        match action {
            Some(true) => {
                *value = draft;
                ui.ctx().data_mut(|d| d.insert_temp::<Option<String>>(id, None));
            }
            Some(false) => {
                ui.ctx().data_mut(|d| d.insert_temp::<Option<String>>(id, None));
            }
            None => {
                ui.ctx().data_mut(|d| d.insert_temp(id, Some(draft)));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn win11_text_setting_row(
    ui: &mut Ui,
    palette: &FluentPalette,
    t: &Texts,
    id: Id,
    title: &str,
    value: &mut String,
    hint: &str,
    password: bool,
) {
    win11_text_setting_row_inner(ui, palette, t, id, title, value, hint, password, None, None, None);
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn win11_text_setting_row_ex(
    ui: &mut Ui,
    palette: &FluentPalette,
    t: &Texts,
    id: Id,
    title: &str,
    value: &mut String,
    hint: &str,
    default_display: Option<&str>,
    unit_suffix: Option<&str>,
) {
    win11_text_setting_row_inner(
        ui,
        palette,
        t,
        id,
        title,
        value,
        hint,
        false,
        None,
        default_display,
        unit_suffix,
    );
}

/// Renders a settings summary row with unified `ROW_TEXT_INSET`, vertically centered left
/// content, and a vertically centered right-hand control slot (e.g. `編輯` button / toggle).
fn edit_summary_row(
    ui: &mut Ui,
    id: Id,
    right_reserve: f32,
    left: impl FnOnce(&mut Ui, f32),
    right: impl FnOnce(&mut Ui),
) {
    let h_id = id.with("summary_row_h");
    let nat_id = id.with("summary_nat_h");
    let prev_h = ui.ctx().data(|d| d.get_temp::<f32>(h_id)).unwrap_or(28.0).max(28.0);
    let prev_nat_h = ui.ctx().data(|d| d.get_temp::<f32>(nat_id)).unwrap_or(20.0);
    let row_w = ui.available_width().max(180.0);
    let left_w = (row_w - right_reserve - crate::widgets::ROW_TEXT_INSET - 6.0).max(120.0);
    let mut natural_h = 20.0_f32;
    egui::Frame::NONE
        .inner_margin(egui::Margin::symmetric(0, 4))
        .show(ui, |ui| {
            ui.set_width(row_w);
            ui.horizontal(|ui| {
                ui.set_min_height(prev_h);
                ui.spacing_mut().item_spacing.x = 6.0;
                ui.add_space(crate::widgets::ROW_TEXT_INSET);
                let left_out = ui.allocate_ui_with_layout(
                    egui::vec2(left_w, prev_h),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        ui.set_min_size(egui::vec2(left_w, prev_h));
                        ui.set_max_width(left_w);
                        let top_pad = ((prev_h - prev_nat_h) * 0.5).max(0.0);
                        if top_pad > 0.5 {
                            ui.add_space(top_pad);
                        }
                        ui.vertical(|ui| {
                            ui.set_max_width(left_w);
                            left(ui, left_w);
                        })
                        .response
                        .rect
                        .height()
                    },
                );
                natural_h = left_out.inner.max(16.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.set_min_height(prev_h.max(natural_h));
                    right(ui);
                });
            });
        });
    let target_h = natural_h.max(28.0);
    if (target_h - prev_h).abs() > 0.5 || (natural_h - prev_nat_h).abs() > 0.5 {
        ui.ctx().request_repaint();
    }
    ui.ctx().data_mut(|d| {
        d.insert_temp(h_id, target_h);
        d.insert_temp(nat_id, natural_h);
    });
}

/// The most columns, up to `cols`, that items of these widths fit in when laid out row
/// by row with `gap` between the columns.
fn fitting_cols(widths: &[f32], cols: usize, gap: f32, max_w: f32) -> usize {
    (2..=cols.max(1))
        .rev()
        .find(|&n| {
            let used: f32 = (0..n).map(|c| widths.iter().skip(c).step_by(n).copied().fold(0.0, f32::max)).sum();
            used + gap * (n - 1) as f32 <= max_w
        })
        .unwrap_or(1)
}

#[cfg(test)]
mod summary_grid_tests {
    use super::fitting_cols;

    #[test]
    fn columns_are_dropped_until_the_items_fit() {
        let w = [100.0, 150.0, 90.0];
        assert_eq!(fitting_cols(&w, 3, 20.0, 380.0), 3);
        assert_eq!(fitting_cols(&w, 3, 20.0, 379.0), 2);
        assert_eq!(fitting_cols(&w, 2, 20.0, 269.0), 1);
        assert_eq!(fitting_cols(&w, 2, 20.0, 0.0), 1);
        assert_eq!(fitting_cols(&[], 2, 20.0, 200.0), 2);
        assert_eq!(fitting_cols(&w, 0, 20.0, 900.0), 1);
    }
}

/// Renders aligned muted summary pairs (`label value`) in a multi-column `egui::Grid`.
fn muted_kv_grid(
    ui: &mut Ui,
    palette: &FluentPalette,
    id_salt: &str,
    items: &[(&str, String, bool)],
    max_w: f32,
    cols_override: Option<usize>,
) {
    let cols = cols_override.unwrap_or(if max_w >= 540.0 {
        3
    } else if max_w >= 320.0 {
        2
    } else {
        1
    });
    let widths: Vec<f32> = items
        .iter()
        .map(|(lbl, val, _)| {
            ui.painter().layout_no_wrap(format!("{lbl} {val}"), egui::FontId::proportional(12.0), palette.text_secondary).size().x
        })
        .collect();
    let cols = fitting_cols(&widths, cols, 20.0, max_w);
    let wrap = if cols == 1 { egui::TextWrapMode::Wrap } else { egui::TextWrapMode::Extend };
    egui::Grid::new(id_salt)
        .num_columns(cols)
        .spacing([20.0, 4.0])
        .show(ui, |ui| {
            for (i, (lbl, val, is_err)) in items.iter().enumerate() {
                let col = if *is_err {
                    palette.status_err
                } else {
                    palette.text_secondary
                };
                ui.add(
                    egui::Label::new(RichText::new(format!("{lbl} {val}")).size(12.0).color(col))
                        .wrap_mode(wrap),
                );
                if (i + 1).is_multiple_of(cols) {
                    ui.end_row();
                }
            }
            if !items.is_empty() && !items.len().is_multiple_of(cols) {
                ui.end_row();
            }
        });
}

/// A comma-separated setting (ports, policies, addresses) managed as a list of entries
/// with the list manager. Returns true when the list was saved.
#[allow(clippy::too_many_arguments)]
pub(crate) fn win11_csv_list_row(
    ui: &mut Ui,
    palette: &FluentPalette,
    t: &Texts,
    id: Id,
    title: &str,
    value: &mut String,
    example: &str,
) -> bool {
    let mut items: Vec<String> = value.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect();
    let saved = win11_hosts_style_list_row_core(ui, palette, t, id, title, &mut items, None, &[], title, example, "", true);
    if saved {
        *value = items.join(",");
    }
    saved
}

/// One bridge line split for display: transport, address, fingerprint, the rest.
struct BridgeCols {
    line: String,
    transport: String,
    addr: String,
    fp: String,
    params: String,
}

impl BridgeCols {
    /// `[transport] host:port [FINGERPRINT] [k=v ...]`; None when the line is not one.
    fn parse(line: &str) -> Option<Self> {
        let mut toks = line.split_whitespace().peekable();
        let first = *toks.peek()?;
        // Exit policy rules look alike ("accept *:80").
        if ["accept", "reject", "accept6", "reject6"].iter().any(|w| first.eq_ignore_ascii_case(w)) {
            return None;
        }
        let transport = if !first.contains(':') && first.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            toks.next();
            first.to_string()
        } else {
            String::new()
        };
        let addr = toks.next()?;
        if !addr.contains(':') {
            return None;
        }
        let mut fp = String::new();
        if let Some(t) = toks.peek() {
            if t.len() == 40 && t.chars().all(|c| c.is_ascii_hexdigit()) {
                fp = toks.next().unwrap_or_default().to_string();
            }
        }
        let params = toks.collect::<Vec<_>>().join(" ");
        Some(Self { line: line.trim().to_string(), transport, addr: addr.to_string(), fp, params })
    }
}

/// One fallback directory line split for display.
#[derive(Debug, PartialEq, Eq)]
struct FallbackCols {
    line: String,
    /// `address:orport`
    addr: String,
    fp: String,
    /// Empty when the line has none.
    ipv6: String,
}

impl FallbackCols {
    /// `address orport=N id=FINGERPRINT [ipv6=[address]:port]`; None when the line is not one.
    fn parse(line: &str) -> Option<Self> {
        let mut toks = line.split_whitespace();
        let ip: std::net::Ipv4Addr = toks.next()?.parse().ok()?;
        let (mut port, mut ipv6) = (None, String::new());
        for t in toks {
            match t.split_once('=') {
                Some((k, v)) if k.eq_ignore_ascii_case("orport") => port = Some(v.parse::<u16>().ok()?),
                Some((k, v)) if k.eq_ignore_ascii_case("ipv6") => ipv6 = v.to_string(),
                _ => {}
            }
        }
        let fp = fallback_dir_fingerprint(line)?.to_string();
        Some(Self { line: line.trim().to_string(), addr: format!("{ip}:{}", port?), fp, ipv6 })
    }
}

#[cfg(test)]
mod fallback_cols_tests {
    use super::*;

    #[test]
    fn a_fallback_directory_says_why_it_cannot_be_used() {
        let fp = |c: char| c.to_string().repeat(40);
        let line = |c: char| format!("1.2.3.4 orport=443 id={}", fp(c));
        let relay = |c: char, alive| RouterInfo {
            fingerprint: fp(c),
            nickname: String::new(),
            ipv4: None,
            or_port_v4: 0,
            ipv6: None,
            or_port_v6: 0,
            dir_port: 0,
            flags: tcp_core::models::RouterFlags::default(),
            version: String::new(),
            bandwidth_kb: 0,
            country_code: String::new(),
            ping_ms: None,
            port_alive: alive,
            transport: String::new(),
            is_bridge: false,
            bridge_line: None,
        };
        let lines: Vec<String> = ['A', 'B', 'C', 'D', 'E'].into_iter().map(line).collect();
        let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
        let mut cfg = AppConfig::default();
        cfg.network.exclude_unsuitable_fallback_dirs = true;
        cfg.lists.use_exclude_nodes = true;
        cfg.lists.exclude_nodes = vec![format!("${}", fp('B'))];
        let routers = [relay('A', None), relay('B', Some(true)), relay('C', Some(false)), relay('e', Some(true))];
        use FallbackState::*;
        assert_eq!(fallback_states(&lines, &cfg, &routers), [Usable, Excluded, Unreachable, Missing, Usable]);
        assert_eq!(fallback_states(&lines, &cfg, &[]), [Unknown, Excluded, Unknown, Unknown, Unknown]);
        assert_eq!(fallback_states(&["", "x"], &cfg, &routers), [Missing, Missing]);
    }

    #[test]
    fn the_fallback_columns_fill_the_width() {
        // Whole fingerprints before a wider IPv6 column.
        assert_eq!(fallback_fp_ipv6_widths(600.0, 290.0), (290.0, Some(310.0)));
        for rem in 0..900 {
            let rem = rem as f32;
            let (fp, v6) = fallback_fp_ipv6_widths(rem, 290.0);
            assert!((84.0..=290.0).contains(&fp) || v6.is_none(), "{rem}");
            match v6 {
                Some(w) => assert!(w >= 110.0 && (fp + w - rem).abs() < 0.01, "{rem}"),
                None => assert!(rem < 194.0 && fp >= rem, "{rem}"),
            }
        }
    }

    #[test]
    fn the_start_of_a_shortened_key_is_marked() {
        let whole = format!("cert={} iat-mode=0", "Ab1/".repeat(17));
        let s = param_heads(&whole, "cert=Ab1/Ab…b1/ iat-mode=0".into());
        assert_eq!(s.marks.first(), Some(&(5..10)));
        assert!(param_heads("iat-mode=0", "iat-mode=0".into()).marks.is_empty());
        let s = param_heads(&whole, "cert=A…/ iat-mode=0".into());
        assert!(s.text[s.marks[0].clone()].starts_with('A'));
    }

    #[test]
    fn a_key_keeps_its_ends_in_a_narrow_column() {
        let chars = |s: &str| s.chars().count() as f32;
        let key = "Ab1/".repeat(17);
        let whole = format!("cert={key} iat-mode=0");
        assert_eq!(fit_params(&whole, 500.0, chars), whole);
        assert_eq!(fit_params(&whole, 15.0, chars), "cert=Ab1/A…Ab1/");
        for w in 0..120 {
            let s = fit_params(&whole, w as f32, chars);
            assert!(s.starts_with("cert=Ab1/A"), "{w}: {s}");
            assert!(w < 15 || chars(&s) <= w as f32, "{w}: {s}");
        }
        let url = "url=https://example.com/abcdefghijklmnop ver=0.0.1";
        assert_eq!(fit_params(url, 14.0, chars), "url=https…mnop");
        assert_eq!(fit_params("", 9.0, chars), "");
        for s in ["=", "網橋=網橋網橋網橋網橋網橋網橋網橋", "a b c d e f g", &"x=1".repeat(5000)] {
            for w in [0.0, 5.0, 30.0] {
                let short = fit_params(s, w, chars);
                param_heads(s, short);
            }
        }
    }

    #[test]
    fn the_parameters_have_room_for_the_ends_of_a_key() {
        for avail in 300..1400 {
            let (cols, params) = bridge_col_widths(avail as f32, 8.0);
            assert!(params >= BRIDGE_PARAMS_MIN);
            let all = cols.iter().sum::<f32>() + params + 6.0 * 8.0 + 4.0;
            assert!(all >= avail as f32 - 0.01, "{avail}");
        }
        // The window at 861 has this much: nothing to scroll.
        let (cols, params) = bridge_col_widths(733.0, 8.0);
        assert_eq!((cols[4], cols.iter().sum::<f32>() + params + 52.0), (BRIDGE_DATE_W, 733.0));
        assert_eq!(bridge_col_widths(900.0, 8.0).0[4], 114.0);
    }

    #[test]
    fn server_types_keep_the_order_of_their_switch() {
        for (i, m) in SERVER_MODES.into_iter().enumerate() {
            assert_eq!(server_mode_order(m), i);
        }
        assert_eq!(server_mode_order(ServerMode::None), 0);
    }

    #[test]
    fn a_list_summary_shows_as_many_entries_as_fit() {
        // One point per character.
        let fit = |items: &[&str], w: f32| {
            let items: Vec<String> = items.iter().map(|s| (*s).to_string()).collect();
            entries_that_fit(&items, w, |s| s.chars().count() as f32, |n, shown| {
                if n == items.len() { shown.to_string() } else { format!("{shown} … ({})", items.len()) }
            })
        };
        let rules = ["accept *:80", "accept *:443", "reject *:*"];
        assert_eq!(fit(&rules, 100.0), "accept *:80, accept *:443, reject *:*");
        assert_eq!(fit(&rules, 37.0), "accept *:80, accept *:443, reject *:*");
        assert_eq!(fit(&rules, 36.0), "accept *:80, accept *:443 … (3)");
        assert_eq!(fit(&rules, 30.0), "accept *:80 … (3)");
        // Never less than one entry; it wraps.
        assert_eq!(fit(&rules, 3.0), "accept *:80 … (3)");
        assert_eq!(fit(&["a"], 0.0), "a");
        assert_eq!(fit(&[], 10.0), "");
        // Long lists stop at the width.
        let many = vec!["*:1"; 100_000];
        assert!(fit(&many, 300.0).chars().count() <= 300);
    }

    #[test]
    fn exit_policy_rules_are_not_bridges() {
        for l in ["accept *:80", "reject *:*", "accept6 *:443", "reject6 [::]/0:*", "Reject 10.0.0.0/8:*"] {
            assert!(BridgeCols::parse(l).is_none(), "{l}");
        }
        assert!(BridgeCols::parse("obfs4 1.2.3.4:443 cert=a").is_some());
    }

    #[test]
    fn every_built_in_entry_has_its_columns() {
        for l in &tcp_core::fallback_dirs::snapshot().lines {
            let c = FallbackCols::parse(l).unwrap_or_else(|| panic!("{l}"));
            assert_eq!(c.fp.len(), 40, "{l}");
            assert_eq!(c.ipv6.is_empty(), !l.contains("ipv6="), "{l}");
        }
        let c = FallbackCols::parse("5.42.82.205 orport=4242 id=31EC ipv6=[2a12::3]:4242").unwrap();
        assert_eq!((c.addr.as_str(), c.ipv6.as_str()), ("5.42.82.205:4242", "[2a12::3]:4242"));
    }

    #[test]
    fn other_lines_are_not_split() {
        let long = "=".repeat(100_000);
        for l in ["", " ", "id=", "1.2.3.4", "1.2.3.4 orport=1", "1.2.3.4 id=AB", "1.2.3.4 orport=70000 id=AB", "網橋 orport=1 id=AB", "obfs4 1.2.3.4:443 orport=1 id=AB", "{us}", long.as_str()] {
            assert_eq!(FallbackCols::parse(l), None);
        }
    }
}

/// Highlights the start of the random values in the shortened form `abbr` of `params`.
fn param_heads(params: &str, abbr: String) -> crate::ident::Shown {
    let mut marks = Vec::new();
    let mut at = 0;
    for short in abbr.split_whitespace() {
        let start = at + abbr[at..].find(short).unwrap_or(0);
        at = start + short.len();
        let Some(eq) = short.find('=') else { continue };
        // A parameter may be left out, so they go by name.
        if !params.split_whitespace().any(|w| w.starts_with(&short[..=eq]) && !crate::ident::runs(w).is_empty()) {
            continue;
        }
        let head = short[eq + 1..].bytes().take(crate::ident::ENDS.head).take_while(u8::is_ascii).count();
        marks.push(start + eq + 1..start + eq + 1 + head);
    }
    crate::ident::Shown { text: abbr, marks, cut: false }
}

/// Bridge parameters shortened in the middle of their long values (`cert=…`, `url=…`)
/// just enough for `max_px`. Too little room for all of them: the key (or the first one)
/// alone, whose start and end stay readable.
fn abbreviate_bridge_params_to_fit(ui: &Ui, params: &str, max_px: f32, text_col: Color32) -> String {
    let font = egui::FontId::monospace(11.5);
    fit_params(params, max_px, |s| ui.painter().layout_no_wrap(s.to_string(), font.clone(), text_col).size().x)
}

fn fit_params(params: &str, max_w: f32, width: impl Fn(&str) -> f32) -> String {
    const MIN: usize = crate::ident::ENDS.head + crate::ident::ENDS.tail;
    let toks: Vec<&str> = params.split_whitespace().collect();
    // At most `keep` characters of each value.
    let short = |toks: &[&str], keep: usize| -> String {
        let one = |tok: &&str| {
            let (key, value) = tok.split_at(tok.find('=').map_or(0, |i| i + 1));
            let v: Vec<char> = value.chars().collect();
            if v.len() <= keep + 1 {
                return tok.to_string();
            }
            let tail = (keep / 3).clamp(crate::ident::ENDS.tail, 8);
            let (head, end): (String, String) = (v[..keep - tail].iter().collect(), v[v.len() - tail..].iter().collect());
            format!("{key}{head}…{end}")
        };
        toks.iter().map(one).collect::<Vec<_>>().join(" ")
    };
    let best = |toks: &[&str]| -> Option<String> {
        let (mut lo, mut hi) = (MIN, toks.iter().map(|t| t.len()).max()?.clamp(MIN, 512));
        if width(&short(toks, lo)) > max_w {
            return None;
        }
        while lo < hi {
            let mid = (lo + hi).div_ceil(2);
            if width(&short(toks, mid)) <= max_w {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        Some(short(toks, lo))
    };
    if let Some(s) = best(&toks) {
        return s;
    }
    let Some(main) = toks.iter().find(|t| t.starts_with("cert=")).or(toks.first()) else {
        return String::new();
    };
    best(&[main]).unwrap_or_else(|| short(&[main], MIN))
}

/// Widths of the bridge table's columns before the parameters, and of the parameters:
/// these get room for the ends of a key before the time of the last connection is shown
/// next to its date.
const BRIDGE_PARAMS_MIN: f32 = 158.0;
const BRIDGE_DATE_W: f32 = 82.0;

fn bridge_col_widths(avail: f32, gap: f32) -> ([f32; 6], f32) {
    let mut cols = [56.0, 145.0, 92.0, BRIDGE_DATE_W, 114.0, 66.0];
    let rest = |cols: &[f32; 6]| avail - cols.iter().sum::<f32>() - 6.0 * gap - 4.0;
    if rest(&cols) < BRIDGE_PARAMS_MIN {
        cols[4] = BRIDGE_DATE_W;
    }
    let params = rest(&cols).max(BRIDGE_PARAMS_MIN);
    (cols, params)
}

/// Context data: the bridge health map shown in the bridge lists.
pub const BRIDGE_HEALTH_ID: &str = "tcp_bridge_health";
/// Context data: when each fallback directory was first recorded, by fingerprint.
pub const FALLBACK_ADDED_ID: &str = "tcp_fallback_added";
/// Context data: the [`FallbackState`] of each fallback directory, by line.
const FALLBACK_STATE_ID: &str = "tcp_fallback_state";

/// Whether Tor can use a fallback directory, as far as the panel knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FallbackState {
    Usable,
    /// On the list of excluded relays.
    Excluded,
    /// Not in the relay list.
    Missing,
    /// Did not answer a scan.
    Unreachable,
    /// The relay list is not loaded.
    Unknown,
}

impl FallbackState {
    fn may_be_used(self) -> bool {
        matches!(self, Self::Usable | Self::Unknown)
    }

    /// Text and explanation.
    fn texts(self) -> (&'static str, Option<&'static str>) {
        let bad = crate::i18n::tr("settings.lists.fb_unusable");
        match self {
            Self::Usable => (crate::i18n::tr("settings.lists.fb_usable"), None),
            Self::Excluded => (bad, Some(crate::i18n::tr("settings.lists.fb_excluded_tip"))),
            Self::Missing => (bad, Some(crate::i18n::tr("settings.lists.fb_missing_tip"))),
            Self::Unreachable => (bad, Some(crate::i18n::tr("settings.lists.fb_unreachable_tip"))),
            Self::Unknown => ("—", Some(crate::i18n::tr("settings.lists.fb_unknown_tip"))),
        }
    }
}

/// The state of each of `lines`, in their order.
fn fallback_states(lines: &[&str], cfg: &AppConfig, routers: &[RouterInfo]) -> Vec<FallbackState> {
    let wanted: std::collections::HashSet<String> =
        lines.iter().filter_map(|l| fallback_dir_fingerprint(l)).map(str::to_ascii_uppercase).collect();
    let mut alive: std::collections::HashMap<String, bool> = std::collections::HashMap::new();
    for r in routers {
        // Mostly upper case already, so thousands of relays need no copy.
        let fp = if r.fingerprint.bytes().any(|b| b.is_ascii_lowercase()) {
            std::borrow::Cow::Owned(r.fingerprint.to_ascii_uppercase())
        } else {
            std::borrow::Cow::Borrowed(r.fingerprint.as_str())
        };
        if wanted.contains(fp.as_ref()) {
            alive.insert(fp.into_owned(), r.port_alive != Some(false));
        }
    }
    lines
        .iter()
        .map(|l| {
            if is_fallback_dir_excluded(l, cfg) {
                return FallbackState::Excluded;
            }
            if routers.is_empty() {
                return FallbackState::Unknown;
            }
            match fallback_dir_fingerprint(l).and_then(|fp| alive.get(&fp.to_ascii_uppercase())) {
                Some(true) => FallbackState::Usable,
                Some(false) => FallbackState::Unreachable,
                None => FallbackState::Missing,
            }
        })
        .collect()
}

/// Widths of the columns fingerprint and IPv6 (none when too narrow) in the `rem` points
/// they share. The fingerprint needs `full` to be shown whole.
fn fallback_fp_ipv6_widths(rem: f32, full: f32) -> (f32, Option<f32>) {
    const FP_MIN: f32 = 84.0;
    const V6_MIN: f32 = 110.0;
    if rem < FP_MIN + V6_MIN {
        return (rem.max(FP_MIN), None);
    }
    let fp = (rem * 0.55).clamp(FP_MIN, full).min(rem - V6_MIN);
    (fp, Some(rem - fp))
}

fn local_datetime_from_unix(ts: i64) -> Option<time::OffsetDateTime> {
    if ts <= 0 {
        return None;
    }
    let utc = time::OffsetDateTime::from_unix_timestamp(ts).ok()?;
    let offset = time::UtcOffset::current_local_offset().unwrap_or(time::UtcOffset::UTC);
    Some(utc.to_offset(offset))
}

fn fmt_unix_date(ts: i64) -> String {
    match local_datetime_from_unix(ts) {
        Some(dt) => format!("{:04}-{:02}-{:02}", dt.year(), dt.month() as u8, dt.day()),
        None => "—".to_string(),
    }
}

fn fmt_unix_dt(ts: i64) -> String {
    match local_datetime_from_unix(ts) {
        Some(dt) => format!(
            "{:04}-{:02}-{:02} {:02}:{:02}",
            dt.year(),
            dt.month() as u8,
            dt.day(),
            dt.hour(),
            dt.minute()
        ),
        None => "—".to_string(),
    }
}

fn fmt_unix_short_dt(ts: i64) -> String {
    match local_datetime_from_unix(ts) {
        Some(dt) => format!(
            "{:02}-{:02} {:02}:{:02}",
            dt.month() as u8,
            dt.day(),
            dt.hour(),
            dt.minute()
        ),
        None => "—".to_string(),
    }
}

/// The bridge list under its row: a table like the other lists (column separators
/// that can be dragged), the address highlighted; the full line is in the hover text.
/// `max_h`: default height of the rows before the list scrolls (draggable vertically).
#[allow(clippy::too_many_arguments)]
fn render_bridge_rows(
    ui: &mut Ui,
    palette: &FluentPalette,
    rows: &[BridgeCols],
    salt: &str,
    max_h: f32,
    pins: &[String],
    fallback_added_unix: i64,
    skip_threshold: Option<u16>,
) {
    if rows.is_empty() {
        return;
    }
    // What Tor reported about each bridge (published by the app every frame).
    let health: std::collections::BTreeMap<String, tcp_core::bridges::BridgeHealth> =
        ui.ctx().data(|d| d.get_temp(Id::new(BRIDGE_HEALTH_ID))).unwrap_or_default();
    let any_below_th = skip_threshold.is_some_and(|th| {
        rows.iter().any(|r| {
            tcp_core::bridges::bridge_key(&r.line)
                .and_then(|k| health.get(&k))
                .map(|h| h.fail_streak)
                .unwrap_or(0)
                < th
        })
    });
    let h_id = Id::new((salt, "tbl_h"));
    let cur_h = ui
        .ctx()
        .data(|d| d.get_temp::<f32>(h_id).unwrap_or(max_h))
        .clamp(66.0, 560.0);
    let mono = |s: &str| RichText::new(s).monospace().size(11.5);
    // The address stands out: a lighter accent on dark backgrounds.
    let addr_col = if palette.dark { palette.accent.lerp_to_gamma(Color32::WHITE, 0.45) } else { palette.accent };
    egui::Frame::NONE.inner_margin(egui::Margin { left: 4, right: 0, top: 0, bottom: 4 }).show(ui, |ui| {
        let tbl_avail = ui.available_width().max(180.0);
        let needs_vscroll = (rows.len() as f32) * 22.0 > cur_h;
        egui::ScrollArea::horizontal()
            .id_salt((salt, "hscroll_v2"))
            .max_width(tbl_avail)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                let (cols, params_w) = bridge_col_widths(tbl_avail, ui.spacing().item_spacing.x);
                let table_w = (cols.iter().sum::<f32>() + params_w + 6.0 * ui.spacing().item_spacing.x + 4.0).max(tbl_avail);
                ui.set_min_width(table_w);
                ui.set_max_width(table_w);
                let mut table = crate::widgets::table_for_width(ui, &format!("{salt}_v3"), table_w)
                    .striped(true)
                    .resizable(true)
                    .min_scrolled_height(0.0)
                    .max_scroll_height(cur_h)
                    .cell_layout(egui::Layout::left_to_right(egui::Align::Center));
                for (w, min) in cols.into_iter().zip([36.0, 70.0, 55.0, 64.0, 64.0, 52.0]) {
                    table = table.column(Column::initial(w).at_least(min).clip(true));
                }
                table
                    .column(Column::initial(params_w).at_least(110.0).clip(true).resizable(false))
                    .header(20.0, |mut h| {
                        for key in [
                            "settings.bridges_card.col_type",
                            "settings.bridges_card.col_address",
                            "settings.bridges_card.col_fingerprint",
                            "settings.bridges_card.col_added",
                            "settings.bridges_card.col_last_connected",
                            "settings.bridges_card.col_failures",
                            "settings.bridges_card.col_params",
                        ] {
                            h.col(|ui| {
                                let r = if key == "settings.bridges_card.col_params" {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(crate::i18n::tr(key))
                                                .size(11.5)
                                                .color(palette.text_secondary),
                                        )
                                        .truncate(),
                                    )
                                } else {
                                    ui.centered_and_justified(|ui| {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(crate::i18n::tr(key))
                                                    .size(11.5)
                                                    .color(palette.text_secondary),
                                            )
                                            .truncate(),
                                        )
                                    })
                                    .inner
                                };
                                if key == "settings.bridges_card.col_failures" {
                                    r.on_hover_text(crate::i18n::tr("settings.bridges_card.col_failures_tip"));
                                }
                            });
                        }
                    })
                    .body(|mut body| {
                        // Another list (e.g. another built-in type) or edits: rows move
                        // to their new places; the caller may set the side the change
                        // comes from (`(salt, "order")`).
                        let br_keys: Vec<u64> = rows.iter().map(|r| crate::list_anim::key(&r.line)).collect();
                        let order = body.ui_mut().ctx().data(|d| d.get_temp::<i32>(Id::new((salt, "order")))).unwrap_or(0);
                        let mut anim = crate::list_anim::ListAnim::begin(
                            body.ui_mut().ctx(),
                            Id::new((salt, "anim")),
                            crate::list_anim::key(&br_keys),
                            order,
                            0,
                            22.0,
                            || br_keys.clone(),
                        );
                        anim.set_viewport(body.ui_mut());
                        body.rows(22.0, rows.len(), |mut row| {
                            let row_idx = row.index();
                            let b = &rows[row_idx];
                            let full = |r: egui::Response| {
                                r.on_hover_text(RichText::new(&b.line).monospace());
                            };
                            let bh = tcp_core::bridges::bridge_key(&b.line).and_then(|k| health.get(&k).copied());
                            row.col(|ui| { anim.paint(ui, row_idx, br_keys[row_idx], |ui| {
                                ui.centered_and_justified(|ui| {
                                    ui.horizontal(|ui| {
                                        if tcp_core::bridges::is_pinned(&b.line, pins) {
                                            ui.label(RichText::new("★").size(11.5).color(palette.status_warn))
                                                .on_hover_text(crate::i18n::tr("settings.bridges_card.starred_tip"));
                                        }
                                        let tp = if b.transport.is_empty() { "—" } else { b.transport.as_str() };
                                        ui.add(egui::Label::new(mono(tp).color(palette.text_secondary)).truncate());
                                    });
                                });
                            });
});
                            row.col(|ui| { anim.paint(ui, row_idx, br_keys[row_idx], |ui| {
                                full(ui.add(egui::Label::new(mono(&b.addr).color(addr_col)).truncate()));
                            });
});
                            row.col(|ui| { anim.paint(ui, row_idx, br_keys[row_idx], |ui| {
                                let fp = if b.fp.is_empty() { "—" } else { b.fp.as_str() };
                                crate::ident::label(ui, palette, fp, 11.5, palette.text_primary);
                            });
});
                            row.col(|ui| { anim.paint(ui, row_idx, br_keys[row_idx], |ui| {
                                let added_ts = bh.map(|h| h.added_unix).filter(|&ts| ts > 0).unwrap_or(fallback_added_unix);
                                let lbl = fmt_unix_date(added_ts);
                                let r = ui
                                    .centered_and_justified(|ui| {
                                        ui.add(egui::Label::new(mono(&lbl).color(palette.text_secondary)).truncate())
                                    })
                                    .inner;
                                if added_ts > 0 {
                                    r.on_hover_text(fmt_unix_dt(added_ts));
                                }
                            });
});
                            row.col(|ui| { anim.paint(ui, row_idx, br_keys[row_idx], |ui| {
                                let last_ok = bh.map(|h| h.last_ok_unix).unwrap_or(0);
                                // The date alone where the time has no room.
                                let whole = fmt_unix_dt(last_ok);
                                let narrow = ui.available_width() < 110.0;
                                let lbl = if narrow { fmt_unix_date(last_ok) } else { whole.clone() };
                                let col = if last_ok > 0 { palette.text_primary } else { palette.text_secondary };
                                let r = ui.centered_and_justified(|ui| ui.add(egui::Label::new(mono(&lbl).color(col)).truncate())).inner;
                                if narrow && last_ok > 0 {
                                    r.on_hover_text(whole);
                                }
                            });
});
                            row.col(|ui| { anim.paint(ui, row_idx, br_keys[row_idx], |ui| {
                                // Failures in a row + last failure timestamp as Tor reported them.
                                let is_skipped = any_below_th
                                    && skip_threshold.is_some_and(|th| bh.is_some_and(|h| h.fail_streak >= th));
                                let (rt, fail_tip) = match bh {
                                    Some(h) if is_skipped && h.last_fail_unix > 0 => (
                                        mono(&format!("⊘ {} ({})", h.fail_streak, fmt_unix_short_dt(h.last_fail_unix)))
                                            .color(palette.status_err),
                                        Some(format!(
                                            "{}\n{}",
                                            crate::i18n::tr("settings.bridges_card.builtin_skipped_tip"),
                                            crate::trf!(
                                                "settings.bridges_card.col_last_fail_tip",
                                                dt = fmt_unix_dt(h.last_fail_unix)
                                            )
                                        )),
                                    ),
                                    Some(h) if is_skipped => (
                                        mono(&format!("⊘ {}", h.fail_streak)).color(palette.status_err),
                                        Some(crate::i18n::tr("settings.bridges_card.builtin_skipped_tip").to_string()),
                                    ),
                                    Some(h) if h.fail_streak > 0 && h.last_fail_unix > 0 => (
                                        mono(&format!("{} ({})", h.fail_streak, fmt_unix_short_dt(h.last_fail_unix)))
                                            .color(palette.status_warn),
                                        Some(crate::trf!(
                                            "settings.bridges_card.col_last_fail_tip",
                                            dt = fmt_unix_dt(h.last_fail_unix)
                                        )),
                                    ),
                                    Some(h) if h.fail_streak > 0 => (
                                        mono(&h.fail_streak.to_string()).color(palette.status_warn),
                                        None,
                                    ),
                                    Some(h) if h.last_fail_unix > 0 => (
                                        mono(&format!("0 ({})", fmt_unix_short_dt(h.last_fail_unix)))
                                            .color(palette.status_ok),
                                        Some(crate::trf!(
                                            "settings.bridges_card.col_last_fail_tip",
                                            dt = fmt_unix_dt(h.last_fail_unix)
                                        )),
                                    ),
                                    Some(_) => (mono("0").color(palette.status_ok), None),
                                    None => (mono("—").color(palette.text_secondary), None),
                                };
                                let r = ui
                                    .centered_and_justified(|ui| ui.add(egui::Label::new(rt).truncate()))
                                    .inner;
                                if let Some(tip) = fail_tip {
                                    r.on_hover_text(tip);
                                }
                            });
});
                            row.col(|ui| { anim.paint(ui, row_idx, br_keys[row_idx], |ui| {
                                let scroll_pad = if needs_vscroll { 16.0_f32 } else { 4.0_f32 };
                                if let Some(url) = tcp_core::metrics::bridge_metrics_url(&b.fp) {
                                    let btn_w = 24.0_f32;
                                    let gap_w = 4.0_f32;
                                    let text_w = (ui.available_width() - btn_w - gap_w - scroll_pad).max(20.0);
                                    let abbr = abbreviate_bridge_params_to_fit(
                                        ui,
                                        &b.params,
                                        (text_w - 2.0).max(16.0),
                                        palette.text_secondary,
                                    );
                                    ui.allocate_ui_with_layout(
                                        egui::vec2(text_w, 20.0),
                                        egui::Layout::left_to_right(egui::Align::Center),
                                        |ui| {
                                            // Strict clip at the boundary so long params never bleed behind 🔍.
                                            let clip = ui.max_rect().intersect(ui.clip_rect());
                                            ui.set_clip_rect(clip);
                                            let shown = param_heads(&b.params, abbr);
                                            let job = crate::ident::job(&shown, &egui::FontId::monospace(11.5), palette.text_secondary, palette.accent);
                                            full(ui.add(egui::Label::new(job).truncate()));
                                        },
                                    );
                                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                        ui.add_space(scroll_pad);
                                        let (btn_rect, btn_resp) = ui.allocate_exact_size(
                                            egui::vec2(btn_w, 20.0),
                                            egui::Sense::click(),
                                        );
                                        if ui.is_rect_visible(btn_rect) {
                                            let hov = !crate::widgets::hover_blocked_by_popup(ui)
                                                && ui.rect_contains_pointer(btn_rect);
                                            if hov {
                                                ui.painter().rect_filled(
                                                    btn_rect,
                                                    egui::CornerRadius::same(4),
                                                    palette.bg_control_hover,
                                                );
                                            }
                                            ui.painter().text(
                                                btn_rect.center(),
                                                egui::Align2::CENTER_CENTER,
                                                "🔍",
                                                egui::FontId::proportional(11.5),
                                                palette.text_primary,
                                            );
                                        }
                                        if btn_resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                                            crate::widgets::open_link(ui.ctx(), &url);
                                        }
                                    });
                                } else {
                                    let text_w = (ui.available_width() - scroll_pad).max(20.0);
                                    let abbr = abbreviate_bridge_params_to_fit(
                                        ui,
                                        &b.params,
                                        (text_w - 2.0).max(16.0),
                                        palette.text_secondary,
                                    );
                                    full(ui.add(egui::Label::new(mono(&abbr).color(palette.text_secondary)).truncate()));
                                }
                            });
});
                        });
                    });
            });
        list_height_handle(ui, palette, salt, tbl_avail, cur_h, max_h);
    });
}

/// Handle along the bottom of a list: drag to change its height, double-click for the
/// default one.
fn list_height_handle(ui: &mut Ui, palette: &FluentPalette, salt: &str, width: f32, mut cur_h: f32, max_h: f32) {
    let (bar_rect, _) = ui.allocate_exact_size(egui::vec2(width, 8.0), egui::Sense::hover());
    let bar_resp = ui.interact(bar_rect, Id::new((salt, "resize_bar")), egui::Sense::click_and_drag());
    let active = bar_resp.dragged() || (!crate::widgets::hover_blocked_by_popup(ui) && bar_resp.hovered());
    if bar_resp.dragged() {
        cur_h = (cur_h + bar_resp.drag_delta().y).clamp(66.0, 560.0);
    }
    if bar_resp.double_clicked() {
        cur_h = max_h;
    }
    ui.ctx().data_mut(|d| d.insert_temp(Id::new((salt, "tbl_h")), cur_h));
    if ui.is_rect_visible(bar_rect) {
        let line_col = if active { palette.accent } else { palette.border_subtle };
        let y = bar_rect.center().y;
        ui.painter().line_segment(
            [egui::pos2(bar_rect.left(), y), egui::pos2(bar_rect.right(), y)],
            egui::Stroke::new(if active { 2.0_f32 } else { 1.0_f32 }, line_col),
        );
        let pill = egui::Rect::from_center_size(bar_rect.center(), egui::vec2(32.0, 2.5));
        ui.painter().rect_filled(
            pill,
            egui::CornerRadius::same(2),
            if active { palette.accent } else { palette.text_secondary.gamma_multiply(0.55) },
        );
    }
    bar_resp
        .on_hover_cursor(egui::CursorIcon::ResizeVertical)
        .on_hover_text(crate::i18n::tr("settings.bridges_card.resize_tip"));
}

/// The fallback directories as a table like the bridge list: one column each for the
/// address, the fingerprint and the IPv6 address; the full line is in the hover text.
/// `list_date`: when the whole list was made; without it each entry has its own date.
fn render_fallback_rows(ui: &mut Ui, palette: &FluentPalette, rows: &[FallbackCols], salt: &str, max_h: f32, list_date: Option<i64>) {
    if rows.is_empty() {
        return;
    }
    const ROW_H: f32 = 22.0;
    const STATE_W: f32 = 52.0;
    const ADDR_W: f32 = 150.0;
    const DATE_W: f32 = 82.0;
    let cur_h = ui.ctx().data(|d| d.get_temp::<f32>(Id::new((salt, "tbl_h"))).unwrap_or(max_h)).clamp(66.0, 560.0);
    let states: std::sync::Arc<std::collections::HashMap<String, FallbackState>> =
        ui.ctx().data(|d| d.get_temp(Id::new(FALLBACK_STATE_ID))).unwrap_or_default();
    let added: std::collections::BTreeMap<String, i64> = ui.ctx().data(|d| d.get_temp(Id::new(FALLBACK_ADDED_ID))).unwrap_or_default();
    let mono = |s: &str, c: Color32| egui::Label::new(RichText::new(s).monospace().size(11.5).color(c)).truncate();
    let addr_col = if palette.dark { palette.accent.lerp_to_gamma(Color32::WHITE, 0.45) } else { palette.accent };
    egui::Frame::NONE.inner_margin(egui::Margin { left: 4, right: 0, top: 0, bottom: 4 }).show(ui, |ui| {
        let tbl_w = ui.available_width().max(180.0);
        // Room for the scroll bar beside the last column.
        let fixed = STATE_W + ADDR_W + DATE_W + 4.0 * ui.spacing().item_spacing.x + 16.0;
        let whole_fp = ui.painter().layout_no_wrap("0".repeat(40), egui::FontId::monospace(11.5), Color32::WHITE);
        let fp_full = whole_fp.size().x + 4.0;
        let (fp_w, v6_w) = fallback_fp_ipv6_widths(tbl_w - fixed, fp_full);
        let table_salt = format!("{salt}_{}", if v6_w.is_some() { "v6" } else { "narrow" });
        let mut table = crate::widgets::table_for_width(ui, &table_salt, tbl_w)
            .striped(true)
            .resizable(true)
            .auto_shrink([false, true])
            .min_scrolled_height(0.0)
            .max_scroll_height(cur_h)
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(Column::initial(STATE_W).at_least(40.0).clip(true))
            .column(Column::initial(ADDR_W).at_least(70.0).clip(true))
            .column(Column::initial(fp_w).at_least(70.0).clip(true))
            .column(Column::initial(DATE_W).at_least(64.0).clip(true).resizable(v6_w.is_some()));
        if let Some(w) = v6_w {
            table = table.column(Column::initial(w).at_least(70.0).clip(true).resizable(false));
        }
        let mut titles = vec!["settings.lists.col_state", "settings.bridges_card.col_address", "settings.bridges_card.col_fingerprint", if list_date.is_some() { "settings.lists.fb_col_list_date" } else { "settings.bridges_card.col_added" }];
        if v6_w.is_some() {
            titles.push("settings.lists.col_ipv6");
        }
        table
            .header(20.0, |mut h| {
                for key in titles {
                    h.col(|ui| {
                        ui.add(egui::Label::new(RichText::new(crate::i18n::tr(key)).size(11.5).color(palette.text_secondary)).truncate());
                    });
                }
            })
            .body(|mut body| {
                let keys: Vec<u64> = rows.iter().map(|r| crate::list_anim::key(&r.line)).collect();
                let mut anim = crate::list_anim::ListAnim::begin(
                    body.ui_mut().ctx(),
                    Id::new((salt, "anim")),
                    crate::list_anim::key(&keys),
                    0,
                    0,
                    ROW_H,
                    || keys.clone(),
                );
                anim.set_viewport(body.ui_mut());
                body.rows(ROW_H, rows.len(), |mut row| {
                    let i = row.index();
                    let b = &rows[i];
                    let whole = || RichText::new(&b.line).monospace();
                    let state = states.get(&b.line).copied().unwrap_or(FallbackState::Unknown);
                    row.col(|ui| {
                        anim.paint(ui, i, keys[i], |ui| {
                            let (text, tip) = state.texts();
                            let col = match state {
                                FallbackState::Usable => palette.status_ok,
                                FallbackState::Unknown => palette.text_secondary,
                                _ => palette.status_warn,
                            };
                            let r = ui.add(egui::Label::new(RichText::new(text).size(11.5).color(col)).truncate());
                            if let Some(tip) = tip {
                                r.on_hover_text(tip);
                            }
                        });
                    });
                    row.col(|ui| {
                        anim.paint(ui, i, keys[i], |ui| {
                            ui.add(mono(&b.addr, addr_col)).on_hover_text(whole());
                        });
                    });
                    row.col(|ui| {
                        anim.paint(ui, i, keys[i], |ui| {
                            crate::ident::label(ui, palette, &b.fp, 11.5, palette.text_primary);
                        });
                    });
                    row.col(|ui| {
                        anim.paint(ui, i, keys[i], |ui| {
                            let at = list_date.unwrap_or_else(|| added.get(&b.fp.to_ascii_uppercase()).copied().unwrap_or(0));
                            let r = ui.add(mono(&fmt_unix_date(at), palette.text_secondary));
                            if at > 0 {
                                let dt = fmt_unix_dt(at);
                                r.on_hover_text(match list_date {
                                    Some(_) => crate::trf!("settings.lists.fb_list_date_tip", dt = dt),
                                    None => crate::trf!("settings.lists.fb_added_tip", dt = dt),
                                });
                            }
                        });
                    });
                    if v6_w.is_some() {
                        row.col(|ui| {
                            anim.paint(ui, i, keys[i], |ui| {
                                let ipv6 = if b.ipv6.is_empty() { "—" } else { b.ipv6.as_str() };
                                ui.add(mono(ipv6, palette.text_secondary)).on_hover_text(whole());
                            });
                        });
                    }
                });
            });
        list_height_handle(ui, palette, salt, tbl_w, cur_h, max_h);
    });
}

/// Summary of a list on one line of width `max_w`: all entries when they fit, else as many
/// of the first ones as do (at least one). `text` words the summary for the number of
/// entries shown and their joined text.
fn entries_that_fit(items: &[String], max_w: f32, width: impl Fn(&str) -> f32, text: impl Fn(usize, &str) -> String) -> String {
    let Some(first) = items.first() else {
        return String::new();
    };
    let mut shown = first.clone();
    let mut best = text(1, &shown);
    for (i, item) in items.iter().enumerate().skip(1) {
        shown.push_str(", ");
        shown.push_str(item);
        let summary = text(i + 1, &shown);
        if width(&summary) <= max_w {
            best = summary;
        } else if width(&shown) > max_w {
            break;
        }
    }
    best
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn win11_hosts_style_list_row_core(
    ui: &mut Ui,
    palette: &FluentPalette,
    t: &Texts,
    id: Id,
    title: &str,
    items: &mut Vec<String>,
    enabled: Option<&mut bool>,
    routers: &[RouterInfo],
    entry_label: &str,
    entry_hint: &str,
    validation_hint: &str,
    split_commas: bool,
) -> bool {
    win11_hosts_style_list_row_core_ex(
        ui, palette, t, id, title, items, enabled, routers, entry_label, entry_hint, validation_hint, split_commas, false, None, "custom_br_tbl",
    )
}

/// `auto_toggle`: the switch is not clickable and follows the content (on while the
/// list has entries), as for the node lists, whose use is decided by the node
/// selection strategy and the Relays page.
#[allow(clippy::too_many_arguments)]
pub(crate) fn win11_hosts_style_list_row_core_ex(
    ui: &mut Ui,
    palette: &FluentPalette,
    t: &Texts,
    id: Id,
    title: &str,
    items: &mut Vec<String>,
    mut enabled: Option<&mut bool>,
    routers: &[RouterInfo],
    entry_label: &str,
    entry_hint: &str,
    validation_hint: &str,
    split_commas: bool,
    auto_toggle: bool,
    // Bridge lists: the starred entries (`bridges::bridge_key`). Turns on the star
    // buttons and drag ordering; starred entries stay first.
    mut pins: Option<&mut Vec<String>>,
    table_salt: &str,
) -> bool {
    if auto_toggle {
        if let Some(en) = enabled.as_deref_mut() {
            *en = !items.is_empty();
        }
    }
    let mut committed = false;
    // Several entries: "Manage" opens the list manager (single values say "Edit").
    let edit_lbl = crate::i18n::tr("settings.list.manage");
    let unset_lbl = crate::i18n::tr("settings.win11_text_setting_row_inner.not_set");
    // Node lists: how many entries are whole countries and how many single relays /
    // addresses.
    let n_cc = tcp_core::config::ListsConfig::countries_in(items).len();
    let looks_like_node_list = items.iter().any(|e| {
        let t = e.trim().trim_start_matches('$');
        n_cc > 0 || (t.len() == 40 && t.chars().all(|c| c.is_ascii_hexdigit()))
    });
    let mut summary = if items.is_empty() {
        unset_lbl.to_string()
    } else {
        let max_w = ui.available_width() - crate::widgets::edit_row_reserve(enabled.is_some());
        let painter = ui.painter();
        // Random texts count in their shortest form; the row then shows as much as fits.
        let width = |s: &str| painter.layout_no_wrap(crate::ident::shortest(s).text, egui::FontId::proportional(12.0), Color32::WHITE).size().x;
        let total = items.len();
        entries_that_fit(items, max_w, width, |n, shown| {
            if looks_like_node_list {
                let shown = if n < total { format!("{shown} …") } else { shown.to_string() };
                crate::trf!(
                    "settings.win11_hosts_style_list_row_core.node_list_counts",
                    shown = shown,
                    countries = n_cc,
                    nodes = total - n_cc,
                    total = total
                )
            } else if n < total {
                crate::trf!("settings.win11_hosts_style_list_row_core.entries", shown = shown, total = total)
            } else {
                shown.to_string()
            }
        })
    };
    // Bridge lines are shown one per line in aligned columns instead of joined text.
    // (Only lines with a transport or a fingerprint count, so port lists like
    // "*:443" keep the plain summary.)
    let bridge_rows: Vec<BridgeCols> = items
        .iter()
        .filter_map(|l| BridgeCols::parse(l))
        .filter(|b| !b.transport.is_empty() || !b.fp.is_empty())
        .collect();
    let as_bridges = !items.is_empty() && bridge_rows.len() == items.len();
    let fallback_rows: Vec<FallbackCols> = items.iter().filter_map(|l| FallbackCols::parse(l)).collect();
    let as_fallbacks = !items.is_empty() && fallback_rows.len() == items.len();
    if as_bridges || as_fallbacks {
        summary.clear();
    }
    let draft_id = id.with("hosts_draft");
    let search_id = id.with("hosts_search");
    let sub_id = id.with("hosts_sub");

    let edit_clicked = match enabled.as_deref_mut() {
        Some(en) if auto_toggle => crate::widgets::fluent_setting_status_edit_row(ui, palette, id.with("btn"), title, &summary, edit_lbl, *en),
        Some(en) => fluent_setting_togglable_edit_row(ui, palette, id.with("btn"), title, &summary, edit_lbl, en),
        None => fluent_setting_edit_row(ui, palette, id.with("btn"), title, &summary, edit_lbl),
    };
    if as_bridges {
        let shown_pins: Vec<String> = pins.as_deref().cloned().unwrap_or_default();
        render_bridge_rows(ui, palette, &bridge_rows, table_salt, 6.0 * 22.0, &shown_pins, 0, None);
    } else if as_fallbacks {
        render_fallback_rows(ui, palette, &fallback_rows, "custom_fb_tbl", 6.0 * 22.0, None);
    }
    let pins_id = id.with("hosts_pins");
    if edit_clicked {
        let cur_pins: Vec<String> = pins.as_deref().cloned().unwrap_or_default();
        ui.ctx().data_mut(|d| {
            d.insert_temp(pins_id, cur_pins);
            d.insert_temp(draft_id, Some(items.clone()));
            d.insert_temp(search_id, String::new());
            d.insert_temp::<Option<(Option<usize>, String)>>(sub_id, None);
        });
    }

    if let Some(mut draft) = ui.ctx().data(|d| d.get_temp::<Option<Vec<String>>>(draft_id).flatten()) {
        let mut search = ui
            .ctx()
            .data(|d| d.get_temp::<String>(search_id))
            .unwrap_or_default();
        let mut sub_state = ui
            .ctx()
            .data(|d| d.get_temp::<Option<(Option<usize>, String)>>(sub_id))
            .flatten();
        let mut main_action: Option<bool> = None;
        let pinning = pins.is_some();
        let mut draft_pins: Vec<String> = if pinning {
            ui.ctx().data(|d| d.get_temp::<Vec<String>>(pins_id)).unwrap_or_default()
        } else {
            Vec::new()
        };
        let is_pin = |line: &str, pins: &[String]| tcp_core::bridges::is_pinned(line, pins);

        let dlg_title = crate::trf!("settings.list.manage_title", title = title);
        fluent_content_dialog(
            ui.ctx(),
            palette,
            id.with("dlg"),
            &dlg_title,
            620.0,
            |ui| {
                // PowerToys Hosts Editor style toolbar
                ui.horizontal(|ui| {
                    if fluent_flat_text_button(
                        ui,
                        palette,
                        id.with("add_btn"),
                        Some("+"),
                        crate::i18n::tr("settings.win11_hosts_style_list_row_core.new_entry"),
                    )
                    .clicked()
                    {
                        sub_state = Some((None, String::new()));
                    }
                    ui.add_space(6.0);
                    let count = crate::trf!("settings.win11_hosts_style_list_row_core.entries_2", a0 = draft.len());
                    let at_end = crate::widgets::text_width(ui, &count, 12.0)
                        + crate::widgets::flat_button_width(ui, Some("🗑"), crate::i18n::tr("settings.win11_hosts_style_list_row_core.clear_all"));
                    let search_w = (ui.available_width() - at_end - 8.0 - 3.0 * ui.spacing().item_spacing.x).clamp(80.0, 180.0);
                    fluent_text_edit(
                        ui,
                        palette,
                        &mut search,
                        crate::i18n::tr("settings.win11_hosts_style_list_row_core.filter_entries"),
                        false,
                        search_w,
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if fluent_flat_text_button(
                            ui,
                            palette,
                            id.with("clear_all"),
                            Some("🗑"),
                            crate::i18n::tr("settings.win11_hosts_style_list_row_core.clear_all"),
                        )
                        .clicked()
                        {
                            draft.clear();
                        }
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new(count)
                            .size(12.0)
                            .color(palette.text_secondary),
                        );
                    });
                });
                ui.add_space(8.0);
                fluent_card_divider(ui, palette);
                ui.add_space(4.0);

                let q = search.trim().to_ascii_lowercase();
                let matches: Vec<usize> = draft
                    .iter()
                    .enumerate()
                    .filter(|(_, item)| q.is_empty() || item.to_ascii_lowercase().contains(&q))
                    .map(|(idx, _)| idx)
                    .collect();

                let mut delete_idx: Option<usize> = None;
                let mut toggle_pin: Option<usize> = None;
                let mut move_req: Option<(usize, usize)> = None;
                let can_drag = pinning && q.is_empty();
                egui::ScrollArea::vertical()
                    .id_salt(id.with("scroll"))
                    .min_scrolled_height(360.0)
                    .max_height(420.0)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        if matches.is_empty() {
                            ui.add_space(24.0);
                            ui.centered_and_justified(|ui| {
                                ui.label(
                                    RichText::new(if draft.is_empty() {
                                        crate::i18n::tr("settings.win11_hosts_style_list_row_core.no_entries_yet_click_new_entry")
                                    } else { crate::i18n::tr("settings.win11_hosts_style_list_row_core.no_entries_match_current_filter") })
                                    .size(13.0)
                                    .color(palette.text_secondary),
                                );
                            });
                        } else {
                            for idx in matches {
                                let item_val = draft[idx].clone();
                                let clean_fp = item_val.trim().trim_start_matches('$');
                                let matched_router = if clean_fp.len() >= 16 {
                                    routers.iter().find(|r| r.fingerprint.eq_ignore_ascii_case(clean_fp))
                                } else {
                                    None
                                };
                                let row_id = id.with(("row", idx));
                                let was_hov = ui
                                    .ctx()
                                    .data(|d| d.get_temp::<bool>(row_id).unwrap_or(false));
                                let row_fill = if was_hov {
                                    palette.bg_control_hover
                                } else {
                                    egui::Color32::TRANSPARENT
                                };
                                let row_resp = egui::Frame::NONE
                                    .fill(row_fill)
                                    .corner_radius(egui::CornerRadius::same(6))
                                    .inner_margin(egui::Margin::symmetric(8, 5))
                                    .show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        ui.horizontal(|ui| {
                                            let mut left_w: f32 = if matched_router.is_some() { 260.0 } else { 440.0 };
                                            if pinning {
                                                left_w -= 52.0;
                                                if can_drag {
                                                    ui.dnd_drag_source(id.with(("drag", idx)), idx, |ui| {
                                                        ui.style_mut().interaction.selectable_labels = false;
                                                        ui.label(RichText::new("⠿").size(16.0).color(palette.text_secondary));
                                                    })
                                                    .response
                                                    .on_hover_text(crate::i18n::tr("settings.bridges_card.drag_reorder"))
                                                    .on_hover_cursor(egui::CursorIcon::Grab);
                                                } else {
                                                    ui.add_space(14.0);
                                                }
                                                let starred = is_pin(&item_val, &draft_pins);
                                                let (glyph, tip) = if starred {
                                                    ("★", crate::i18n::tr("settings.bridges_card.unstar"))
                                                } else {
                                                    ("☆", crate::i18n::tr("settings.bridges_card.star"))
                                                };
                                                let star_col = if starred { palette.status_warn } else { palette.text_secondary };
                                                let r = ui.add(
                                                    egui::Label::new(RichText::new(glyph).size(15.0).color(star_col))
                                                        .selectable(false)
                                                        .sense(egui::Sense::click()),
                                                );
                                                if r.clicked() {
                                                    toggle_pin = Some(idx);
                                                }
                                                r.on_hover_text(tip).on_hover_cursor(egui::CursorIcon::PointingHand);
                                            }
                                            // The two buttons at the end keep their place.
                                            const BUTTONS_W: f32 = 130.0;
                                            let info_w = if matched_router.is_some() { 110.0 } else { 0.0 };
                                            left_w = left_w.min(ui.available_width() - BUTTONS_W - info_w).max(80.0);
                                            ui.allocate_ui_with_layout(
                                                egui::vec2(left_w, 22.0),
                                                egui::Layout::left_to_right(egui::Align::Center),
                                                |ui| {
                                                    crate::ident::label(ui, palette, &item_val, 12.5, palette.text_primary);
                                                },
                                            );
                                            if let Some(r) = matched_router {
                                                ui.add_space(6.0);
                                                if !r.country_code.is_empty() {
                                                    draw_country_flag(ui, &r.country_code);
                                                }
                                                let ip_s = r.ipv4.map(|ip| ip.to_string()).unwrap_or_default();
                                                let info_s = if ip_s.is_empty() {
                                                    r.nickname.clone()
                                                } else {
                                                    format!("{} ({ip_s})", r.nickname)
                                                };
                                                let space = (ui.available_width() - BUTTONS_W).max(0.0);
                                                ui.allocate_ui_with_layout(egui::vec2(space, 22.0), egui::Layout::left_to_right(egui::Align::Center), |ui| {
                                                    ui.add(egui::Label::new(RichText::new(info_s).size(12.0).color(palette.text_secondary)).truncate());
                                                });
                                            }
                                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                                if fluent_flat_text_button(
                                                    ui,
                                                    palette,
                                                    id.with(("del", idx)),
                                                    None,
                                                    "🗑",
                                                )
                                                .on_hover_text(crate::i18n::tr("settings.win11_hosts_style_list_row_core.delete"))
                                                .clicked()
                                                {
                                                    delete_idx = Some(idx);
                                                }
                                                if fluent_flat_text_button(
                                                    ui,
                                                    palette,
                                                    id.with(("edit_item", idx)),
                                                    None,
                                                    "✏",
                                                )
                                                .on_hover_text(crate::i18n::tr("settings.win11_hosts_style_list_row_core.edit_entry"))
                                                .clicked()
                                                {
                                                    sub_state = Some((Some(idx), item_val.clone()));
                                                }
                                            });
                                        });
                                    })
                                    .response;
                                if can_drag {
                                    if let (Some(pointer), Some(src)) =
                                        (ui.input(|i| i.pointer.interact_pos()), row_resp.dnd_hover_payload::<usize>())
                                    {
                                        let rect = row_resp.rect;
                                        let before = pointer.y < rect.center().y;
                                        let y = if before { rect.top() - 1.0 } else { rect.bottom() + 1.0 };
                                        if *src != idx {
                                            ui.painter().hline(rect.x_range(), y, egui::Stroke::new(2.0_f32, palette.accent));
                                        }
                                        if let Some(src) = row_resp.dnd_release_payload::<usize>() {
                                            move_req = Some((*src, if before { idx } else { idx + 1 }));
                                        }
                                    }
                                }
                                ui.ctx().data_mut(|d| d.insert_temp(row_id, row_resp.hovered()));
                            }
                        }
                    });
                if let Some(rm) = delete_idx {
                    draft.remove(rm);
                }
                if let Some(i) = toggle_pin {
                    if let Some(k) = draft.get(i).and_then(|l| tcp_core::bridges::bridge_key(l)) {
                        if let Some(pos) = draft_pins.iter().position(|p| *p == k) {
                            draft_pins.remove(pos);
                        } else {
                            draft_pins.push(k);
                        }
                    }
                }
                if let Some((from, to)) = move_req {
                    if from < draft.len() {
                        // Starred entries stay in front of the others: a drop past the
                        // boundary lands at the end (or start) of the entry's own group.
                        let line = draft.remove(from);
                        let to = if to > from { to - 1 } else { to };
                        let n_pinned = draft.iter().filter(|l| is_pin(l, &draft_pins)).count();
                        let to = if is_pin(&line, &draft_pins) { to.min(n_pinned) } else { to.max(n_pinned) };
                        draft.insert(to.min(draft.len()), line);
                    }
                }
                if pinning {
                    draft = tcp_core::bridges::pinned_first(std::mem::take(&mut draft), &draft_pins);
                }
            },
            |ui| {
                if let Some(res) = win11_dialog_footer_buttons(ui, palette, id, t.btn_save, t.btn_cancel) {
                    main_action = Some(res);
                }
            },
        );

        // Nested Add/Edit Item dialog (PowerToys Hosts "新增項目" style)
        if let Some((edit_idx, mut entry_text)) = sub_state.clone() {
            let mut sub_commit = false;
            let mut sub_close = false;
            let trimmed = entry_text.trim();
            let valid = !trimmed.is_empty()
                && !trimmed
                    .chars()
                    .any(|c| c.is_control() && c != '\n' && c != '\r' && c != '\t');
            let sub_title = if edit_idx.is_some() {
                crate::i18n::tr("settings.win11_hosts_style_list_row_core.edit_entry_2")
            } else { crate::i18n::tr("settings.win11_hosts_style_list_row_core.new_entry") };
            fluent_top_dialog(
                ui.ctx(),
                palette,
                id.with("sub_dlg"),
                sub_title,
                460.0,
                |ui| {
                    let display_label = if edit_idx.is_some() {
                        let mut s = entry_label.to_string();
                        for pat in [
                            " (可一次貼上多行)",
                            "（可一次貼上多行）",
                            "(可一次貼上多行)",
                            " (paste multiple lines)",
                            "(paste multiple lines)",
                        ] {
                            s = s.replace(pat, "");
                        }
                        s
                    } else {
                        entry_label.to_string()
                    };
                    ui.label(RichText::new(display_label).size(13.5).color(palette.text_primary));
                    ui.add_space(4.0);
                    if !split_commas && edit_idx.is_none() {
                        ui.add(
                            egui::TextEdit::multiline(&mut entry_text)
                                .desired_rows(4)
                                .desired_width(ui.available_width())
                                .hint_text(entry_hint),
                        );
                    } else {
                        fluent_text_edit(ui, palette, &mut entry_text, entry_hint, false, ui.available_width());
                    }
                    if !valid {
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(format!("⚠ {validation_hint}"))
                                .size(12.0)
                                .color(palette.status_warn),
                        );
                    }
                },
                |ui| {
                    let confirm_lbl = if edit_idx.is_some() {
                        crate::i18n::tr("settings.win11_hosts_style_list_row_core.apply")
                    } else { crate::i18n::tr("settings.win11_hosts_style_list_row_core.add") };
                    ui.horizontal(|ui| {
                        let btn_w = 136.0;
                        let gap = 12.0;
                        let pad = ((ui.available_width() - (btn_w * 2.0 + gap)) * 0.5).max(0.0);
                        ui.add_space(pad);
                        ui.add_enabled_ui(valid, |ui| {
                            if fluent_button(ui, palette, id.with("sub_ok"), confirm_lbl, btn_w).clicked() {
                                sub_commit = true;
                                sub_close = true;
                            }
                        });
                        ui.add_space(gap);
                        if fluent_button(ui, palette, id.with("sub_cancel"), t.btn_cancel, btn_w).clicked() {
                            sub_close = true;
                        }
                    });
                },
            );
            if sub_commit && valid {
                if let Some(i) = edit_idx {
                    if let Some(slot) = draft.get_mut(i) {
                        let new_line = entry_text.trim().to_string();
                        // An edited starred entry stays starred.
                        if let (Some(old), Some(new)) =
                            (tcp_core::bridges::bridge_key(slot), tcp_core::bridges::bridge_key(&new_line))
                        {
                            if let Some(p) = draft_pins.iter_mut().find(|p| **p == old) {
                                *p = new;
                            }
                        }
                        *slot = new_line;
                    }
                } else {
                    let iter: Box<dyn Iterator<Item = &str>> = if split_commas {
                        Box::new(entry_text.split([',', '\n', '\r']))
                    } else {
                        Box::new(entry_text.lines())
                    };
                    for part in iter {
                        let p = part.trim();
                        if !p.is_empty() && !draft.iter().any(|x| x.eq_ignore_ascii_case(p)) {
                            draft.push(p.to_string());
                        }
                    }
                }
            }
            if sub_close {
                sub_state = None;
            } else {
                sub_state = Some((edit_idx, entry_text));
            }
        }

        match main_action {
            Some(true) => {
                let mut deduped = Vec::new();
                for entry in draft {
                    let s = entry.trim().to_string();
                    if !s.is_empty() && !deduped.iter().any(|x: &String| x.eq_ignore_ascii_case(&s)) {
                        deduped.push(s);
                    }
                }
                if let Some(pins) = pins.take() {
                    let keys: std::collections::BTreeSet<String> =
                        deduped.iter().filter_map(|l| tcp_core::bridges::bridge_key(l)).collect();
                    draft_pins.retain(|k| keys.contains(k));
                    draft_pins.sort();
                    draft_pins.dedup();
                    deduped = tcp_core::bridges::pinned_first(deduped, &draft_pins);
                    *pins = draft_pins.clone();
                }
                *items = deduped;
                if auto_toggle {
                    if let Some(en) = enabled.as_mut() {
                        **en = !items.is_empty();
                    }
                }
                committed = true;
                ui.ctx().data_mut(|d| {
                    d.insert_temp::<Option<Vec<String>>>(draft_id, None);
                    d.insert_temp::<Option<(Option<usize>, String)>>(sub_id, None);
                });
            }
            Some(false) => {
                ui.ctx().data_mut(|d| {
                    d.insert_temp::<Option<Vec<String>>>(draft_id, None);
                    d.insert_temp::<Option<(Option<usize>, String)>>(sub_id, None);
                });
            }
            None => {
                ui.ctx().data_mut(|d| {
                    d.insert_temp(draft_id, Some(draft));
                    d.insert_temp(pins_id, draft_pins);
                    d.insert_temp(search_id, search);
                    d.insert_temp(sub_id, sub_state);
                });
            }
        }
    }
    committed
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn win11_hosts_style_list_row(
    ui: &mut Ui,
    palette: &FluentPalette,
    t: &Texts,
    id: Id,
    title: &str,
    items: &mut Vec<String>,
    enabled: &mut bool,
    routers: &[RouterInfo],
    entry_label: &str,
    entry_hint: &str,
    validation_hint: &str,
) {
    win11_hosts_style_list_row_core_ex(
        ui,
        palette,
        t,
        id,
        title,
        items,
        Some(enabled),
        routers,
        entry_label,
        entry_hint,
        validation_hint,
        true,
        true,
        None,
        "custom_br_tbl",
    );
}

/// Editable spare-queue row on the Bridges source card (expands into an inline table and
/// opens the Win11 list manager modal on Edit/Manage). Returns `Some(updated)` when saved.
pub(crate) fn render_bridge_queue_row(
    ui: &mut Ui,
    palette: &FluentPalette,
    t: &Texts,
    title: &str,
    queue_lines: &[String],
    max_queue: usize,
) -> Option<Vec<String>> {
    let mut items = queue_lines.to_vec();
    let row_title = crate::trf!(
        "settings.bridges_card.queue_title_count",
        title = title,
        count = items.len(),
        max = max_queue
    );
    if win11_hosts_style_list_row_core_ex(
        ui,
        palette,
        t,
        Id::new("net_bridge_queue_list"),
        &row_title,
        &mut items,
        None,
        &[],
        crate::i18n::tr("settings.bridges_card.bridge_line"),
        "obfs4 1.2.3.4:443 FINGERPRINT cert=... iat-mode=0",
        crate::i18n::tr("settings.bridges_card.please_enter_non_empty_bridge_line"),
        false,
        false,
        None,
        "queue_br_tbl",
    ) {
        Some(items)
    } else {
        None
    }
}

#[derive(Debug, Clone)]
pub struct HsDescLogEntry {
    pub time: String,
    pub action: String,
    pub address: String,
    pub reason: Option<String>,
}

pub struct SettingsViewParams<'a> {
    pub t: &'a Texts,
    /// Open second-level page of General / Network (None: the first level).
    pub sub: &'a mut Option<SettingsSub>,
    /// Tor Browser found (path), shown in the address book card of the General page.
    pub tor_browser: Option<String>,
    pub cfg: &'a mut AppConfig,
    pub tor_data_dir: &'a Path,
    pub routers: &'a [RouterInfo],
    pub circuits: &'a HashMap<String, CircuitInfo>,
    pub hs_desc_logs: &'a [HsDescLogEntry],
    pub hs_prom_metrics: Option<&'a HsPrometheusMetrics>,
    /// Why the last MetricsPort read failed (None = ok / not tried yet).
    pub hs_prom_error: Option<&'a str>,
    pub bridges_text: &'a mut String,
    pub moat: &'a mut MoatView,
    pub fallback: &'a FallbackView,
    pub builtin_cache: &'a tcp_core::moat::BuiltinBridgesCache,
    pub onion_draft: &'a mut OnionAuthDraft,
    pub upnp_status: &'a mut String,
    /// The relay's live state from tor's STATUS_SERVER events.
    pub server_live: &'a crate::live_status::ServerLive,
    /// Temporary onion services, whether one is being added, and a client private key
    /// to show once (service id, key).
    pub ephemeral: &'a [tcp_core::ephemeral::EphemeralService],
    pub ephemeral_busy: bool,
    pub ephemeral_new_key: Option<(&'a str, &'a str)>,
    pub tor_running: bool,
    /// Onionoo relay data state (Network › Relay scanning).
    pub onionoo: crate::views::monitor::OnionooView,
    pub port_conflicts: &'a mut Vec<(String, u16, String)>,
    pub server_check_running: bool,
    pub server_check_report: Option<&'a ServerSelfCheckReport>,
    pub bridge_cache_len: usize,
    pub bridge_queue: &'a [String],
    pub bridge_file_status: &'a str,
    /// `(code, display name)` of built-in and custom languages.
    pub languages: &'a [(String, String)],
    pub translations_dir: &'a str,
    pub translations_report: &'a [String],
    /// No local GeoIP database: country entries in the lists do nothing.
    pub geoip_missing: bool,
    /// What the connection assist uses for this run only (None: nothing).
    pub assist_bridges: Option<String>,
}

/// Renders the pinned title + breadcrumb bar for `General` / `Network` pages above the scroll area.
pub(crate) fn render_settings_header(
    ui: &mut Ui,
    palette: &FluentPalette,
    t: &Texts,
    page: NavPage,
    sub: &mut Option<SettingsSub>,
) {
    let title = match page {
        NavPage::General => t.title_general,
        _ => t.title_network,
    };
    settings_breadcrumb(ui, palette, t, title, sub);
}

/// Windows 11 Settings style header: "Section › Sub-page"; the section name returns to
/// the first level.
fn settings_breadcrumb(
    ui: &mut Ui,
    palette: &FluentPalette,
    t: &Texts,
    title: &str,
    sub: &mut Option<SettingsSub>,
) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        // No back arrow (as in Windows 11 Settings): the section name goes up a level.
        let parent_col = if sub.is_some() { palette.text_secondary } else { palette.text_primary };
        let parent = ui.add(
            egui::Label::new(RichText::new(title).size(22.0).strong().color(parent_col)).sense(egui::Sense::click()),
        );
        if let Some(cur) = *sub {
            if parent.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                *sub = None;
            }
            if let Some(mid) = cur.parent() {
                ui.label(RichText::new("›").size(22.0).color(palette.text_secondary));
                let r = ui.add(
                    egui::Label::new(RichText::new(mid.title(t)).size(22.0).strong().color(palette.text_secondary))
                        .sense(egui::Sense::click()),
                );
                if r.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                    *sub = Some(mid);
                }
            }
            ui.label(RichText::new("›").size(22.0).color(palette.text_secondary));
            ui.add(egui::Label::new(RichText::new(cur.title(t)).size(22.0).strong()).truncate());
        }
    });
}

/// First-level card that opens a sub-page: icon, title, summary and a ">" chevron.
fn settings_nav_card(ui: &mut Ui, palette: &FluentPalette, id: Id, icon: &str, title: &str, desc: &str) -> bool {
    let w = crate::widgets::page_content_width(ui.ctx()).map(|pw| ui.available_width().min(pw)).unwrap_or_else(|| ui.available_width());
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(w, 64.0), egui::Sense::click());
    crate::widgets::search_note(ui, title, rect);
    let hover_t = crate::motion::animate_bool_ease_in_out(ui.ctx(), id.with("h"), resp.hovered());
    if ui.is_rect_visible(rect) {
        let fill = crate::widgets::lerp_color(palette.bg_card, palette.bg_control_hover, hover_t);
        let p = ui.painter();
        p.rect_filled(rect, egui::CornerRadius::same(8), fill);
        p.text(
            egui::pos2(rect.left() + 28.0, rect.center().y),
            egui::Align2::CENTER_CENTER,
            icon,
            egui::FontId::proportional(20.0),
            palette.text_primary,
        );
        let tx = rect.left() + 56.0;
        p.text(
            egui::pos2(tx, rect.center().y - 9.0),
            egui::Align2::LEFT_CENTER,
            title,
            egui::FontId::proportional(14.5),
            palette.text_primary,
        );
        let desc_g = p.layout(desc.to_string(), egui::FontId::proportional(12.0), palette.text_secondary, rect.width() - 56.0 - 48.0);
        let line = desc_g.rows.first().map(|r| r.rect.height()).unwrap_or(14.0);
        let desc_g = if desc_g.rows.len() > 1 {
            // One line only: cut with an ellipsis.
            let mut job = egui::text::LayoutJob::simple_singleline(desc.to_string(), egui::FontId::proportional(12.0), palette.text_secondary);
            job.wrap = egui::text::TextWrapping::truncate_at_width(rect.width() - 56.0 - 48.0);
            p.layout_job(job)
        } else {
            desc_g
        };
        p.galley(egui::pos2(tx, rect.center().y + 10.0 - line * 0.5), desc_g, palette.text_secondary);
        let cx = rect.right() - 24.0;
        let cy = rect.center().y;
        let st = egui::Stroke::new(1.5_f32, palette.text_secondary);
        p.line_segment([egui::pos2(cx - 3.0, cy - 6.0), egui::pos2(cx + 3.0, cy)], st);
        p.line_segment([egui::pos2(cx + 3.0, cy), egui::pos2(cx - 3.0, cy + 6.0)], st);
    }
    resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked()
}

/// Applies balanced Tor defaults across all Network & Transport tuning options while preserving
/// local ports, upstream proxy configuration, and bridge lists.
pub fn apply_network_preset_default(cfg: &mut AppConfig) {
    let def_net = tcp_core::config::NetworkConfig::default();
    let def_lists = tcp_core::config::ListsConfig::default();
    let def_scan = tcp_core::config::ScannerConfig::default();

    let n = &mut cfg.network;
    n.hardware_accel = def_net.hardware_accel;
    n.control_bind_loopback_only = def_net.control_bind_loopback_only;
    n.control_auth_mode = def_net.control_auth_mode;
    n.control_password_fixed = def_net.control_password_fixed;
    n.automap_hosts_on_resolve = def_net.automap_hosts_on_resolve;
    n.reachable_addresses = def_net.reachable_addresses;
    n.auto_rotate_circuits = def_net.auto_rotate_circuits;
    n.auto_rotate_interval_secs = def_net.auto_rotate_interval_secs;
    n.max_circuit_dirtiness = def_net.max_circuit_dirtiness;
    n.new_circuit_period = def_net.new_circuit_period;
    n.socks_timeout = def_net.socks_timeout;
    n.circuit_build_timeout = def_net.circuit_build_timeout;
    n.learn_circuit_build_timeout = def_net.learn_circuit_build_timeout;
    n.enforce_distinct_subnets = def_net.enforce_distinct_subnets;
    n.strict_nodes = def_net.strict_nodes;
    n.conflux_enabled = def_net.conflux_enabled;
    n.conflux_client_ux = def_net.conflux_client_ux;
    n.connection_padding = def_net.connection_padding;
    n.reduced_connection_padding = def_net.reduced_connection_padding;
    n.circuit_padding = def_net.circuit_padding;
    n.reduced_circuit_padding = def_net.reduced_circuit_padding;
    n.client_use_ipv4 = def_net.client_use_ipv4;
    n.client_use_ipv6 = def_net.client_use_ipv6;
    n.client_prefer_ipv6_orport = def_net.client_prefer_ipv6_orport;
    n.bandwidth_rate_kb = def_net.bandwidth_rate_kb;
    n.bandwidth_burst_kb = def_net.bandwidth_burst_kb;
    n.use_entry_guards = def_net.use_entry_guards;
    n.num_primary_guards = def_net.num_primary_guards;
    n.num_entry_guards = def_net.num_entry_guards;
    n.guard_lifetime_days = def_net.guard_lifetime_days;
    n.paths_needed_to_build_circuits = def_net.paths_needed_to_build_circuits;
    n.isolate_by_app = def_net.isolate_by_app;
    n.socks_isolate_dest_addr = def_net.socks_isolate_dest_addr;
    n.socks_isolate_dest_port = def_net.socks_isolate_dest_port;
    n.socks_isolate_socks_auth = def_net.socks_isolate_socks_auth;
    n.socks_keepalive_isolate_socks_auth = def_net.socks_keepalive_isolate_socks_auth;
    n.socks_isolate_client_addr = def_net.socks_isolate_client_addr;
    n.socks_isolate_client_protocol = def_net.socks_isolate_client_protocol;
    n.socks_onion_mode = def_net.socks_onion_mode;
    n.socks_no_dns_request = def_net.socks_no_dns_request;
    n.socks_ipv4_traffic = def_net.socks_ipv4_traffic;
    n.socks_ipv6_traffic = def_net.socks_ipv6_traffic;
    n.socks_prefer_ipv6 = def_net.socks_prefer_ipv6;
    n.socks_no_prefer_ipv6_automap = def_net.socks_no_prefer_ipv6_automap;
    n.socks_prefer_socks_no_auth = def_net.socks_prefer_socks_no_auth;
    n.socks_extended_errors = def_net.socks_extended_errors;
    n.safe_socks = def_net.safe_socks;
    n.test_socks = def_net.test_socks;
    n.warn_plaintext_ports = def_net.warn_plaintext_ports;
    n.reject_plaintext_ports = def_net.reject_plaintext_ports;
    n.socks_policy = def_net.socks_policy;
    n.client_only = def_net.client_only;
    n.max_client_circuits_pending = def_net.max_client_circuits_pending;
    n.disable_network = def_net.disable_network;
    n.dormant_on_first_startup = def_net.dormant_on_first_startup;
    n.dormant_timeout_enabled = def_net.dormant_timeout_enabled;
    n.dormant_client_timeout = def_net.dormant_client_timeout;
    n.dormant_timeout_disabled_by_idle_streams = def_net.dormant_timeout_disabled_by_idle_streams;
    n.dormant_canceled_by_startup = def_net.dormant_canceled_by_startup;

    cfg.lists.vanguards_lite_enabled = def_lists.vanguards_lite_enabled;
    cfg.scanner.allow_scan_with_bridges = def_scan.allow_scan_with_bridges;
    cfg.scanner.auto_scan_new_nodes = def_scan.auto_scan_new_nodes;
}

/// Applies maximum-security Network & Transport hardening while preserving local ports,
/// upstream proxy configuration, and bridge lists.
pub fn apply_network_preset_max_security(cfg: &mut AppConfig) {
    apply_network_preset_default(cfg);
    let n = &mut cfg.network;
    n.connection_padding = AutoBool::Enabled;
    n.reduced_connection_padding = false;
    n.circuit_padding = true;
    n.reduced_circuit_padding = false;
    n.socks_isolate_dest_addr = true;
    n.socks_isolate_dest_port = true;
    n.socks_isolate_socks_auth = true;
    n.socks_isolate_client_addr = true;
    n.socks_isolate_client_protocol = true;
    n.socks_prefer_socks_no_auth = false;
    n.safe_socks = true;
    n.test_socks = true;
    n.warn_plaintext_ports = "23,109,110,143".to_string();
    n.reject_plaintext_ports = "23,109,110,143".to_string();
    n.client_use_ipv6 = false;
    n.client_prefer_ipv6_orport = AutoBool::Disabled;
    n.socks_ipv6_traffic = false;
    n.socks_prefer_ipv6 = false;
    cfg.lists.vanguards_lite_enabled = true;
    cfg.scanner.allow_scan_with_bridges = false;
    cfg.scanner.auto_scan_new_nodes = false;
}

#[inline(never)]
pub fn render_settings_page(
    ui: &mut Ui,
    palette: &FluentPalette,
    page: NavPage,
    p: SettingsViewParams<'_>,
) -> Option<SettingsAction> {
    let mut action = None;
    match page {
        NavPage::General | NavPage::Network => {
            match *p.sub {
                None => {
                    if page == NavPage::Network {
                        fluent_card(ui, palette, |ui| {
                            crate::reflow::wrapped(ui, |ui| {
                                ui.spacing_mut().interact_size.y = 28.0;
                                crate::widgets::title_hint(
                                    ui,
                                    palette,
                                    crate::i18n::tr("settings.network.preset_label"),
                                    14.0,
                                    true,
                                    crate::i18n::tr("settings.network.preset_hint"),
                                );
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if fluent_button(
                                        ui,
                                        palette,
                                        Id::new("net_preset_max_sec"),
                                        crate::i18n::tr("settings.network.preset_max_security"),
                                        115.0,
                                    )
                                    .clicked()
                                    {
                                        apply_network_preset_max_security(p.cfg);
                                        action = Some(SettingsAction::ApplyNetworkPreset(true));
                                    }
                                    if fluent_button(
                                        ui,
                                        palette,
                                        Id::new("net_preset_default"),
                                        crate::i18n::tr("settings.network.preset_default"),
                                        90.0,
                                    )
                                    .clicked()
                                    {
                                        apply_network_preset_default(p.cfg);
                                        action = Some(SettingsAction::ApplyNetworkPreset(false));
                                    }
                                });
                            });
                        });
                        ui.add_space(6.0);
                    }
                    // First level: the main settings of the section, then one card per
                    // sub-page, then the small sections shown in place.
                    for &sub in SettingsSub::of(page) {
                        if settings_nav_card(ui, palette, Id::new(("settings_nav", sub as u8)), sub.icon(), sub.title(p.t), sub.desc()) {
                            *p.sub = Some(sub);
                        }
                        ui.add_space(4.0);
                    }
                    if page == NavPage::Network {
                        // Few settings: shown on the first level directly.
                        ui.add_space(6.0);
                        if let Some(a) = render_network(ui, palette, p.t, p.cfg, p.port_conflicts, SettingsSub::Proxy, None) {
                            action = Some(a);
                        }
                        ui.add_space(6.0);
                        fluent_card(ui, palette, |ui| {
                            fluent_section_heading(
                                ui,
                                palette,
                                crate::i18n::tr("settings.network.grp_diagnostics"),
                            );
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                ui.add_space(crate::widgets::ROW_TEXT_INSET);
                                let text_w = (ui.available_width() - 146.0).max(160.0);
                                ui.allocate_ui_with_layout(
                                    egui::vec2(text_w, 0.0),
                                    egui::Layout::top_down(egui::Align::Min),
                                    |ui| {
                                        ui.label(
                                            RichText::new(crate::i18n::tr("diag.wizard.btn_open"))
                                                .size(13.5)
                                                .color(palette.text_primary),
                                        );
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(crate::i18n::tr(
                                                    "diag.wizard.settings_desc",
                                                ))
                                                .size(12.0)
                                                .color(palette.text_secondary),
                                            )
                                            .wrap(),
                                        );
                                    },
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if fluent_button(
                                            ui,
                                            palette,
                                            Id::new("net_open_diag_wizard_btn"),
                                            crate::i18n::tr("diag.wizard.settings_btn_open"),
                                            130.0,
                                        )
                                        .clicked()
                                        {
                                            action = Some(SettingsAction::OpenDiagnosticsWizard);
                                        }
                                    },
                                );
                            });
                            ui.add_space(6.0);
                            fluent_card_divider(ui, palette);
                            ui.add_space(4.0);
                            if fluent_setting_toggle_row(
                                ui,
                                palette,
                                &mut p.cfg.general.auto_heal_low_risk,
                                crate::i18n::tr("diag.wizard.auto_heal_toggle"),
                            )
                            .help(crate::i18n::tr("diag.wizard.auto_heal_hint"))
                            .changed()
                            {
                                action = Some(SettingsAction::SaveConfig);
                            }
                            if fluent_setting_toggle_row(
                                ui,
                                palette,
                                &mut p.cfg.general.diag_web_compare,
                                crate::i18n::tr("diag.wizard.web_compare_toggle"),
                            )
                            .help(crate::i18n::tr("diag.wizard.web_compare_hint"))
                            .changed()
                            {
                                action = Some(SettingsAction::SaveConfig);
                            }
                            ui.add_space(6.0);
                            fluent_card_divider(ui, palette);
                            ui.add_space(4.0);
                            let th = p.cfg.general.diag_thresholds.sanitized();
                            let th_dlg_id = Id::new("diag_thresholds_dlg");
                            ui.horizontal(|ui| {
                                ui.add_space(crate::widgets::ROW_TEXT_INSET);
                                let info_w = (ui.available_width() - 80.0).max(160.0);
                                ui.allocate_ui_with_layout(
                                    egui::vec2(info_w, 0.0),
                                    egui::Layout::top_down(egui::Align::Min),
                                    |ui| {
                                        ui.set_max_width(info_w);
                                        ui.label(
                                            RichText::new(crate::i18n::tr("diag.thresholds.title"))
                                                .size(13.5)
                                                .color(palette.text_primary),
                                        );
                                        ui.add_space(4.0);
                                        let items = [
                                            format!("{}: {} ms", crate::i18n::tr("diag.thresholds.short_cbt"), th.cbt_warn_ms),
                                            format!("{}: {} ms", crate::i18n::tr("diag.thresholds.short_recovery"), th.cbt_recovery_warn_ms),
                                            format!("{}: {} / {}", crate::i18n::tr("diag.thresholds.short_timeouts"), th.build_timeout_fails_with_cbt, th.build_timeout_fails_burst),
                                            format!("{}: {}", crate::i18n::tr("diag.thresholds.short_dns"), th.dns_fail_count),
                                            format!("{}: {}", crate::i18n::tr("diag.thresholds.short_stalled"), th.stalled_stream_fails),
                                            format!("{}: {}", crate::i18n::tr("diag.thresholds.short_guard"), th.guard_issue_count),
                                            format!("{}: {} ms", crate::i18n::tr("diag.thresholds.short_probe"), th.probe_slow_ms),
                                            format!("{}: {} ms", crate::i18n::tr("diag.thresholds.short_onion"), th.onion_ttfb_slow_ms),
                                        ];
                                        let cols = if info_w >= 540.0 {
                                            4
                                        } else if info_w >= 360.0 {
                                            3
                                        } else {
                                            2
                                        };
                                        egui::Grid::new("diag_thresh_summary_grid")
                                            .num_columns(cols)
                                            .spacing([18.0, 4.0])
                                            .show(ui, |ui| {
                                                for (i, txt) in items.iter().enumerate() {
                                                    ui.add(
                                                        egui::Label::new(
                                                            RichText::new(txt)
                                                                .size(12.0)
                                                                .color(palette.text_secondary),
                                                        )
                                                        .wrap_mode(egui::TextWrapMode::Extend),
                                                    );
                                                    if (i + 1) % cols == 0 {
                                                        ui.end_row();
                                                    }
                                                }
                                                if items.len() % cols != 0 {
                                                    ui.end_row();
                                                }
                                            });
                                    },
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if fluent_right_flat_button(
                                            ui,
                                            palette,
                                            Id::new("net_diag_thresh_edit_btn"),
                                            crate::i18n::tr("settings.win11_text_setting_row_inner.edit"),
                                        )
                                        .clicked()
                                        {
                                            let draft = [
                                                th.cbt_warn_ms.to_string(),
                                                th.cbt_recovery_warn_ms.to_string(),
                                                th.build_timeout_fails_with_cbt.to_string(),
                                                th.build_timeout_fails_burst.to_string(),
                                                th.dns_fail_count.to_string(),
                                                th.stalled_stream_fails.to_string(),
                                                th.guard_issue_count.to_string(),
                                                th.probe_slow_ms.to_string(),
                                                th.onion_ttfb_slow_ms.to_string(),
                                            ];
                                            ui.ctx().data_mut(|d| d.insert_temp(th_dlg_id, Some(draft)));
                                        }
                                    },
                                );
                            });
                            if let Some(mut draft) = ui
                                .ctx()
                                .data(|d| d.get_temp::<Option<[String; 9]>>(th_dlg_id).flatten())
                            {
                                let mut done: Option<bool> = None;
                                let mut reset_clicked = false;
                                // The defaults come from the settings themselves (one source).
                                let d = tcp_core::config::DiagnosticsThresholds::default();
                                let fields: [(&str, String); 9] = [
                                    (crate::i18n::tr("diag.thresholds.cbt_warn_ms"), d.cbt_warn_ms.to_string()),
                                    (crate::i18n::tr("diag.thresholds.cbt_recovery_warn_ms"), d.cbt_recovery_warn_ms.to_string()),
                                    (crate::i18n::tr("diag.thresholds.build_timeout_fails_with_cbt"), d.build_timeout_fails_with_cbt.to_string()),
                                    (crate::i18n::tr("diag.thresholds.build_timeout_fails_burst"), d.build_timeout_fails_burst.to_string()),
                                    (crate::i18n::tr("diag.thresholds.dns_fail_count"), d.dns_fail_count.to_string()),
                                    (crate::i18n::tr("diag.thresholds.stalled_stream_fails"), d.stalled_stream_fails.to_string()),
                                    (crate::i18n::tr("diag.thresholds.guard_issue_count"), d.guard_issue_count.to_string()),
                                    (crate::i18n::tr("diag.thresholds.probe_slow_ms"), d.probe_slow_ms.to_string()),
                                    (crate::i18n::tr("diag.thresholds.onion_ttfb_slow_ms"), d.onion_ttfb_slow_ms.to_string()),
                                ];
                                fluent_content_dialog(
                                    ui.ctx(),
                                    palette,
                                    th_dlg_id.with("win"),
                                    crate::i18n::tr("diag.thresholds.dlg_title"),
                                    580.0,
                                    |ui| {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(crate::i18n::tr("diag.thresholds.dlg_desc"))
                                                    .size(12.0)
                                                    .color(palette.text_secondary),
                                            )
                                            .wrap(),
                                        );
                                        ui.add_space(12.0);
                                        let col_w = ((ui.available_width() - 16.0) * 0.5).max(200.0);
                                        egui::Grid::new("diag_thresh_grid")
                                            .num_columns(2)
                                            .spacing([16.0, 10.0])
                                            .show(ui, |ui| {
                                                for (idx, (lbl, hint)) in fields.iter().enumerate() {
                                                    ui.allocate_ui_with_layout(
                                                        egui::vec2(col_w, 0.0),
                                                        egui::Layout::top_down(egui::Align::Min),
                                                        |ui| {
                                                            ui.set_max_width(col_w);
                                                            ui.add(
                                                                egui::Label::new(
                                                                    RichText::new(*lbl)
                                                                        .size(12.5)
                                                                        .color(palette.text_primary),
                                                                )
                                                                .wrap(),
                                                            );
                                                            ui.add_space(4.0);
                                                            fluent_text_edit(
                                                                ui,
                                                                palette,
                                                                &mut draft[idx],
                                                                hint,
                                                                false,
                                                                col_w,
                                                            );
                                                        },
                                                    );
                                                    if idx % 2 == 1 {
                                                        ui.end_row();
                                                    }
                                                }
                                                if fields.len() % 2 == 1 {
                                                    ui.end_row();
                                                }
                                            });
                                    },
                                    |ui| {
                                        let (row_rect, _) = ui.allocate_exact_size(
                                            egui::vec2(ui.available_width(), 30.0),
                                            egui::Sense::hover(),
                                        );
                                        let left_rect = egui::Rect::from_min_max(
                                            row_rect.min,
                                            egui::pos2(
                                                (row_rect.left() + 110.0).min(row_rect.right()),
                                                row_rect.bottom(),
                                            ),
                                        );
                                        ui.scope_builder(
                                            egui::UiBuilder::new().max_rect(left_rect).layout(
                                                egui::Layout::left_to_right(egui::Align::Center),
                                            ),
                                            |ui| {
                                                if fluent_flat_text_button(
                                                    ui,
                                                    palette,
                                                    th_dlg_id.with("reset"),
                                                    Some("↺"),
                                                    crate::i18n::tr("diag.thresholds.reset_default"),
                                                )
                                                .clicked()
                                                {
                                                    reset_clicked = true;
                                                }
                                            },
                                        );
                                        let pair_w = 244.0_f32;
                                        let cx = row_rect.center().x;
                                        let center_rect = egui::Rect::from_min_max(
                                            egui::pos2(
                                                (cx - pair_w * 0.5).max(row_rect.left() + 92.0),
                                                row_rect.top(),
                                            ),
                                            egui::pos2(
                                                (cx + pair_w * 0.5).min(row_rect.right()),
                                                row_rect.bottom(),
                                            ),
                                        );
                                        ui.scope_builder(
                                            egui::UiBuilder::new().max_rect(center_rect).layout(
                                                egui::Layout::left_to_right(egui::Align::Center),
                                            ),
                                            |ui| {
                                                if fluent_button(
                                                    ui,
                                                    palette,
                                                    th_dlg_id.with("save"),
                                                    p.t.btn_save,
                                                    116.0,
                                                )
                                                .clicked()
                                                {
                                                    done = Some(true);
                                                }
                                                ui.add_space(12.0);
                                                if fluent_button(
                                                    ui,
                                                    palette,
                                                    th_dlg_id.with("cancel"),
                                                    p.t.btn_cancel,
                                                    116.0,
                                                )
                                                .clicked()
                                                {
                                                    done = Some(false);
                                                }
                                            },
                                        );
                                    },
                                );
                                if reset_clicked {
                                    let def = tcp_core::config::DiagnosticsThresholds::default();
                                    draft = [
                                        def.cbt_warn_ms.to_string(),
                                        def.cbt_recovery_warn_ms.to_string(),
                                        def.build_timeout_fails_with_cbt.to_string(),
                                        def.build_timeout_fails_burst.to_string(),
                                        def.dns_fail_count.to_string(),
                                        def.stalled_stream_fails.to_string(),
                                        def.guard_issue_count.to_string(),
                                        def.probe_slow_ms.to_string(),
                                        def.onion_ttfb_slow_ms.to_string(),
                                    ];
                                }
                                match done {
                                    Some(true) => {
                                        let mut next = th.clone();
                                        if let Ok(v) = draft[0].trim().parse::<u64>() {
                                            next.cbt_warn_ms = v;
                                        }
                                        if let Ok(v) = draft[1].trim().parse::<u64>() {
                                            next.cbt_recovery_warn_ms = v;
                                        }
                                        if let Ok(v) = draft[2].trim().parse::<usize>() {
                                            next.build_timeout_fails_with_cbt = v;
                                        }
                                        if let Ok(v) = draft[3].trim().parse::<usize>() {
                                            next.build_timeout_fails_burst = v;
                                        }
                                        if let Ok(v) = draft[4].trim().parse::<usize>() {
                                            next.dns_fail_count = v;
                                        }
                                        if let Ok(v) = draft[5].trim().parse::<usize>() {
                                            next.stalled_stream_fails = v;
                                        }
                                        if let Ok(v) = draft[6].trim().parse::<usize>() {
                                            next.guard_issue_count = v;
                                        }
                                        if let Ok(v) = draft[7].trim().parse::<u64>() {
                                            next.probe_slow_ms = v;
                                        }
                                        if let Ok(v) = draft[8].trim().parse::<u64>() {
                                            next.onion_ttfb_slow_ms = v;
                                        }
                                        p.cfg.general.diag_thresholds = next.sanitized();
                                        action = Some(SettingsAction::SaveConfig);
                                        ui.ctx()
                                            .data_mut(|d| d.insert_temp::<Option<[String; 9]>>(th_dlg_id, None));
                                    }
                                    Some(false) => ui
                                        .ctx()
                                        .data_mut(|d| d.insert_temp::<Option<[String; 9]>>(th_dlg_id, None)),
                                    None => ui.ctx().data_mut(|d| d.insert_temp(th_dlg_id, Some(draft))),
                                }
                            }
                        });
                    }
                    if page == NavPage::General {
                        ui.add_space(10.0);
                        if let Some(a) = render_backup_card(ui, palette, p.cfg, p.tor_data_dir, p.tor_running) {
                            action = Some(a);
                        }
                        if let Some(a) = crate::views::advanced::render_translations_card(
                            ui,
                            palette,
                            p.t,
                            p.translations_dir,
                            p.translations_report,
                        ) {
                            action = Some(a);
                        }
                    }
                }
                Some(SettingsSub::Bookmarks) => {
                    if crate::views::bookmarks::render_settings_card(ui, palette, p.cfg, p.tor_browser.clone()) {
                        action = Some(SettingsAction::SaveConfig);
                    }
                }
                Some(SettingsSub::ClientAdvanced) => {
                    if crate::views::advanced::render_client_advanced(ui, palette, p.t, p.cfg) {
                        action = Some(SettingsAction::SaveConfig);
                    }
                }
                Some(SettingsSub::Outbound) => {
                    if let Some(a) = crate::views::outbound::render(ui, palette, p.t, p.cfg) {
                        action = Some(a);
                    }
                }
                Some(SettingsSub::Server) => {
                    action = render_server(
                        ui,
                        palette,
                        p.t,
                        p.cfg,
                        p.upnp_status,
                        p.server_check_running,
                        p.server_check_report,
                        p.tor_data_dir,
                        None,
                    );
                    if p.cfg.server.mode != ServerMode::None {
                        ui.add_space(10.0);
                        render_server_live(ui, palette, p.server_live);
                    }
                    ui.add_space(10.0);
                    for &child in SettingsSub::Server.children() {
                        if settings_nav_card(ui, palette, Id::new(("settings_nav", child as u8)), child.icon(), child.title(p.t), child.desc()) {
                            *p.sub = Some(child);
                        }
                        ui.add_space(4.0);
                    }
                }
                Some(SettingsSub::ServerFlood) | Some(SettingsSub::ServerDos) => {
                    // One DoS page: the directory request flood card (when this Tor
                    // supports it), then the circuit / connection / stream defences.
                    let flood_ok = crate::widgets::tor_supports(ui.ctx(), tcp_core::models::TorVersion::DOS_BEGIN_DIR);
                    if flood_ok {
                    action = render_server(
                        ui,
                        palette,
                        p.t,
                        p.cfg,
                        p.upnp_status,
                        p.server_check_running,
                        p.server_check_report,
                        p.tor_data_dir,
                        Some(SettingsSub::ServerFlood),
                    );
                        ui.add_space(10.0);
                    }
                    if let Some(a) = crate::views::advanced::render_server_advanced(ui, palette, p.t, p.cfg, &p.tor_data_dir.join("keys"), SettingsSub::ServerDos) {
                        action = Some(a);
                    }
                }
                Some(SettingsSub::ServerAdvanced) => {
                    action = crate::views::advanced::render_server_advanced(ui, palette, p.t, p.cfg, &p.tor_data_dir.join("keys"), SettingsSub::ServerAdvanced);
                }
                Some(sub) if page == NavPage::General => {
                    action = render_general(ui, palette, p.t, p.cfg, p.languages, sub, p.tor_browser.as_deref());
                }
                Some(sub) => {
                    action = render_network(ui, palette, p.t, p.cfg, p.port_conflicts, sub, Some(&p.onionoo));
                }
            }
        }
        NavPage::Bridges => {
            ui.heading(
                RichText::new(crate::i18n::tr("settings.bridges.bridges_pluggable_transports"))
                    .size(22.0)
                    .strong(),
            );
            ui.add_space(10.0);
            if let Some(what) = &p.assist_bridges {
                let mut keep = false;
                fluent_card(ui, palette, |ui| {
                    ui.horizontal(|ui| {
                        let text_w = (ui.available_width() - 130.0).max(160.0);
                        ui.add_sized(
                            [text_w, 0.0],
                            egui::Label::new(
                                RichText::new(crate::trf!("settings.bridges.assist_in_use", what = what))
                                    .size(13.0)
                                    .color(palette.text_primary),
                            )
                            .wrap(),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            keep = fluent_button(
                                ui,
                                palette,
                                Id::new("assist_keep_bridges_btn"),
                                crate::i18n::tr("app.assist.keep"),
                                110.0,
                            )
                            .clicked();
                        });
                    });
                });
                ui.add_space(10.0);
                if keep {
                    action = Some(SettingsAction::KeepAssistBridges);
                }
            }
            if let Some(a) = render_bridges(ui, palette, p.t, p.cfg, p.bridges_text, p.moat, p.builtin_cache) {
                action = Some(a);
            }
            if p.cfg.network.bridge_mode == tcp_core::config::BridgeMode::Custom {
                if let Some(a) = crate::views::advanced::render_bridge_source_card(
                    ui,
                    palette,
                    p.t,
                    p.cfg,
                    p.bridge_cache_len,
                    p.bridge_queue,
                    p.bridge_file_status,
                ) {
                    action = Some(a);
                }
            }
            ui.add_space(10.0);
            render_pluggable_transports_card(ui, palette, p.t, p.cfg);
        }
        NavPage::HiddenServices => {
            action = render_hidden_services(
                ui,
                palette,
                p.t,
                p.cfg,
                p.tor_data_dir,
                p.circuits,
                p.hs_desc_logs,
                p.hs_prom_metrics,
                p.hs_prom_error,
            );
            ui.add_space(10.0);
            if let Some(a) = render_ephemeral_card(ui, palette, p.t, p.cfg, p.ephemeral, p.ephemeral_busy, p.tor_running, p.ephemeral_new_key) {
                action = Some(a);
            }
            if let Some(a) = crate::views::advanced::render_hs_advanced(ui, palette, p.t, p.cfg) {
                action = Some(a);
            }
        }
        NavPage::Lists => {
            ui.heading(RichText::new(p.t.title_lists).size(22.0).strong());
            ui.add_space(10.0);
            if p.geoip_missing {
                ui.add(
                    egui::Label::new(
                        RichText::new(crate::i18n::tr("monitor.health_card.no_geoip_file_found_relay_countries"))
                            .size(12.5)
                            .color(palette.status_warn),
                    )
                    .wrap(),
                );
                ui.add_space(8.0);
            }
            action = render_lists(ui, palette, p.t, p.cfg, p.routers, p.tor_data_dir, p.onion_draft, p.fallback, p.tor_running);
            if let Some(a) = crate::views::advanced::render_nodes_advanced(ui, palette, p.t, p.cfg, p.routers) {
                action = Some(a);
            }
        }
        _ => {}
    }
    action
}

/// "Check on startup" (direct, opt-in behind a risk dialog) and "check once connected"
/// (through Tor). Enabling the startup check forces the connected check on and greys
/// it out, mirroring `AppConfig::sanitize`.
fn render_update_check_toggles(ui: &mut Ui, palette: &FluentPalette, t: &Texts, cfg: &mut AppConfig) {
    let risk_id = Id::new("update_check_risk_dialog");
    let was_on = cfg.general.check_tor_updates_on_start;
    let resp = fluent_setting_toggle_row(ui, palette, &mut cfg.general.check_tor_updates_on_start, t.tog_check_updates)
        .help(t.dlg_update_risk_body);
    if resp.changed() && !was_on && cfg.general.check_tor_updates_on_start {
        // Do not enable until the user has read and accepted the risk notice.
        cfg.general.check_tor_updates_on_start = false;
        ui.ctx().data_mut(|d| d.insert_temp(risk_id, true));
    }
    if ui.ctx().data(|d| d.get_temp::<bool>(risk_id)).unwrap_or(false) {
        if let Some(accepted) = fluent_confirm_dialog(
            ui.ctx(),
            palette,
            risk_id.with("win"),
            t.dlg_update_risk_title,
            t.dlg_update_risk_body,
            t.btn_accept_risk,
            t.btn_cancel,
        ) {
            if accepted {
                cfg.general.check_tor_updates_on_start = true;
            }
            ui.ctx().data_mut(|d| d.insert_temp(risk_id, false));
        }
    }

    let forced = cfg.general.check_tor_updates_on_start;
    if forced {
        cfg.general.check_tor_updates_on_connect = true;
    }
    ui.add_enabled_ui(!forced, |ui| {
        let r = fluent_setting_toggle_row(
            ui,
            palette,
            &mut cfg.general.check_tor_updates_on_connect,
            t.tog_check_updates_connect,
        );
        if forced {
            r.on_disabled_hover_text(t.hint_check_updates_forced);
        } else {
            r.help(t.hint_check_updates_connect);
        }
    });
}

/// Onionoo on/off switch plus the route dropdown (via Tor / direct, with a risk notice).
fn render_onionoo_setting(ui: &mut Ui, palette: &FluentPalette, t: &Texts, cfg: &mut AppConfig) {
    use tcp_core::config::OnionooRoute;
    let hint = crate::i18n::tr("settings.onionoo_setting.onionoo_tor_project_s_relay_data");
    fluent_setting_toggle_row(
        ui,
        palette,
        &mut cfg.general.enable_onionoo_api,
        crate::i18n::tr("settings.onionoo_setting.onionoo_relay_data_as_family_uptime"),
    )
    .help(hint);
    if !cfg.general.enable_onionoo_api {
        return;
    }
    let risk_id = Id::new("onionoo_direct_risk_dialog");
    ui.horizontal(|ui| {
        ui.add_space(16.0);
        row_label(ui, palette, crate::i18n::tr("settings.onionoo_setting.route"));
        let mut choice = cfg.general.onionoo_route;
        let opts = [
            (OnionooRoute::ViaTor, crate::i18n::tr("settings.onionoo_setting.via_tor_only")),
            (OnionooRoute::Direct, crate::i18n::tr("settings.onionoo_setting.without_tor")),
        ];
        if fluent_dropdown(ui, palette, Id::new("onionoo_route_dd"), &mut choice, &opts, 200.0) {
            if choice == OnionooRoute::Direct && cfg.general.onionoo_route != OnionooRoute::Direct {
                ui.ctx().data_mut(|d| d.insert_temp(risk_id, true));
            } else {
                cfg.general.onionoo_route = choice;
            }
        }
        ui.label(
            RichText::new(match cfg.general.onionoo_route {
                OnionooRoute::ViaTor => crate::i18n::tr("settings.onionoo_setting.not_queried_while_tor_disconnected"),
                OnionooRoute::Direct => crate::i18n::tr("settings.onionoo_setting.direct_server_sees_your_ip_relays"),
            })
            .size(12.0)
            .color(if cfg.general.onionoo_route == OnionooRoute::Direct {
                palette.status_warn
            } else {
                palette.text_secondary
            }),
        );
    });
    if ui.ctx().data(|d| d.get_temp::<bool>(risk_id)).unwrap_or(false) {
        if let Some(accepted) = fluent_confirm_dialog(
            ui.ctx(),
            palette,
            risk_id.with("win"),
            crate::i18n::tr("settings.onionoo_setting.risk_querying_onionoo_without_tor"),
            crate::i18n::tr("settings.onionoo_setting.connecting_directly_onionoo_torproject_org_your"),
            t.btn_accept_risk,
            t.btn_cancel,
        ) {
            if accepted {
                cfg.general.onionoo_route = OnionooRoute::Direct;
            }
            ui.ctx().data_mut(|d| d.insert_temp(risk_id, false));
        }
    }
}

/// "Allow relay scans while bridges are used" with a risk confirmation.
fn render_scan_with_bridges_toggle(ui: &mut Ui, palette: &FluentPalette, cfg: &mut AppConfig) {
    let risk_id = Id::new("scan_bridges_risk_dialog");
    let was_on = cfg.scanner.allow_scan_with_bridges;
    let resp = fluent_setting_toggle_row(
        ui,
        palette,
        &mut cfg.scanner.allow_scan_with_bridges,
        crate::i18n::tr("settings.scan_with_bridges_toggle.allow_scanning_public_relays_while_using"),
    )
    .help(
        crate::i18n::tr("settings.scan_with_bridges_toggle.off_by_default_bridges_ping_liveness"),
    );
    if resp.changed() && !was_on && cfg.scanner.allow_scan_with_bridges {
        cfg.scanner.allow_scan_with_bridges = false;
        ui.ctx().data_mut(|d| d.insert_temp(risk_id, true));
    }
    if ui.ctx().data(|d| d.get_temp::<bool>(risk_id)).unwrap_or(false) {
        if let Some(accepted) = fluent_confirm_dialog(
            ui.ctx(),
            palette,
            risk_id.with("win"),
            crate::i18n::tr("settings.scan_with_bridges_toggle.risk_scanning_relays_while_using_bridges"),
            crate::i18n::tr("settings.scan_with_bridges_toggle.you_usually_use_bridges_so_your"),
            crate::i18n::tr("settings.scan_with_bridges_toggle.allow_anyway"),
            crate::i18n::tr("settings.scan_with_bridges_toggle.cancel"),
        ) {
            if accepted {
                cfg.scanner.allow_scan_with_bridges = true;
            }
            ui.ctx().data_mut(|d| d.insert_temp(risk_id, false));
        }
    }
}

/// Temp data key: Task Manager turned the start-up entry off (set by the app).
pub const AUTOSTART_BLOCKED_ID: &str = "autostart_blocked_by_task_manager";

fn render_general(
    ui: &mut Ui,
    palette: &FluentPalette,
    t: &Texts,
    cfg: &mut AppConfig,
    languages: &[(String, String)],
    which: SettingsSub,
    tor_browser: Option<&str>,
) -> Option<SettingsAction> {
    let mut action = None;

    if which == SettingsSub::Language {
        fluent_card(ui, palette, |ui| {
            fluent_section_heading(ui, palette, crate::i18n::tr("settings.general.grp_ui"));
            ui.horizontal(|ui| {
                row_label(ui, palette, t.lbl_interface_lang);
                fluent_dropdown(ui, palette, Id::new("lang_dd"), &mut cfg.general.language, languages, 180.0);
            });
        });
        ui.add_space(10.0);
        fluent_card(ui, palette, |ui| {
            fluent_section_heading(ui, palette, crate::i18n::tr("settings.general.grp_startup"));
            fluent_setting_toggle_row(
                ui,
                palette,
                &mut cfg.general.start_with_windows,
                crate::i18n::tr("settings.general.start_with_windows"),
            )
            .help(crate::i18n::tr("settings.general.start_with_windows_tip"));
            if cfg.general.start_with_windows
                && ui.ctx().data(|d| d.get_temp::<bool>(Id::new(AUTOSTART_BLOCKED_ID))).unwrap_or(false)
            {
                ui.add(
                    egui::Label::new(
                        RichText::new(crate::i18n::tr("settings.general.autostart_blocked"))
                            .size(12.0)
                            .color(palette.status_warn),
                    )
                    .wrap(),
                );
            }
            fluent_setting_toggle_row(ui, palette, &mut cfg.general.auto_connect_on_start, t.tog_auto_connect);
            fluent_setting_toggle_row(ui, palette, &mut cfg.general.minimize_to_tray, t.tog_minimize_tray);
            fluent_setting_toggle_row(ui, palette, &mut cfg.general.close_to_tray, t.tog_close_tray);
            fluent_setting_toggle_row(ui, palette, &mut cfg.general.avoid_disk_writes, t.tog_avoid_disk)
                .help(crate::i18n::tr("settings.general.maps_tor_s_avoiddiskwrites_reduces_tor"));
        });
        ui.add_space(10.0);
        fluent_card(ui, palette, |ui| {
            fluent_section_heading(ui, palette, crate::i18n::tr("settings.general.grp_updates"));
            render_update_check_toggles(ui, palette, t, cfg);
            ui.horizontal(|ui| {
                row_label(ui, palette, t.lbl_release_channel);
                let channels = [
                    (TorReleaseChannel::Stable, "Stable"),
                    (TorReleaseChannel::Alpha, "Alpha"),
                ];
                fluent_dropdown(
                    ui,
                    palette,
                    Id::new("tor_release_channel_dd"),
                    &mut cfg.general.tor_release_channel,
                    &channels,
                    160.0,
                );
            });
        });
        ui.add_space(10.0);
        fluent_card(ui, palette, |ui| {
            fluent_section_heading(ui, palette, crate::i18n::tr("settings.general.grp_lookups"));
            // These switches are saved at once (no "save and apply" needed): they only
            // change how the panel itself looks things up.
            if fluent_setting_toggle_row(
                ui,
                palette,
                &mut cfg.general.route_queries_via_tor,
                crate::i18n::tr("settings.general.route_panel_s_own_lookups_through"),
            )
            .help(crate::i18n::tr("settings.general.once_tor_connected_manual_update_checks"))
            .changed()
            {
                action = Some(SettingsAction::SaveConfig);
            }
            if crate::views::bookmarks::render_tor_browser_settings(ui, palette, cfg, tor_browser) {
                action = Some(SettingsAction::SaveConfig);
            }
            // In Tor Browser the links always open as .onion addresses; the switch below
            // is for the default browser only.
            if !cfg.general.open_links_in_tor_browser
                && fluent_setting_toggle_row(
                    ui,
                    palette,
                    &mut cfg.general.use_onion_links,
                    crate::i18n::tr("settings.general.open_tor_project_links_as_their"),
                )
                .help(crate::i18n::tr("settings.general.links_tor_metrics_bridges_site_download"))
                .changed()
            {
                action = Some(SettingsAction::SaveConfig);
            }
            render_onionoo_setting(ui, palette, t, cfg);
        });
    }

    if which == SettingsSub::Notifications {
    fluent_card(ui, palette, |ui| {
        fluent_section_heading(ui, palette, crate::i18n::tr("settings.general.grp_notifications"));
        ui.add_space(4.0);
        fluent_setting_toggle_row(ui, palette, &mut cfg.general.notifications.notify_on_connected, t.tog_notify_connected);
        fluent_setting_toggle_row(ui, palette, &mut cfg.general.notifications.notify_on_new_ip, t.tog_notify_new_ip);
        fluent_setting_toggle_row(ui, palette, &mut cfg.general.notifications.notify_on_error, t.tog_notify_error);
        fluent_setting_toggle_row(ui, palette, &mut cfg.general.notifications.notify_on_update, t.tog_notify_update);
        fluent_setting_toggle_row(
            ui,
            palette,
            &mut cfg.general.notifications.notify_on_security_warning,
            crate::i18n::tr("settings.notifications.security_warnings"),
        )
        .help(crate::i18n::tr("settings.notifications.security_warnings_hint"));
        fluent_setting_toggle_row(
            ui,
            palette,
            &mut cfg.general.notifications.notify_on_tor_warning,
            crate::i18n::tr("settings.notifications.tor_warnings"),
        )
        .help(crate::i18n::tr("settings.notifications.tor_warnings_hint"));
        let repeats = cfg.general.notifications.notify_on_security_warning || cfg.general.notifications.notify_on_tor_warning;
        ui.add_enabled_ui(repeats, |ui| {
            ui.horizontal(|ui| {
                row_label(ui, palette, crate::i18n::tr("settings.notifications.repeat_after"));
                let opts: Vec<(u32, String)> = [1u32, 5, 10, 30, 60, 240]
                    .into_iter()
                    .map(|m| {
                        let label = if m < 60 {
                            crate::trf!("settings.notifications.minutes", n = m)
                        } else {
                            crate::trf!("settings.notifications.hours", n = m / 60)
                        };
                        (m, label)
                    })
                    .collect();
                let opts_ref: Vec<(u32, &str)> = opts.iter().map(|(m, l)| (*m, l.as_str())).collect();
                fluent_dropdown(
                    ui,
                    palette,
                    Id::new("security_warning_repeat_dd"),
                    &mut cfg.general.notifications.security_warning_repeat_minutes,
                    &opts_ref,
                    120.0,
                );
            });
        });
    });
    }

    if which == SettingsSub::Logging {
    fluent_card(ui, palette, |ui| {
        fluent_section_heading(ui, palette, crate::i18n::tr("settings.general.grp_logging"));
        // Toggle + value with an Edit button (the value is set in a dialog).
        let lim_id = Id::new("gen_log_limit_edit");
        let summary = crate::trf!("settings.general.log_limit_summary", n = cfg.general.max_log_lines);
        if fluent_setting_togglable_edit_row(
            ui,
            palette,
            lim_id.with("btn"),
            t.tog_limit_log_lines,
            &summary,
            crate::i18n::tr("settings.win11_text_setting_row_inner.edit"),
            &mut cfg.general.log_limit_lines,
        ) {
            let v = cfg.general.max_log_lines.to_string();
            ui.ctx().data_mut(|d| d.insert_temp(lim_id, Some(v)));
        }
        if let Some(mut draft) = ui.ctx().data(|d| d.get_temp::<Option<String>>(lim_id).flatten()) {
            let mut done: Option<bool> = None;
            fluent_content_dialog(
                ui.ctx(),
                palette,
                lim_id.with("dlg"),
                t.tog_limit_log_lines,
                380.0,
                |ui| {
                    ui.label(RichText::new(t.lbl_max_log_lines).size(13.0));
                    ui.add_space(4.0);
                    fluent_text_edit(ui, palette, &mut draft, "2000", false, ui.available_width());
                    ui.add_space(4.0);
                    ui.label(RichText::new(crate::i18n::tr("settings.general.log_limit_range")).size(12.0).color(palette.text_secondary));
                },
                |ui| {
                    done = win11_dialog_footer_buttons(ui, palette, lim_id, t.btn_save, t.btn_cancel);
                },
            );
            match done {
                Some(true) => {
                    if let Ok(v) = draft.trim().parse::<usize>() {
                        cfg.general.max_log_lines = v.clamp(100, 50_000);
                        action = Some(SettingsAction::SaveConfig);
                    }
                    ui.ctx().data_mut(|d| d.insert_temp::<Option<String>>(lim_id, None));
                }
                Some(false) => ui.ctx().data_mut(|d| d.insert_temp::<Option<String>>(lim_id, None)),
                None => ui.ctx().data_mut(|d| d.insert_temp(lim_id, Some(draft))),
            }
        }
        ui.add_space(4.0);
        fluent_setting_toggle_row(ui, palette, &mut cfg.general.safe_logging, t.tog_safe_logging)
            .help(crate::i18n::tr("settings.general.safe_logging_tip"));
        fluent_setting_toggle_row(ui, palette, &mut cfg.general.log_write_file, t.tog_write_log_file);
        if !cfg.general.log_write_file {
            cfg.general.log_auto_clear_on_start = true;
        }
        ui.add_enabled_ui(cfg.general.log_write_file, |ui| {
            fluent_setting_toggle_row(
                ui,
                palette,
                &mut cfg.general.log_auto_clear_on_start,
                t.tog_auto_clear_log,
            )
            .on_disabled_hover_text(crate::i18n::tr("settings.general.without_write_log_file_log_lives"));
        });
        ui.add_space(4.0);
        crate::reflow::wrapped(ui, |ui| {
            crate::widgets::row_group(ui, Id::new("log_lvl_grp"), |ui| {
                row_label(ui, palette, t.lbl_log_level);
                let levels = [
                    ("err".to_string(), t.lvl_err),
                    ("warn".to_string(), t.lvl_warn),
                    ("notice".to_string(), t.lvl_notice),
                    ("info".to_string(), t.lvl_info),
                    ("debug".to_string(), t.lvl_debug),
                ];
                fluent_dropdown(ui, palette, Id::new("log_lvl"), &mut cfg.general.log_level, &levels, 110.0);
            });
            crate::widgets::row_group(ui, Id::new("gen_log_split_grp"), |ui| {
                ui.add_enabled_ui(cfg.general.log_write_file, |ui| {
                    row_label(ui, palette, t.lbl_log_split);
                    let splits = [
                        (tcp_core::config::LogSplitMode::Monthly, t.split_monthly),
                        (tcp_core::config::LogSplitMode::Weekly, t.split_weekly),
                        (tcp_core::config::LogSplitMode::Daily, t.split_daily),
                    ];
                    fluent_dropdown(ui, palette, Id::new("gen_log_split_dd"), &mut cfg.general.log_split_mode, &splits, 110.0);
                });
            });
            crate::widgets::row_group(ui, Id::new("gen_log_del_grp"), |ui| {
                ui.add_enabled_ui(cfg.general.log_write_file, |ui| {
                    row_label(ui, palette, t.lbl_log_auto_del);
                    let del_opts = [
                        (-1i64, t.del_never),
                        (0, t.del_on_start),
                        (24, t.del_1d),
                        (168, t.del_1w),
                        (730, t.del_1m),
                        (8760, t.del_1y),
                    ];
                    fluent_dropdown(ui, palette, Id::new("gen_log_del_dd"), &mut cfg.general.log_auto_delete_hours, &del_opts, 130.0);
                });
            });
        });
    });
    }
    action
}

fn render_network(
    ui: &mut Ui,
    palette: &FluentPalette,
    t: &Texts,
    cfg: &mut AppConfig,
    port_conflicts: &mut Vec<(String, u16, String)>,
    which: SettingsSub,
    onionoo: Option<&crate::views::monitor::OnionooView>,
) -> Option<SettingsAction> {
    let mut action = None;

    let loopback_warn_id = Id::new("ctrl_loopback_warn_dlg");

    if which == SettingsSub::LocalPorts {
    fluent_card(ui, palette, |ui| {
        fluent_section_heading(ui, palette, crate::i18n::tr("settings.network.grp_local_ports"));
        ui.add_space(4.0);

        if !port_conflicts.is_empty() {
            egui::Frame::NONE
                .fill(crate::theme_win11::rgba(
                    palette.status_err.r(),
                    palette.status_err.g(),
                    palette.status_err.b(),
                    28,
                ))
                .stroke(egui::Stroke::new(1.0_f32, palette.status_err))
                .corner_radius(egui::CornerRadius::same(6))
                .inner_margin(egui::Margin::symmetric(10, 8))
                .show(ui, |ui| {
                    ui.label(
                        RichText::new(crate::i18n::tr("settings.network.port_conflicts_ports_use_were_found"))
                            .strong()
                            .color(palette.status_err),
                    );
                    for (field, port, reason) in port_conflicts.iter() {
                        ui.label(
                            RichText::new(crate::trf!("settings.network.change_currently", field = field, port = port, reason = reason))
                                .size(12.5)
                                .color(palette.text_primary),
                        );
                    }
                });
            ui.add_space(6.0);
        }

        let is_port_err = |name: &str| port_conflicts.iter().any(|(k, _, _)| k == name);
        let ports_dlg_open_id = Id::new("net_ports_edit_open");
        let ports_dlg_draft_id = Id::new("net_ports_edit_draft");

        let off_lbl = crate::i18n::tr("settings.val.disabled").to_string();
        let mut port_items = vec![
            ("SOCKS5 Port:", cfg.network.socks_port.to_string(), is_port_err("SOCKS5 Port")),
            ("HTTP Tunnel Port:", cfg.network.http_tunnel_port.to_string(), is_port_err("HTTP Tunnel Port")),
            ("ControlPort:", cfg.network.control_port.to_string(), is_port_err("ControlPort")),
            (
                t.lbl_dns_port,
                if cfg.network.dns_port == 0 { off_lbl.clone() } else { cfg.network.dns_port.to_string() },
                is_port_err("DNS Port"),
            ),
        ];
        if tcp_core::config::TRANS_PORT_SUPPORTED {
            port_items.push((
                t.lbl_trans_port,
                if cfg.network.trans_port == 0 { off_lbl } else { cfg.network.trans_port.to_string() },
                is_port_err("TransPort"),
            ));
        }
        edit_summary_row(
            ui,
            Id::new("net_ports_summary_row"),
            70.0,
            |ui, max_w| {
                muted_kv_grid(ui, palette, "net_ports_summary_grid", &port_items, max_w, None);
            },
            |ui| {
                if fluent_right_flat_button(
                    ui,
                    palette,
                    Id::new("net_ports_edit_btn"),
                    crate::i18n::tr("settings.win11_text_setting_row_inner.edit"),
                )
                .clicked()
                {
                    ui.ctx().data_mut(|d| {
                        d.insert_temp(ports_dlg_open_id, true);
                        d.insert_temp(
                            ports_dlg_draft_id,
                            [
                                cfg.network.socks_port.to_string(),
                                cfg.network.http_tunnel_port.to_string(),
                                cfg.network.control_port.to_string(),
                                cfg.network.dns_port.to_string(),
                                cfg.network.trans_port.to_string(),
                            ],
                        );
                    });
                }
            },
        );
        ui.add_space(4.0);
        fluent_card_divider(ui, palette);
        ui.add_space(4.0);

        let is_ports_open = ui
            .ctx()
            .data_mut(|d| d.get_temp::<bool>(ports_dlg_open_id).unwrap_or(false));
        if is_ports_open {
            let mut draft = ui.ctx().data_mut(|d| {
                d.get_temp::<[String; 5]>(ports_dlg_draft_id)
                    .unwrap_or_else(|| {
                        [
                            cfg.network.socks_port.to_string(),
                            cfg.network.http_tunnel_port.to_string(),
                            cfg.network.control_port.to_string(),
                            cfg.network.dns_port.to_string(),
                            cfg.network.trans_port.to_string(),
                        ]
                    })
            });
            let mut close_dlg = false;
            let mut commit_dlg = false;

            fluent_content_dialog(
                ui.ctx(),
                palette,
                Id::new("net_ports_edit_dlg"),
                crate::i18n::tr("settings.network.edit_local_ports"),
                460.0,
                |ui| {
                    let off = crate::i18n::tr("settings.val.disabled");
                    let dns_lbl = format!("{} (0={off})", t.lbl_dns_port.trim_end_matches(':'));
                    let tr_lbl = format!("{} (0={off})", t.lbl_trans_port.trim_end_matches(':'));
                    let fields = [
                        ("SOCKS5 Port".to_string(), "SOCKS5 Port", "9050"),
                        ("HTTP Tunnel Port".to_string(), "HTTP Tunnel Port", "9080"),
                        ("ControlPort".to_string(), "ControlPort", "9051"),
                        (dns_lbl, "DNS Port", "0"),
                        (tr_lbl, "TransPort", "0"),
                    ];
                    // TransPort only where tor supports it (not on Windows).
                    let shown = if tcp_core::config::TRANS_PORT_SUPPORTED { fields.len() } else { fields.len() - 1 };
                    for (idx, (lbl, key, hint)) in fields.iter().enumerate().take(shown) {
                        let err_msg = port_conflicts.iter().find(|(k, _, _)| k == key);
                        if let Some((_, p, reason)) = err_msg {
                            ui.label(
                                RichText::new(crate::trf!("settings.network.currently_please_change", lbl = lbl, p = p, reason = reason))
                                    .size(13.5)
                                    .strong()
                                    .color(palette.status_err),
                            );
                        } else {
                            ui.label(RichText::new(lbl).size(13.5).color(palette.text_primary));
                        }
                        ui.add_space(4.0);
                        fluent_text_edit(
                            ui,
                            palette,
                            &mut draft[idx],
                            hint,
                            false,
                            ui.available_width(),
                        );
                        if idx + 1 < shown {
                            ui.add_space(10.0);
                        }
                    }
                },
                |ui| {
                    if let Some(res) = win11_dialog_footer_buttons(
                        ui,
                        palette,
                        Id::new("net_ports_dlg"),
                        t.btn_save,
                        t.btn_cancel,
                    ) {
                        commit_dlg = res;
                        close_dlg = true;
                    }
                },
            );

            ui.ctx().data_mut(|d| {
                d.insert_temp(ports_dlg_draft_id, draft.clone());
                if close_dlg {
                    d.insert_temp(ports_dlg_open_id, false);
                }
            });
            if commit_dlg {
                if let Ok(p) = draft[0].trim().parse::<u16>() {
                    if p >= 1 {
                        cfg.network.socks_port = p;
                    }
                }
                if let Ok(p) = draft[1].trim().parse::<u16>() {
                    cfg.network.http_tunnel_port = p;
                }
                if let Ok(p) = draft[2].trim().parse::<u16>() {
                    if p >= 1 {
                        cfg.network.control_port = p;
                    }
                }
                if let Ok(p) = draft[3].trim().parse::<u16>() {
                    cfg.network.dns_port = p;
                }
                if let Ok(p) = draft[4].trim().parse::<u16>() {
                    cfg.network.trans_port = p;
                }
                port_conflicts.clear();
                action = Some(SettingsAction::SaveConfig);
            }
        }
        fluent_setting_toggle_row(
            ui,
            palette,
            &mut cfg.network.automap_hosts_on_resolve,
            t.tog_automap_onion,
        )
        .help(crate::i18n::tr("settings.network.automaphostsonresolve_when_app_looks_up_onion"));
        fluent_setting_toggle_row(
            ui,
            palette,
            &mut cfg.network.hardware_accel,
            t.tog_hardware_accel,
        )
        .help(crate::i18n::tr("settings.network.hardwareaccel_let_tor_use_cpu_s"));
        win11_csv_list_row(
            ui,
            palette,
            t,
            Id::new("net_reachable_addr"),
            t.lbl_reachable_addr,
            &mut cfg.network.reachable_addresses,
            "*:443",
        );
        let prev_loopback = cfg.network.control_bind_loopback_only;
        if fluent_setting_toggle_row(
            ui,
            palette,
            &mut cfg.network.control_bind_loopback_only,
            t.tog_ctrl_loopback,
        )
        .changed()
            && prev_loopback
            && !cfg.network.control_bind_loopback_only
        {
            cfg.network.control_bind_loopback_only = true;
            ui.ctx().data_mut(|d| d.insert_temp(loopback_warn_id, true));
        }
        ui.horizontal(|ui| {
            row_label(ui, palette, t.lbl_ctrl_auth);
            let auths = [
                (ControlAuthMode::Cookie, t.auth_cookie),
                (ControlAuthMode::HashedPassword, t.auth_password),
            ];
            fluent_dropdown(ui, palette, Id::new("ctrl_auth"), &mut cfg.network.control_auth_mode, &auths, 220.0);
            // A fixed password must never be empty (generate_torrc refuses it); give
            // the user a strong one immediately.
            if cfg.network.control_auth_mode == ControlAuthMode::HashedPassword
                && cfg.network.control_password_fixed
                && cfg.network.control_password.trim().is_empty()
            {
                cfg.network.control_password = Zeroizing::new(generate_random_password(24));
            }
            if cfg.network.control_auth_mode == ControlAuthMode::HashedPassword
                && cfg.network.control_password_fixed
                && fluent_button(ui, palette, Id::new("gen_ctrl_pw_btn"), t.btn_gen_password, 110.0).clicked()
            {
                cfg.network.control_password = Zeroizing::new(generate_random_password(24));
            }
        });
        if cfg.network.control_auth_mode == ControlAuthMode::HashedPassword {
            fluent_setting_toggle_row(ui, palette, &mut cfg.network.control_password_fixed, crate::i18n::tr("settings.secrets.ctrl_pw_fixed"))
                .help(crate::i18n::tr("settings.secrets.ctrl_pw_fixed_hint"));
        }
        if cfg.network.control_auth_mode == ControlAuthMode::HashedPassword && !cfg.network.control_password_fixed {
            ui.label(
                RichText::new(crate::i18n::tr("settings.secrets.ctrl_pw_session"))
                    .size(12.0)
                    .color(palette.text_secondary),
            );
        }
        if cfg.network.control_auth_mode == ControlAuthMode::HashedPassword && cfg.network.control_password_fixed {
            let mut pw = (*cfg.network.control_password).clone();
            win11_text_setting_row(
                ui,
                palette,
                t,
                Id::new("net_ctrl_pw"),
                t.lbl_password,
                &mut pw,
                "",
                true,
            );
            cfg.network.control_password = Zeroizing::new(pw);
        }
    });
    }

    if ui.ctx().data(|d| d.get_temp::<bool>(loopback_warn_id)).unwrap_or(false) {
        if let Some(confirmed) = fluent_confirm_dialog(
            ui.ctx(),
            palette,
            loopback_warn_id.with("win"),
            t.dlg_ctrl_loopback_title,
            t.dlg_ctrl_loopback_body,
            t.btn_confirm,
            t.btn_cancel,
        ) {
            cfg.network.control_bind_loopback_only = !confirmed;
            ui.ctx().data_mut(|d| d.insert_temp(loopback_warn_id, false));
        }
    }

    if which == SettingsSub::Proxy {
    fluent_card(ui, palette, |ui| {
        fluent_section_heading(ui, palette, crate::i18n::tr("settings.network.grp_proxy"));
        ui.label(
            RichText::new(crate::i18n::tr("settings.network.upstream_proxy_summary"))
                .size(12.0)
                .color(palette.text_secondary),
        )
        .on_hover_text(crate::i18n::tr("settings.network.upstream_proxy_hint"));
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            crate::widgets::row_label_hint(ui, palette, t.lbl_type, crate::i18n::tr("settings.network.upstream_proxy_hint"));
            let ptypes = [
                ("None".to_string(), t.proxy_none),
                ("SOCKS4".to_string(), "SOCKS4"),
                ("SOCKS5".to_string(), "SOCKS5"),
                ("HTTPS".to_string(), "HTTPS"),
            ];
            fluent_dropdown(ui, palette, Id::new("proxy_tp"), &mut cfg.network.proxy_type, &ptypes, 150.0);
        });
        if cfg.network.proxy_type != "None" {
            ui.add_space(4.0);
            fluent_card_divider(ui, palette);
            ui.add_space(4.0);
            let proxy_open = Id::new("net_proxy_edit_open");
            let proxy_draft = Id::new("net_proxy_edit_draft");
            let needs_auth = cfg.network.proxy_type == "SOCKS5" || cfg.network.proxy_type == "HTTPS";
            let unset = crate::i18n::tr("settings.win11_text_setting_row_inner.not_set").to_string();
            let addr_val = if cfg.network.proxy_address.trim().is_empty() {
                unset.clone()
            } else {
                cfg.network.proxy_address.clone()
            };
            let mut proxy_items = vec![(t.lbl_addr_ip_port, addr_val, false)];
            if needs_auth {
                let user_val = if cfg.network.proxy_username.trim().is_empty() {
                    unset.clone()
                } else {
                    cfg.network.proxy_username.clone()
                };
                let pw_val = if cfg.network.proxy_password.trim().is_empty() {
                    unset
                } else {
                    "••••••••".to_string()
                };
                proxy_items.push((t.lbl_username, user_val, false));
                proxy_items.push((t.lbl_password, pw_val, false));
            }
            edit_summary_row(
                ui,
                Id::new("net_proxy_summary_row"),
                70.0,
                |ui, max_w| {
                    muted_kv_grid(ui, palette, "net_proxy_summary_grid", &proxy_items, max_w, None);
                },
                |ui| {
                    if fluent_right_flat_button(
                        ui,
                        palette,
                        Id::new("net_proxy_edit_btn"),
                        crate::i18n::tr("settings.win11_text_setting_row_inner.edit"),
                    )
                    .clicked()
                    {
                        ui.ctx().data_mut(|d| {
                            d.insert_temp(proxy_open, true);
                            d.insert_temp(
                                proxy_draft,
                                [
                                    cfg.network.proxy_address.clone(),
                                    cfg.network.proxy_username.clone(),
                                    (*cfg.network.proxy_password).clone(),
                                ],
                            );
                        });
                    }
                },
            );
            if ui.ctx().data(|d| d.get_temp::<bool>(proxy_open)).unwrap_or(false) {
                let mut draft = ui.ctx().data(|d| {
                    d.get_temp::<[String; 3]>(proxy_draft).unwrap_or_else(|| {
                        [
                            cfg.network.proxy_address.clone(),
                            cfg.network.proxy_username.clone(),
                            (*cfg.network.proxy_password).clone(),
                        ]
                    })
                });
                let mut close = false;
                let mut commit = false;
                fluent_content_dialog(
                    ui.ctx(),
                    palette,
                    Id::new("net_proxy_edit_dlg"),
                    crate::i18n::tr("settings.proxy.edit_title"),
                    460.0,
                    |ui| {
                        ui.label(RichText::new(t.lbl_addr_ip_port).size(13.5).color(palette.text_primary));
                        ui.add_space(4.0);
                        fluent_text_edit(ui, palette, &mut draft[0], "127.0.0.1:1080", false, ui.available_width());
                        if needs_auth {
                            ui.add_space(10.0);
                            ui.label(RichText::new(t.lbl_username).size(13.5).color(palette.text_primary));
                            ui.add_space(4.0);
                            fluent_text_edit(ui, palette, &mut draft[1], "", false, ui.available_width());
                            ui.add_space(10.0);
                            ui.label(RichText::new(t.lbl_password).size(13.5).color(palette.text_primary));
                            ui.add_space(4.0);
                            fluent_text_edit(ui, palette, &mut draft[2], "", true, ui.available_width());
                        }
                    },
                    |ui| {
                        if let Some(res) = win11_dialog_footer_buttons(ui, palette, Id::new("net_px_dlg"), t.btn_save, t.btn_cancel) {
                            commit = res;
                            close = true;
                        }
                    },
                );
                ui.ctx().data_mut(|d| {
                    d.insert_temp(proxy_draft, draft.clone());
                    if close {
                        d.insert_temp(proxy_open, false);
                    }
                });
                if commit {
                    cfg.network.proxy_address = draft[0].trim().to_string();
                    if needs_auth {
                        cfg.network.proxy_username = draft[1].trim().to_string();
                        cfg.network.proxy_password = Zeroizing::new(draft[2].clone());
                    }
                    action = Some(SettingsAction::SaveConfig);
                }
            }
        }
    });
    }

    if which == SettingsSub::CircuitTiming {
    fluent_card(ui, palette, |ui| {
        fluent_section_heading(ui, palette, crate::i18n::tr("settings.network.grp_circuits"));
        let ct_open = Id::new("net_circ_timing_open");
        let ct_draft = Id::new("net_circ_timing_draft");
        let sec_unit = if t.is_en { "s" } else { "秒" };
        edit_summary_row(
            ui,
            Id::new("net_circ_timing_row"),
            122.0,
            |ui, max_w| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 2.0;
                    let tip = crate::i18n::tr("settings.network.auto_rotate_circuits_tip");
                    ui.label(
                        RichText::new(crate::i18n::tr("settings.network.auto_rotate_circuits"))
                            .size(13.5)
                            .color(palette.text_primary),
                    )
                    .on_hover_text(tip);
                    let (mark, mark_resp) = ui.allocate_exact_size(egui::vec2(18.0, 18.0), egui::Sense::click());
                    crate::widgets::paint_help_mark(ui.painter(), mark.center(), mark_resp.hovered());
                    crate::widgets::pinned_hint(ui.ctx(), Id::new("net_auto_rotate_help"), mark, tip);
                    mark_resp.outer_tip(tip);
                });
                ui.add_space(4.0);
                let items = [
                    (t.lbl_circ_life, format!("{} {sec_unit}", cfg.network.max_circuit_dirtiness), false),
                    (t.lbl_rebuild_interval, format!("{} {sec_unit}", cfg.network.new_circuit_period), false),
                    (t.lbl_or_timeout, format!("{} {sec_unit}", cfg.network.socks_timeout), false),
                    (t.lbl_build_timeout, format!("{} {sec_unit}", cfg.network.circuit_build_timeout), false),
                ];
                muted_kv_grid(ui, palette, "net_circ_timing_grid", &items, max_w, None);
            },
            |ui| {
                let edit_clicked = ui
                    .add_enabled_ui(cfg.network.auto_rotate_circuits, |ui| {
                        fluent_right_flat_button(
                            ui,
                            palette,
                            Id::new("net_circ_timing_edit_btn"),
                            crate::i18n::tr("settings.win11_text_setting_row_inner.edit"),
                        )
                    })
                    .inner
                    .clicked();
                if edit_clicked {
                    ui.ctx().data_mut(|d| {
                        d.insert_temp(ct_open, true);
                        d.insert_temp(
                            ct_draft,
                            [
                                cfg.network.max_circuit_dirtiness.to_string(),
                                cfg.network.new_circuit_period.to_string(),
                                cfg.network.socks_timeout.to_string(),
                                cfg.network.circuit_build_timeout.to_string(),
                            ],
                        );
                    });
                }
                ui.add_space(6.0);
                fluent_toggle(ui, palette, &mut cfg.network.auto_rotate_circuits, "");
            },
        );
        if ui.ctx().data(|d| d.get_temp::<bool>(ct_open)).unwrap_or(false) {
            let mut draft = ui.ctx().data(|d| {
                d.get_temp::<[String; 4]>(ct_draft).unwrap_or_else(|| {
                    [
                        cfg.network.max_circuit_dirtiness.to_string(),
                        cfg.network.new_circuit_period.to_string(),
                        cfg.network.socks_timeout.to_string(),
                        cfg.network.circuit_build_timeout.to_string(),
                    ]
                })
            });
            let mut close = false;
            let mut commit = false;
            fluent_content_dialog(
                ui.ctx(),
                palette,
                Id::new("net_circ_timing_dlg"),
                crate::i18n::tr("settings.network.edit_circuit_timing"),
                460.0,
                |ui| {
                    let unit = if t.is_en { "s" } else { "秒" };
                    let fields = [
                        (format!("{} ({unit})", t.lbl_circ_life.trim_end_matches(':')), "600"),
                        (format!("{} ({unit})", t.lbl_rebuild_interval.trim_end_matches(':')), "30"),
                        (format!("{} ({unit})", t.lbl_or_timeout.trim_end_matches(':')), "120"),
                        (format!("{} ({unit})", t.lbl_build_timeout.trim_end_matches(':')), "60"),
                    ];
                    for (i, (lbl, hint)) in fields.iter().enumerate() {
                        ui.label(RichText::new(lbl).size(13.5).color(palette.text_primary));
                        ui.add_space(4.0);
                        fluent_text_edit(ui, palette, &mut draft[i], hint, false, ui.available_width());
                        if i + 1 < fields.len() {
                            ui.add_space(10.0);
                        }
                    }
                },
                |ui| {
                    if let Some(res) = win11_dialog_footer_buttons(ui, palette, Id::new("net_ct_dlg"), t.btn_save, t.btn_cancel) {
                        commit = res;
                        close = true;
                    }
                },
            );
            ui.ctx().data_mut(|d| {
                d.insert_temp(ct_draft, draft.clone());
                if close {
                    d.insert_temp(ct_open, false);
                }
            });
            if commit {
                if let Ok(v) = draft[0].trim().parse::<u32>() {
                    cfg.network.max_circuit_dirtiness = v.clamp(10, 86400);
                    cfg.network.auto_rotate_interval_secs = cfg.network.max_circuit_dirtiness;
                }
                if let Ok(v) = draft[1].trim().parse::<u32>() {
                    cfg.network.new_circuit_period = v.clamp(10, 86400);
                }
                if let Ok(v) = draft[2].trim().parse::<u32>() {
                    cfg.network.socks_timeout = v.clamp(5, 3600);
                }
                if let Ok(v) = draft[3].trim().parse::<u32>() {
                    cfg.network.circuit_build_timeout = v.clamp(5, 3600);
                }
                action = Some(SettingsAction::SaveConfig);
            }
        }
        ui.add_space(4.0);
        fluent_card_divider(ui, palette);
        ui.add_space(4.0);
        fluent_setting_toggle_row(ui, palette, &mut cfg.network.learn_circuit_build_timeout, t.tog_learn_timeout)
            .help(crate::i18n::tr("settings.network.learncircuitbuildtimeout_adjust_circuit_build_timeout_actual"));
        fluent_setting_toggle_row(ui, palette, &mut cfg.network.enforce_distinct_subnets, t.tog_distinct_subnets)
            .help(crate::i18n::tr("settings.network.enforcedistinctsubnets_never_use_two_relays_from"));
        fluent_setting_toggle_row(ui, palette, &mut cfg.network.strict_nodes, t.tog_strict_nodes)
            .help(crate::i18n::tr("settings.network.strictnodes_obey_exclude_list_strictly_when"));
    });

    let ab = [
        (AutoBool::Auto, t.ab_auto),
        (AutoBool::Enabled, t.ab_enabled),
        (AutoBool::Disabled, t.ab_disabled),
    ];
    ui.add_space(10.0);
    fluent_card(ui, palette, |ui| {
        fluent_section_heading(ui, palette, crate::i18n::tr("settings.network.grp_conflux"));
        crate::reflow::wrapped(ui, |ui| {
            crate::widgets::row_group(ui, Id::new("conflux_en_grp"), |ui| {
                row_label_hint(ui, palette, t.lbl_conflux_split,
                    crate::i18n::tr("settings.network.conflux_confluxenabled_send_one_connection_over"),
                );
                fluent_dropdown(ui, palette, Id::new("conflux_en"), &mut cfg.network.conflux_enabled, &ab, 110.0);
            });
            crate::widgets::row_group(ui, Id::new("conflux_ux_grp"), |ui| {
                row_label(ui, palette, t.lbl_conflux_ux);
                let uxs = [
                    (ConfluxUx::Throughput, t.ux_throughput),
                    (ConfluxUx::Latency, t.ux_latency),
                    (ConfluxUx::ThroughputLowMem, t.ux_throughput_lowmem),
                    (ConfluxUx::LatencyLowMem, t.ux_latency_lowmem),
                ];
                fluent_dropdown(ui, palette, Id::new("conflux_ux"), &mut cfg.network.conflux_client_ux, &uxs, 175.0);
            });
        });
    });
    ui.add_space(10.0);
    fluent_card(ui, palette, |ui| {
        fluent_section_heading(ui, palette, crate::i18n::tr("settings.network.grp_padding"));
        crate::reflow::wrapped(ui, |ui| {
            crate::widgets::row_group(ui, Id::new("conn_pad_grp"), |ui| {
                row_label_hint(ui, palette, t.lbl_conn_padding,
                    crate::i18n::tr("settings.network.connectionpadding_send_dummy_padding_between_you"),
                );
                fluent_dropdown(ui, palette, Id::new("conn_pad"), &mut cfg.network.connection_padding, &ab, 110.0);
            });
        });
        fluent_setting_toggle_row(ui, palette, &mut cfg.network.reduced_connection_padding, t.tog_red_conn_pad)
            .help(crate::i18n::tr("settings.network.reducedconnectionpadding_send_fewer_padding_cells_save"));
        fluent_setting_toggle_row(ui, palette, &mut cfg.network.circuit_padding, t.tog_circ_pad)
            .help(crate::i18n::tr("settings.network.circuitpadding_pad_inside_circuits_hide_how"));
        fluent_setting_toggle_row(ui, palette, &mut cfg.network.reduced_circuit_padding, t.tog_red_circ_pad)
            .help(crate::i18n::tr("settings.network.reducedcircuitpadding_use_only_low_cost_circuit"));
    });
    ui.add_space(10.0);
    fluent_card(ui, palette, |ui| {
        fluent_section_heading(ui, palette, crate::i18n::tr("settings.network.grp_ip"));
        fluent_setting_toggle_row(ui, palette, &mut cfg.network.client_use_ipv4, t.tog_use_ipv4)
            .help(crate::i18n::tr("settings.network.clientuseipv4_allow_ipv4_connections_entry_relays"));
        fluent_setting_toggle_row(ui, palette, &mut cfg.network.client_use_ipv6, t.tog_use_ipv6)
            .help(crate::i18n::tr("settings.network.clientuseipv6_allow_ipv6_connections_entry_relays"));
        ui.horizontal(|ui| {
            row_label(ui, palette, t.lbl_prefer_ipv6);
            fluent_dropdown(ui, palette, Id::new("pref_v6"), &mut cfg.network.client_prefer_ipv6_orport, &ab, 110.0);
        });
    });
    }

    if let Some(a) = render_network_tail(ui, palette, t, cfg, which, onionoo) {
        action = Some(a);
    }
    action
}

fn render_bridges_card(
    ui: &mut Ui,
    palette: &FluentPalette,
    t: &Texts,
    cfg: &mut AppConfig,
    bridges_text: &mut String,
    moat: &mut MoatView,
    builtin_cache: &tcp_core::moat::BuiltinBridgesCache,
) -> Option<SettingsAction> {
    let mut action = None;
    fluent_card(ui, palette, |ui| {
        use tcp_core::config::BridgeMode;
        let builtin_lines = |kind: &str| -> Vec<String> {
            let cached = builtin_cache.get(kind);
            if cached.is_empty() {
                tcp_core::moat::snapshot(kind).iter().map(|s| s.to_string()).collect()
            } else {
                cached.to_vec()
            }
        };
        crate::reflow::wrapped(ui, |ui| {
            ui.spacing_mut().interact_size.y = 28.0;
            fluent_toggle(
                ui,
                palette,
                &mut cfg.network.use_bridges,
                crate::i18n::tr("settings.bridges_card.bridges"),
            )
            .help(bridges_hint());
            ui.add_space(12.0);
            crate::widgets::row_group(ui, Id::new("bridge_mode_grp"), |ui| {
                crate::widgets::row_label_hint(ui, palette,
                    t.lbl_type,
                    crate::i18n::tr("settings.bridges_card.type_hint"),
                );
                let mut mode_idx = usize::from(cfg.network.bridge_mode == BridgeMode::Custom);
                if crate::widgets::fluent_segmented(
                    ui,
                    palette,
                    Id::new("bridge_source_mode_seg"),
                    &mut mode_idx,
                    &[t.br_builtin, t.br_custom],
                ) {
                    cfg.network.bridge_mode = if mode_idx == 0 {
                        BridgeMode::BuiltIn
                    } else {
                        BridgeMode::Custom
                    };
                    action = Some(SettingsAction::SaveConfig);
                }
            });
            if cfg.network.bridge_mode == BridgeMode::BuiltIn {
                let kind_idx = tcp_core::moat::BUILTIN_KINDS.iter().position(|k| *k == cfg.network.builtin_bridge_kind).unwrap_or(0) as i32;
                ui.ctx().data_mut(|d| d.insert_temp(Id::new(("builtin_br_tbl", "order")), kind_idx));
                let kinds: Vec<(String, &str)> = tcp_core::moat::BUILTIN_KINDS
                    .iter()
                    .map(|k| (k.to_string(), *k))
                    .collect();
                if fluent_dropdown(
                    ui,
                    palette,
                    Id::new("bridge_builtin_kind_dd"),
                    &mut cfg.network.builtin_bridge_kind,
                    &kinds,
                    120.0,
                ) {
                    action = Some(SettingsAction::SaveConfig);
                }
            }
            let active_lines_count: Vec<String> = match cfg.network.bridge_mode {
                BridgeMode::BuiltIn => builtin_lines(&cfg.network.builtin_bridge_kind),
                BridgeMode::Custom => cfg.network.bridges.clone(),
            };
            let avail = active_lines_count
                .iter()
                .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
                .count();
            crate::widgets::trailing_note(ui, palette, crate::trf!("settings.bridges_card.available", total_br = avail));
        });
        let active_lines: Vec<String> = match cfg.network.bridge_mode {
            BridgeMode::BuiltIn => builtin_lines(&cfg.network.builtin_bridge_kind),
            BridgeMode::Custom => cfg.network.bridges.clone(),
        };
        // Every bridge transport needs an enabled client plugin below to run it.
        let missing_pt: Vec<String> = {
            let mut used: Vec<String> = active_lines
                .iter()
                .filter_map(|l| {
                    let l = l.trim();
                    if l.is_empty() || l.starts_with('#') {
                        return None;
                    }
                    let first = l.split_whitespace().next()?;
                    // Plain "IP:port fingerprint" bridges need no plugin.
                    (!first.contains(':') && !first.contains('.')).then(|| first.to_ascii_lowercase())
                })
                .collect();
            used.sort();
            used.dedup();
            used.into_iter()
                .filter(|pt| {
                    !cfg.transports.entries.iter().any(|e| {
                        e.enabled
                            && !e.role.eq_ignore_ascii_case("server")
                            && e.protocols.split(',').any(|p| p.trim().eq_ignore_ascii_case(pt))
                    })
                })
                .collect()
        };
        if !missing_pt.is_empty() {
            ui.label(
                RichText::new(crate::trf!("settings.bridges_card.missing_transport_plugin", pt = missing_pt.join(", ")))
                    .size(12.0)
                    .color(palette.status_warn),
            );
        }
        ui.add_space(4.0);
        fluent_card_divider(ui, palette);
        ui.add_space(4.0);
        // Built-in or custom: the new list slides in from the side of the choice.
        let mode_slide = crate::list_anim::SwitchSlide::begin(ui, Id::new("bridge_source_slide"), i32::from(cfg.network.bridge_mode != BridgeMode::BuiltIn));
        if cfg.network.bridge_mode == BridgeMode::BuiltIn {
            // Source of the built-in list and the Moat update.
            let kind = cfg.network.builtin_bridge_kind.clone();
            let src = if builtin_cache.get(&kind).is_empty() {
                crate::i18n::tr("settings.moat.source_snapshot").to_string()
            } else {
                let secs = (tcp_core::clock::unix_now_u64()).saturating_sub(builtin_cache.fetched_unix);
                let when = tcp_core::clock::format_local_unix(builtin_cache.fetched_unix as i64, "%Y-%m-%d %H:%M").unwrap_or_default();
                let rel = if secs < 3600 {
                    crate::trf!("settings.moat.age_minutes", n = (secs / 60).max(1))
                } else if secs < 48 * 3600 {
                    crate::trf!("settings.moat.age_hours", n = secs / 3600)
                } else {
                    crate::trf!("settings.moat.age_days", n = secs / 86_400)
                };
                let age = format!("{when}, {rel}");
                crate::trf!("settings.moat.source_online", age = age, route = moat_route_label(&builtin_cache.route))
            };
            crate::reflow::wrapped(ui, |ui| {
                crate::widgets::title_hint(ui, palette, crate::i18n::tr("settings.moat.builtin_title"), 13.5, true, crate::i18n::tr("settings.moat.builtin_hint"));
                ui.label(RichText::new(src).size(12.5).color(palette.text_secondary));
            });
            crate::reflow::wrapped(ui, |ui| {
                moat_route_dropdown(ui, palette, cfg);
                let busy = moat.busy == Some(MoatJobKind::Builtin);
                let lbl = if busy {
                    crate::i18n::tr("settings.moat.updating")
                } else {
                    crate::i18n::tr("settings.moat.update_builtin")
                };
                crate::widgets::wrap_before_flat_button(ui, "⟳", lbl);
                ui.add_enabled_ui(moat.busy.is_none(), |ui| {
                    if fluent_flat_text_button(ui, palette, Id::new("moat_update_builtin"), Some("⟳"), lbl).clicked() {
                        action = Some(SettingsAction::MoatUpdateBuiltin);
                    }
                });
                if !moat.status.is_empty() && moat.settings_for.is_none() {
                    ui.label(
                        RichText::new(&moat.status)
                            .size(12.0)
                            .color(if moat.status_ok { palette.status_ok } else { palette.status_warn }),
                    );
                }
            });
            if fluent_setting_toggle_row(ui, palette, &mut cfg.network.moat_auto_update, &crate::trf!("settings.moat.auto_update", days = cfg.network.moat_update_days)).changed() {
                action = Some(SettingsAction::SaveConfig);
            }
            ui.add_space(4.0);
            let rows: Vec<BridgeCols> = active_lines.iter().filter_map(|l| BridgeCols::parse(l)).collect();
            let builtin_skip_th = (cfg.network.exclude_unsuitable_bridges && cfg.network.bridge_max_dir_errors > 0)
                .then_some(cfg.network.bridge_max_dir_errors);
            let failing_n = builtin_skip_th
                .map(|th| {
                    let health: std::collections::BTreeMap<String, tcp_core::bridges::BridgeHealth> =
                        ui.ctx().data(|d| d.get_temp(Id::new(BRIDGE_HEALTH_ID))).unwrap_or_default();
                    rows.iter()
                        .filter(|r| {
                            tcp_core::bridges::bridge_key(&r.line)
                                .and_then(|k| health.get(&k))
                                .is_some_and(|h| h.fail_streak >= th)
                        })
                        .count()
                })
                .unwrap_or(0);
            crate::reflow::wrapped(ui, |ui| {
                ui.label(RichText::new(crate::i18n::tr("settings.moat.builtin_readonly")).size(12.0).color(palette.text_secondary));
                if !rows.is_empty() && failing_n > 0 && failing_n < rows.len() {
                    ui.label(
                        RichText::new(crate::trf!("settings.bridges_card.builtin_skipped_note", n = failing_n))
                            .size(12.0)
                            .color(palette.status_warn),
                    );
                } else if !rows.is_empty() && failing_n == rows.len() {
                    ui.label(
                        RichText::new(crate::i18n::tr("settings.bridges_card.builtin_all_failing_note"))
                            .size(12.0)
                            .color(palette.status_warn),
                    );
                }
            });
            // Same columns as the custom list (transport, address, fingerprint, rest).
            render_bridge_rows(
                ui,
                palette,
                &rows,
                "builtin_br_tbl",
                160.0,
                &[],
                builtin_cache.fetched_unix as i64,
                builtin_skip_th,
            );
        } else {
            // Ways to request bridges of one's own.
            crate::reflow::wrapped(ui, |ui| {
                ui.spacing_mut().interact_size.y = 28.0;
                crate::widgets::row_group(ui, Id::new("req_br_type_grp"), |ui| {
                    row_label(ui, palette, t.lbl_get_custom_bridge);
                    let bt_opts = [
                        ("obfs4".to_string(), "obfs4"),
                        ("webtunnel".to_string(), "webtunnel"),
                        ("vanilla".to_string(), t.br_no_pt),
                    ];
                    fluent_dropdown(ui, palette, Id::new("req_br_type_dd"), &mut cfg.network.request_bridge_type, &bt_opts, 125.0);
                });
                fluent_checkbox(ui, palette, &mut cfg.network.request_ipv6_bridges, crate::i18n::tr("settings.bridges_card.ipv6_web_only"));
                if fluent_flat_text_button(
                    ui,
                    palette,
                    Id::new("br_open_web_btn"),
                    Some("🌐"),
                    crate::i18n::tr("settings.bridges_card.open_bridges_website"),
                )
                .clicked()
                {
                    let mut url = format!(
                        "https://bridges.torproject.org/bridges?transport={}",
                        cfg.network.request_bridge_type
                    );
                    if cfg.network.request_ipv6_bridges {
                        url.push_str("&ipv6=yes");
                    }
                    crate::widgets::open_link(ui.ctx(), url);
                }
                if fluent_flat_text_button(
                    ui,
                    palette,
                    Id::new("br_open_tg_btn"),
                    Some("💬"),
                    crate::i18n::tr("settings.bridges_card.telegram_bot"),
                )
                .clicked()
                {
                    crate::widgets::open_link(ui.ctx(), "https://t.me/GetBridgesBot");
                }
                if fluent_flat_text_button(
                    ui,
                    palette,
                    Id::new("br_copy_mail_btn"),
                    Some("📋"),
                    crate::i18n::tr("settings.bridges_card.copy_request_e_mail_address"),
                )
                .clicked()
                {
                    ui.ctx().copy_text("bridges@torproject.org".to_string());
                }
            });
            if win11_hosts_style_list_row_core_ex(
                ui,
                palette,
                t,
                Id::new("net_bridges_list"),
                crate::i18n::tr("settings.bridges_card.bridge_list_obfs4_webtunnel_snowflake_conjure"),
                &mut cfg.network.bridges,
                None,
                &[],
                crate::i18n::tr("settings.bridges_card.bridge_line"),
                "obfs4 1.2.3.4:443 FINGERPRINT cert=... iat-mode=0",
                crate::i18n::tr("settings.bridges_card.please_enter_non_empty_bridge_line"),
                false,
                false,
                Some(&mut cfg.network.pinned_bridges),
                "custom_br_tbl",
            ) {
                *bridges_text = cfg.network.bridges.join("\n");
                action = Some(SettingsAction::SaveConfig);
            }
        }
        mode_slide.end(ui);
        ui.add_space(6.0);
        fluent_card_divider(ui, palette);
        ui.add_space(4.0);
        // Switch + summary with an Edit button; the waiting time is set in a dialog.
        let assist_id = Id::new("net_assist_edit");
        let was_on = cfg.network.connect_assist;
        let summary = crate::trf!("settings.assist.summary", n = cfg.network.connect_assist_timeout_secs);
        let row = ui.scope(|ui| {
            fluent_setting_togglable_edit_row(
                ui,
                palette,
                assist_id.with("btn"),
                crate::i18n::tr("settings.assist.toggle"),
                &summary,
                crate::i18n::tr("settings.win11_text_setting_row_inner.edit"),
                &mut cfg.network.connect_assist,
            )
        });
        row.response.help(crate::i18n::tr("settings.assist.hint"));
        if row.inner {
            let v = cfg.network.connect_assist_timeout_secs.to_string();
            ui.ctx().data_mut(|d| d.insert_temp(assist_id, Some(v)));
        }
        if cfg.network.connect_assist != was_on {
            action = Some(SettingsAction::SaveConfig);
        }
        if let Some(mut draft) = ui.ctx().data(|d| d.get_temp::<Option<String>>(assist_id).flatten()) {
            let mut done: Option<bool> = None;
            fluent_content_dialog(
                ui.ctx(),
                palette,
                assist_id.with("dlg"),
                crate::i18n::tr("app.assist.title"),
                380.0,
                |ui| {
                    ui.label(RichText::new(crate::i18n::tr("settings.assist.timeout")).size(13.0));
                    ui.add_space(4.0);
                    fluent_text_edit(ui, palette, &mut draft, "90", false, ui.available_width());
                    ui.add_space(4.0);
                    ui.label(RichText::new(crate::i18n::tr("settings.assist.timeout_range")).size(12.0).color(palette.text_secondary));
                },
                |ui| {
                    done = win11_dialog_footer_buttons(ui, palette, assist_id, t.btn_save, t.btn_cancel);
                },
            );
            match done {
                Some(true) => {
                    if let Ok(v) = draft.trim().parse::<u16>() {
                        cfg.network.connect_assist_timeout_secs = v.clamp(30, 600);
                        action = Some(SettingsAction::SaveConfig);
                    }
                    ui.ctx().data_mut(|d| d.insert_temp::<Option<String>>(assist_id, None));
                }
                Some(false) => ui.ctx().data_mut(|d| d.insert_temp::<Option<String>>(assist_id, None)),
                None => ui.ctx().data_mut(|d| d.insert_temp(assist_id, Some(draft))),
            }
        }
        ui.add_space(6.0);
        fluent_card_divider(ui, palette);
        ui.add_space(4.0);
        let lim_open_id = Id::new("net_lim_br_open");
        let lim_draft_id = Id::new("net_lim_br_draft");
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                crate::widgets::title_hint(
                    ui,
                    palette,
                    t.tog_limit_bridges,
                    13.5,
                    false,
                    crate::i18n::tr("settings.bridges_card.limit_hint"),
                );
                ui.label(
                    RichText::new(format!("{} {}", t.lbl_max_bridges, cfg.network.bridges_limit_max))
                        .size(12.0)
                        .color(palette.text_secondary),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let edit_clicked = ui
                    .add_enabled_ui(cfg.network.use_bridges_limit, |ui| {
                        fluent_right_flat_button(
                            ui,
                            palette,
                            Id::new("net_lim_br_edit_btn"),
                            crate::i18n::tr("settings.win11_text_setting_row_inner.edit"),
                        )
                    })
                    .inner
                    .clicked();
                if edit_clicked {
                    ui.ctx().data_mut(|d| {
                        d.insert_temp(lim_open_id, true);
                        d.insert_temp(lim_draft_id, cfg.network.bridges_limit_max.to_string());
                    });
                }
                ui.add_space(6.0);
                fluent_toggle(ui, palette, &mut cfg.network.use_bridges_limit, "");
            });
        });
        if ui.ctx().data(|d| d.get_temp::<bool>(lim_open_id)).unwrap_or(false) {
            let mut draft = ui.ctx().data(|d| {
                d.get_temp::<String>(lim_draft_id)
                    .unwrap_or_else(|| cfg.network.bridges_limit_max.to_string())
            });
            let mut close = false;
            let mut commit = false;
            fluent_content_dialog(
                ui.ctx(),
                palette,
                Id::new("net_lim_br_dlg"),
                crate::i18n::tr("settings.bridges_card.edit_bridge_limit"),
                420.0,
                |ui| {
                    ui.label(RichText::new(format!("{} (1-64)", t.lbl_max_bridges)).size(13.5).color(palette.text_primary));
                    ui.add_space(4.0);
                    fluent_text_edit(ui, palette, &mut draft, "8", false, ui.available_width());
                },
                |ui| {
                    if let Some(res) = win11_dialog_footer_buttons(ui, palette, Id::new("net_lb_dlg"), t.btn_save, t.btn_cancel) {
                        commit = res;
                        close = true;
                    }
                },
            );
            ui.ctx().data_mut(|d| {
                d.insert_temp(lim_draft_id, draft.clone());
                if close {
                    d.insert_temp(lim_open_id, false);
                }
            });
            if commit {
                if let Ok(v) = draft.trim().parse::<u16>() {
                    cfg.network.bridges_limit_max = v.clamp(1, 64);
                }
                action = Some(SettingsAction::SaveConfig);
            }
        }
        ui.add_space(4.0);
        fluent_card_divider(ui, palette);
        ui.add_space(4.0);
        crate::reflow::wrapped(ui, |ui| {
            crate::widgets::row_group(ui, Id::new("br_prio_grp"), |ui| {
                crate::widgets::row_label_hint(ui, palette, t.lbl_priority, crate::i18n::tr("settings.bridges_card.priority_hint"));
                // Bridges carry no bandwidth figures (they are never probed): that mode
                // ordered like the list.
                if cfg.network.bridges_priority == BridgePriorityMode::Bandwidth {
                    cfg.network.bridges_priority = BridgePriorityMode::Order;
                }
                let bp = [
                    (BridgePriorityMode::Order, t.prio_order),
                    (BridgePriorityMode::Ping, t.prio_ping),
                    (BridgePriorityMode::Random, t.prio_random),
                ];
                fluent_dropdown(ui, palette, Id::new("br_prio"), &mut cfg.network.bridges_priority, &bp, 130.0);
            });
        });
        let is_custom_mode = cfg.network.bridge_mode == BridgeMode::Custom;
        let exclude_tip = if is_custom_mode {
            crate::i18n::tr("settings.bridges_card.before_each_tor_start_test_every")
        } else {
            crate::i18n::tr("settings.bridges_card.builtin_exclude_hint")
        };
        fluent_setting_toggle_row(ui, palette, &mut cfg.network.exclude_unsuitable_bridges, t.tog_exclude_unsuitable_br)
            .help(exclude_tip);
        if is_custom_mode {
            fluent_setting_toggle_row(ui, palette, &mut cfg.network.cache_new_bridges, t.tog_cache_new_br)
                .help(crate::i18n::tr("settings.bridges_card.panel_never_fetches_bridges_by_itself"));
        }
        ui.add_space(4.0);
        fluent_card_divider(ui, palette);
        ui.add_space(4.0);
        let br_scan_open = Id::new("net_br_scan_open");
        let br_scan_draft = Id::new("net_br_scan_draft");
        edit_summary_row(
            ui,
            Id::new("net_br_scan_summary_row"),
            70.0,
            |ui, max_w| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 2.0;
                    let title = crate::i18n::tr("settings.bridges_card.health_title");
                    let tip = if is_custom_mode {
                        crate::i18n::tr("settings.bridges_card.health_hint")
                    } else {
                        crate::i18n::tr("settings.bridges_card.health_hint_builtin")
                    };
                    ui.label(RichText::new(title).size(13.5).color(palette.text_primary)).on_hover_text(tip);
                    let (mark, mark_resp) = ui.allocate_exact_size(egui::vec2(18.0, 18.0), egui::Sense::click());
                    crate::widgets::paint_help_mark(ui.painter(), mark.center(), mark_resp.hovered());
                    crate::widgets::pinned_hint(ui.ctx(), Id::new("net_br_scan_help"), mark, tip);
                    mark_resp.outer_tip(tip);
                });
                ui.add_space(4.0);
                let mut br_items = vec![
                    (
                        crate::i18n::tr("settings.bridges_card.delay_between_checks"),
                        crate::trf!("settings.bridges_card.s", a0 = cfg.network.bridge_check_delay_secs),
                        false,
                    ),
                    (
                        crate::i18n::tr("settings.bridges_card.max_directory_errors"),
                        crate::trf!("settings.bridges_card.text", a0 = cfg.network.bridge_max_dir_errors),
                        false,
                    ),
                ];
                if is_custom_mode {
                    br_items.push((
                        crate::i18n::tr("settings.bridges_card.queue_size"),
                        crate::trf!("settings.bridges_card.text", a0 = cfg.network.bridge_queue_size),
                        false,
                    ));
                }
                muted_kv_grid(ui, palette, "net_br_scan_grid", &br_items, max_w, None);
            },
            |ui| {
                let edit_clicked = fluent_right_flat_button(
                    ui,
                    palette,
                    Id::new("net_br_scan_edit_btn"),
                    crate::i18n::tr("settings.win11_text_setting_row_inner.edit"),
                )
                .clicked();
                if edit_clicked {
                    ui.ctx().data_mut(|d| {
                        d.insert_temp(br_scan_open, true);
                        d.insert_temp(
                            br_scan_draft,
                            [
                                cfg.network.bridge_check_delay_secs.to_string(),
                                cfg.network.bridge_max_dir_errors.to_string(),
                                cfg.network.bridge_queue_size.to_string(),
                            ],
                        );
                    });
                }
            },
        );
        if ui.ctx().data(|d| d.get_temp::<bool>(br_scan_open)).unwrap_or(false) {
            let mut draft = ui.ctx().data(|d| {
                d.get_temp::<[String; 3]>(br_scan_draft).unwrap_or_else(|| {
                    [
                        cfg.network.bridge_check_delay_secs.to_string(),
                        cfg.network.bridge_max_dir_errors.to_string(),
                        cfg.network.bridge_queue_size.to_string(),
                    ]
                })
            });
            let mut close = false;
            let mut commit = false;
            fluent_content_dialog(
                ui.ctx(),
                palette,
                Id::new("net_br_scan_dlg"),
                crate::i18n::tr("settings.bridges_card.edit_bridge_scan_parameters"),
                460.0,
                |ui| {
                    let mut fields = vec![
                        (crate::i18n::tr("settings.bridges_card.delay_between_checks_s"), "15"),
                        (crate::i18n::tr("settings.bridges_card.max_directory_errors_2"), "3"),
                    ];
                    if is_custom_mode {
                        fields.push((crate::i18n::tr("settings.bridges_card.queue_size_2"), "128"));
                    }
                    for (i, (lbl, hint)) in fields.iter().enumerate() {
                        ui.label(RichText::new(*lbl).size(13.5).color(palette.text_primary));
                        ui.add_space(4.0);
                        fluent_text_edit(ui, palette, &mut draft[i], hint, false, ui.available_width());
                        if i + 1 < fields.len() {
                            ui.add_space(10.0);
                        }
                    }
                },
                |ui| {
                    if let Some(res) = win11_dialog_footer_buttons(ui, palette, Id::new("net_bs_dlg"), t.btn_save, t.btn_cancel) {
                        commit = res;
                        close = true;
                    }
                },
            );
            ui.ctx().data_mut(|d| {
                d.insert_temp(br_scan_draft, draft.clone());
                if close {
                    d.insert_temp(br_scan_open, false);
                }
            });
            if commit {
                if let Ok(v) = draft[0].trim().parse::<u16>() {
                    cfg.network.bridge_check_delay_secs = v.clamp(1, 3600);
                }
                if let Ok(v) = draft[1].trim().parse::<u16>() {
                    cfg.network.bridge_max_dir_errors = v.min(100);
                }
                if is_custom_mode {
                    if let Ok(v) = draft[2].trim().parse::<u16>() {
                        cfg.network.bridge_queue_size = v.clamp(1, 4096);
                    }
                }
                action = Some(SettingsAction::SaveConfig);
            }
        }
    });
    action
}

fn render_network_tail(
    ui: &mut Ui,
    palette: &FluentPalette,
    t: &Texts,
    cfg: &mut AppConfig,
    which: SettingsSub,
    onionoo: Option<&crate::views::monitor::OnionooView>,
) -> Option<SettingsAction> {
    let mut action = None;
    if which == SettingsSub::BandwidthGuards {
    fluent_card(ui, palette, |ui| {
        fluent_section_heading(ui, palette, crate::i18n::tr("settings.network.grp_bandwidth"));
        ui.add_space(4.0);
        let bw_open = Id::new("net_bw_limit_open");
        let bw_draft = Id::new("net_bw_limit_draft");
        let unlim_lbl = crate::i18n::tr("settings.val.unlimited").to_string();
        let def_lbl = crate::i18n::tr("settings.val.default").to_string();
        let bw_items = [
            (
                t.lbl_bw_rate,
                if cfg.network.bandwidth_rate_kb == 0 {
                    unlim_lbl.clone()
                } else {
                    format!("{} KB/s", cfg.network.bandwidth_rate_kb)
                },
                false,
            ),
            (
                t.lbl_bw_burst,
                if cfg.network.bandwidth_burst_kb == 0 {
                    unlim_lbl
                } else {
                    format!("{} KB/s", cfg.network.bandwidth_burst_kb)
                },
                false,
            ),
        ];
        edit_summary_row(
            ui,
            Id::new("net_bw_limit_row"),
            122.0,
            |ui, max_w| {
                muted_kv_grid(ui, palette, "net_bw_limit_grid", &bw_items, max_w, Some(2));
            },
            |ui| {
                if fluent_right_flat_button(
                    ui,
                    palette,
                    Id::new("net_bw_limit_edit_btn"),
                    crate::i18n::tr("settings.win11_text_setting_row_inner.edit"),
                )
                .clicked()
                {
                    ui.ctx().data_mut(|d| {
                        d.insert_temp(bw_open, true);
                        d.insert_temp(
                            bw_draft,
                            [
                                cfg.network.bandwidth_rate_kb.to_string(),
                                cfg.network.bandwidth_burst_kb.to_string(),
                            ],
                        );
                    });
                }
            },
        );
        if ui.ctx().data(|d| d.get_temp::<bool>(bw_open)).unwrap_or(false) {
            let mut draft = ui.ctx().data(|d| {
                d.get_temp::<[String; 2]>(bw_draft).unwrap_or_else(|| {
                    [
                        cfg.network.bandwidth_rate_kb.to_string(),
                        cfg.network.bandwidth_burst_kb.to_string(),
                    ]
                })
            });
            let mut close = false;
            let mut commit = false;
            fluent_content_dialog(
                ui.ctx(),
                palette,
                Id::new("net_bw_limit_dlg"),
                crate::i18n::tr("settings.network_tail.edit_global_bandwidth_limits"),
                440.0,
                |ui| {
                    let bw_rate_lbl = format!("{} (KB/s, 0={})", t.lbl_bw_rate.trim_end_matches(':'), crate::i18n::tr("settings.val.unlimited"));
                    let bw_burst_lbl = format!("{} (KB/s, 0={})", t.lbl_bw_burst.trim_end_matches(':'), crate::i18n::tr("settings.val.unlimited"));
                    let fields = [(bw_rate_lbl, "0"), (bw_burst_lbl, "0")];
                    for (i, (lbl, hint)) in fields.iter().enumerate() {
                        ui.label(RichText::new(lbl).size(13.5).color(palette.text_primary));
                        ui.add_space(4.0);
                        fluent_text_edit(ui, palette, &mut draft[i], hint, false, ui.available_width());
                        if i == 0 {
                            ui.add_space(10.0);
                        }
                    }
                },
                |ui| {
                    if let Some(res) = win11_dialog_footer_buttons(ui, palette, Id::new("net_bw_dlg"), t.btn_save, t.btn_cancel) {
                        commit = res;
                        close = true;
                    }
                },
            );
            ui.ctx().data_mut(|d| {
                d.insert_temp(bw_draft, draft.clone());
                if close {
                    d.insert_temp(bw_open, false);
                }
            });
            if commit {
                if let Ok(v) = draft[0].trim().parse::<u32>() {
                    cfg.network.bandwidth_rate_kb = v.min(1_000_000);
                }
                if let Ok(v) = draft[1].trim().parse::<u32>() {
                    cfg.network.bandwidth_burst_kb = v.min(1_000_000);
                }
                action = Some(SettingsAction::SaveConfig);
            }
        }
        ui.add_space(4.0);
        fluent_card_divider(ui, palette);
        ui.add_space(4.0);
        let g_open = Id::new("net_guards_param_open");
        let g_draft = Id::new("net_guards_param_draft");
        let g_items = [
            (
                t.lbl_num_primary_guards,
                if cfg.network.num_primary_guards == 0 {
                    def_lbl.clone()
                } else {
                    cfg.network.num_primary_guards.to_string()
                },
                false,
            ),
            (
                t.lbl_paths_needed,
                if cfg.network.paths_needed_to_build_circuits <= 0.0 {
                    def_lbl
                } else {
                    format!("{:.2}", cfg.network.paths_needed_to_build_circuits)
                },
                false,
            ),
        ];
        edit_summary_row(
            ui,
            Id::new("net_guards_param_row"),
            122.0,
            |ui, max_w| {
                ui.add(
                    egui::Label::new(
                        RichText::new(t.tog_use_guards).size(13.5).color(palette.text_primary),
                    )
                    .wrap(),
                );
                ui.add_space(4.0);
                muted_kv_grid(ui, palette, "net_guards_param_grid", &g_items, max_w, Some(2));
            },
            |ui| {
                let edit_clicked = ui
                    .add_enabled_ui(cfg.network.use_entry_guards, |ui| {
                        fluent_right_flat_button(
                            ui,
                            palette,
                            Id::new("net_guards_param_edit_btn"),
                            crate::i18n::tr("settings.win11_text_setting_row_inner.edit"),
                        )
                    })
                    .inner
                    .clicked();
                if edit_clicked {
                    ui.ctx().data_mut(|d| {
                        d.insert_temp(g_open, true);
                        d.insert_temp(
                            g_draft,
                            [
                                cfg.network.num_primary_guards.to_string(),
                                format!("{:.2}", cfg.network.paths_needed_to_build_circuits),
                            ],
                        );
                    });
                }
                ui.add_space(6.0);
                fluent_toggle(ui, palette, &mut cfg.network.use_entry_guards, "");
            },
        );
        if ui.ctx().data(|d| d.get_temp::<bool>(g_open)).unwrap_or(false) {
            let mut draft = ui.ctx().data(|d| {
                d.get_temp::<[String; 2]>(g_draft).unwrap_or_else(|| {
                    [
                        cfg.network.num_primary_guards.to_string(),
                        format!("{:.2}", cfg.network.paths_needed_to_build_circuits),
                    ]
                })
            });
            let mut close = false;
            let mut commit = false;
            fluent_content_dialog(
                ui.ctx(),
                palette,
                Id::new("net_guards_param_dlg"),
                crate::i18n::tr("settings.network_tail.edit_guard_parameters"),
                440.0,
                |ui| {
                    let np_lbl = format!("{} (0={})", t.lbl_num_primary_guards.trim_end_matches(':'), crate::i18n::tr("settings.val.default"));
                    let pn_lbl = format!("{} (0={})", t.lbl_paths_needed.trim_end_matches(':'), crate::i18n::tr("settings.val.default"));
                    let fields = [(np_lbl, "3"), (pn_lbl, "0.60")];
                    for (i, (lbl, hint)) in fields.iter().enumerate() {
                        ui.label(RichText::new(lbl).size(13.5).color(palette.text_primary));
                        ui.add_space(4.0);
                        fluent_text_edit(ui, palette, &mut draft[i], hint, false, ui.available_width());
                        if i == 0 {
                            ui.add_space(10.0);
                        }
                    }
                },
                |ui| {
                    if let Some(res) = win11_dialog_footer_buttons(ui, palette, Id::new("net_gp_dlg"), t.btn_save, t.btn_cancel) {
                        commit = res;
                        close = true;
                    }
                },
            );
            ui.ctx().data_mut(|d| {
                d.insert_temp(g_draft, draft.clone());
                if close {
                    d.insert_temp(g_open, false);
                }
            });
            if commit {
                if let Ok(v) = draft[0].trim().parse::<u8>() {
                    cfg.network.num_primary_guards = v.min(16);
                }
                if let Ok(v) = draft[1].trim().parse::<f32>() {
                    cfg.network.paths_needed_to_build_circuits = v.clamp(0.0, 0.95);
                }
                action = Some(SettingsAction::SaveConfig);
            }
        }
        ui.add_space(4.0);
        fluent_card_divider(ui, palette);
        ui.add_space(4.0);
        fluent_setting_toggle_row(ui, palette, &mut cfg.lists.vanguards_lite_enabled, t.tog_vanguards)
            .help(crate::i18n::tr("settings.network_tail.protects_both_browsing_onion_websites_hosting"));
    });
    }

    ui.add_space(10.0);
    // Node Scanner configuration card (moved from Transports)
    if which == SettingsSub::Scanner {
    fluent_card(ui, palette, |ui| {
        crate::widgets::fluent_section_heading(ui, palette, crate::i18n::tr("settings.scanner.card_title"));
        fluent_setting_toggle_row(ui, palette, &mut cfg.scanner.enable_detect_alive, t.tog_detect_alive)
            .help(crate::i18n::tr("settings.network_tail.test_tcp_connection_whether_relay_s"));
        fluent_setting_toggle_row(ui, palette, &mut cfg.scanner.enable_ping_measure, t.tog_ping_measure)
            .help(crate::i18n::tr("settings.network_tail.measure_latency_relays_used_by_recommendation"));
        render_scan_with_bridges_toggle(ui, palette, cfg);
        // Shown directly (no collapsible sub-card): the toggle, then its settings.
        fluent_card_divider(ui, palette);
        let hint_key = if cfg.scanner.auto_scan_new_nodes { "settings.scanner.auto_on_hint" } else { "settings.scanner.auto_off_hint" };
        fluent_setting_toggle_row(ui, palette, &mut cfg.scanner.auto_scan_new_nodes, t.tog_auto_scan)
            .help(crate::i18n::tr(hint_key));
        ui.add_space(4.0);
        {
                {
                    let sched_open = Id::new("pt_scan_sched_open");
                    let sched_draft = Id::new("pt_scan_sched_draft");
                    let target_lbl = match cfg.scanner.scan_target_mode.as_str() {
                        "top200" | "inuse" => crate::i18n::tr("settings.network_tail.in_use_relays"),
                        _ => crate::i18n::tr("settings.network_tail.guard_relays_only"),
                    };
                    let sched_items = [
                        (crate::i18n::tr("settings.network_tail.relays_scan"), target_lbl.to_string(), false),
                        (
                            crate::i18n::tr("settings.network_tail.full_scan_interval"),
                            crate::trf!("settings.network_tail.h", a0 = cfg.scanner.full_scan_interval_hours),
                            false,
                        ),
                        (
                            crate::i18n::tr("settings.network_tail.partial_scan_interval"),
                            crate::trf!("settings.network_tail.h", a0 = cfg.scanner.partial_scan_interval_hours),
                            false,
                        ),
                        (
                            crate::i18n::tr("settings.network_tail.partial_scans"),
                            cfg.scanner.partial_scan_count.to_string(),
                            false,
                        ),
                    ];
                    edit_summary_row(
                        ui,
                        Id::new("pt_scan_sched_row"),
                        70.0,
                        |ui, max_w| {
                            muted_kv_grid(ui, palette, "pt_scan_sched_grid", &sched_items, max_w, Some(if max_w >= 540.0 { 4 } else { 2 }));
                        },
                        |ui| {
                            if fluent_right_flat_button(
                                ui,
                                palette,
                                Id::new("pt_scan_sched_edit_btn"),
                                crate::i18n::tr("settings.win11_text_setting_row_inner.edit"),
                            )
                            .clicked()
                            {
                                ui.ctx().data_mut(|d| {
                                    d.insert_temp(sched_open, true);
                                    d.insert_temp(
                                        sched_draft,
                                        (
                                            cfg.scanner.auto_select_after_scan.clone(),
                                            if matches!(cfg.scanner.scan_target_mode.as_str(), "top200" | "inuse") { "inuse".to_string() } else { "guards".to_string() },
                                            cfg.scanner.full_scan_interval_hours.to_string(),
                                            cfg.scanner.partial_scan_interval_hours.to_string(),
                                            cfg.scanner.partial_scan_count.to_string(),
                                        ),
                                    );
                                });
                            }
                        },
                    );
                    if ui.ctx().data(|d| d.get_temp::<bool>(sched_open)).unwrap_or(false) {
                        let mut draft = ui.ctx().data(|d| {
                            d.get_temp::<(String, String, String, String, String)>(sched_draft)
                                .unwrap_or_else(|| {
                                    (
                                        cfg.scanner.auto_select_after_scan.clone(),
                                        if matches!(cfg.scanner.scan_target_mode.as_str(), "top200" | "inuse") { "inuse".to_string() } else { "guards".to_string() },
                                        cfg.scanner.full_scan_interval_hours.to_string(),
                                        cfg.scanner.partial_scan_interval_hours.to_string(),
                                        cfg.scanner.partial_scan_count.to_string(),
                                    )
                                })
                        });
                        let mut close = false;
                        let mut commit = false;
                        fluent_content_dialog(
                            ui.ctx(),
                            palette,
                            Id::new("pt_scan_sched_dlg"),
                            crate::i18n::tr("settings.network_tail.edit_auto_scan_schedule"),
                            460.0,
                            |ui| {
                                ui.label(
                                    RichText::new(crate::i18n::tr("settings.network_tail.whether_lists_updated_after_scan_decided"))
                                        .size(12.0)
                                        .color(palette.text_secondary),
                                );
                                ui.add_space(10.0);
                                ui.label(RichText::new(crate::i18n::tr("settings.network_tail.relays_scan_2")).size(13.5).color(palette.text_primary));
                                ui.add_space(4.0);
                                let target_opts = [
                                    ("guards".to_string(), crate::i18n::tr("settings.network_tail.guard_relays_only")),
                                    ("inuse".to_string(), crate::i18n::tr("settings.network_tail.in_use_relays")),
                                ];
                                fluent_dropdown(ui, palette, Id::new("scan_target_mode_dd"), &mut draft.1, &target_opts, ui.available_width());
                                ui.add_space(10.0);
                                ui.label(RichText::new(crate::i18n::tr("settings.network_tail.full_scan_interval_hours")).size(13.5).color(palette.text_primary));
                                ui.add_space(4.0);
                                fluent_text_edit(ui, palette, &mut draft.2, "72", false, ui.available_width());
                                ui.add_space(10.0);
                                ui.label(RichText::new(crate::i18n::tr("settings.network_tail.partial_scan_interval_hours")).size(13.5).color(palette.text_primary));
                                ui.add_space(4.0);
                                fluent_text_edit(ui, palette, &mut draft.3, "12", false, ui.available_width());
                                ui.add_space(10.0);
                                ui.label(RichText::new(crate::i18n::tr("settings.network_tail.partial_scans_2")).size(13.5).color(palette.text_primary));
                                ui.add_space(4.0);
                                fluent_text_edit(ui, palette, &mut draft.4, "6", false, ui.available_width());
                            },
                            |ui| {
                                if let Some(res) = win11_dialog_footer_buttons(ui, palette, Id::new("pt_ss_dlg"), t.btn_save, t.btn_cancel) {
                                    commit = res;
                                    close = true;
                                }
                            },
                        );
                        ui.ctx().data_mut(|d| {
                            d.insert_temp(sched_draft, draft.clone());
                            if close {
                                d.insert_temp(sched_open, false);
                            }
                        });
                        if commit {
                            cfg.scanner.scan_target_mode = draft.1;
                            if let Ok(v) = draft.2.trim().parse::<u16>() {
                                cfg.scanner.full_scan_interval_hours = v.clamp(1, 720);
                            }
                            if let Ok(v) = draft.3.trim().parse::<u16>() {
                                cfg.scanner.partial_scan_interval_hours = v.clamp(1, 720);
                            }
                            if let Ok(v) = draft.4.trim().parse::<u16>() {
                                cfg.scanner.partial_scan_count = v.clamp(1, 100);
                            }
                            action = Some(SettingsAction::SaveConfig);
                        }
                    }
                    ui.add_space(4.0);
                    fluent_subcard_divider(ui, palette);
                    ui.add_space(4.0);

                    let sc_open = Id::new("pt_scan_params_open");
                    let sc_draft = Id::new("pt_scan_params_draft");
                    let sc_items = [
                        (t.lbl_port_timeout, format!("{} ms", cfg.scanner.port_timeout_ms), false),
                        (t.lbl_port_attempts, cfg.scanner.port_attempts.to_string(), false),
                        (t.lbl_ping_timeout, format!("{} ms", cfg.scanner.ping_timeout_ms), false),
                        (t.lbl_ping_attempts, cfg.scanner.ping_attempts.to_string(), false),
                        (t.lbl_retry_delay, format!("{} ms", cfg.scanner.attempt_delay_ms), false),
                        (t.lbl_scan_threads, cfg.scanner.max_threads.to_string(), false),
                        (t.lbl_batch_size, cfg.scanner.portion_size.to_string(), false),
                        (t.lbl_batch_delay, format!("{} ms", cfg.scanner.portion_delay_ms), false),
                    ];
                    edit_summary_row(
                        ui,
                        Id::new("pt_scan_params_row"),
                        70.0,
                        |ui, max_w| {
                            muted_kv_grid(ui, palette, "pt_scan_params_grid", &sc_items, max_w, Some(if max_w >= 540.0 { 4 } else { 2 }));
                        },
                        |ui| {
                            if fluent_right_flat_button(
                                ui,
                                palette,
                                Id::new("pt_scan_params_edit_btn"),
                                crate::i18n::tr("settings.win11_text_setting_row_inner.edit"),
                            )
                            .clicked()
                            {
                                ui.ctx().data_mut(|d| {
                                    d.insert_temp(sc_open, true);
                                    d.insert_temp(
                                        sc_draft,
                                        [
                                            cfg.scanner.port_timeout_ms.to_string(),
                                            cfg.scanner.port_attempts.to_string(),
                                            cfg.scanner.ping_timeout_ms.to_string(),
                                            cfg.scanner.ping_attempts.to_string(),
                                            cfg.scanner.attempt_delay_ms.to_string(),
                                            cfg.scanner.max_threads.to_string(),
                                            cfg.scanner.portion_size.to_string(),
                                            cfg.scanner.portion_delay_ms.to_string(),
                                        ],
                                    );
                                });
                            }
                        },
                    );
                    if ui.ctx().data(|d| d.get_temp::<bool>(sc_open)).unwrap_or(false) {
                        let mut draft = ui.ctx().data(|d| {
                            d.get_temp::<[String; 8]>(sc_draft).unwrap_or_else(|| {
                                [
                                    cfg.scanner.port_timeout_ms.to_string(),
                                    cfg.scanner.port_attempts.to_string(),
                                    cfg.scanner.ping_timeout_ms.to_string(),
                                    cfg.scanner.ping_attempts.to_string(),
                                    cfg.scanner.attempt_delay_ms.to_string(),
                                    cfg.scanner.max_threads.to_string(),
                                    cfg.scanner.portion_size.to_string(),
                                    cfg.scanner.portion_delay_ms.to_string(),
                                ]
                            })
                        });
                        let mut close = false;
                        let mut commit = false;
                        fluent_content_dialog(
                            ui.ctx(),
                            palette,
                            Id::new("pt_scan_params_dlg"),
                            crate::i18n::tr("settings.network_tail.edit_scanner_parameters"),
                            460.0,
                            |ui| {
                                let fields = [
                                    (format!("{} (ms)", t.lbl_port_timeout.trim_end_matches(':')), "2000"),
                                    (t.lbl_port_attempts.to_string(), "2"),
                                    (format!("{} (ms)", t.lbl_ping_timeout.trim_end_matches(':')), "1500"),
                                    (t.lbl_ping_attempts.to_string(), "2"),
                                    (format!("{} (ms)", t.lbl_retry_delay.trim_end_matches(':')), "100"),
                                    (t.lbl_scan_threads.to_string(), "32"),
                                    (t.lbl_batch_size.to_string(), "200"),
                                    (format!("{} (ms)", t.lbl_batch_delay.trim_end_matches(':')), "50"),
                                ];
                                for (i, (lbl, hint)) in fields.iter().enumerate() {
                                    ui.label(RichText::new(lbl).size(13.5).color(palette.text_primary));
                                    ui.add_space(4.0);
                                    fluent_text_edit(ui, palette, &mut draft[i], hint, false, ui.available_width());
                                    if i + 1 < fields.len() {
                                        ui.add_space(8.0);
                                    }
                                }
                            },
                            |ui| {
                                if let Some(res) = win11_dialog_footer_buttons(ui, palette, Id::new("pt_sc_dlg"), t.btn_save, t.btn_cancel) {
                                    commit = res;
                                    close = true;
                                }
                            },
                        );
                        ui.ctx().data_mut(|d| {
                            d.insert_temp(sc_draft, draft.clone());
                            if close {
                                d.insert_temp(sc_open, false);
                            }
                        });
                        if commit {
                            if let Ok(v) = draft[0].trim().parse::<u64>() {
                                cfg.scanner.port_timeout_ms = v.clamp(200, 30000);
                                cfg.general.scanner_timeout_ms = cfg.scanner.port_timeout_ms;
                            }
                            if let Ok(v) = draft[1].trim().parse::<u8>() { cfg.scanner.port_attempts = v.clamp(1, 10); }
                            if let Ok(v) = draft[2].trim().parse::<u64>() { cfg.scanner.ping_timeout_ms = v.clamp(200, 30000); }
                            if let Ok(v) = draft[3].trim().parse::<u8>() { cfg.scanner.ping_attempts = v.clamp(1, 10); }
                            if let Ok(v) = draft[4].trim().parse::<u64>() { cfg.scanner.attempt_delay_ms = v.min(5000); }
                            if let Ok(v) = draft[5].trim().parse::<usize>() {
                                cfg.scanner.max_threads = v.clamp(1, 256);
                                cfg.general.scanner_concurrency = cfg.scanner.max_threads;
                            }
                            if let Ok(v) = draft[6].trim().parse::<usize>() { cfg.scanner.portion_size = v.clamp(16, 1024); }
                            if let Ok(v) = draft[7].trim().parse::<u64>() { cfg.scanner.portion_delay_ms = v.min(5000); }
                            action = Some(SettingsAction::SaveConfig);
                        }
                    }
                }
        }
    });
        // Onionoo relay data: the other source of relay information, in its own card.
        if let Some(v) = onionoo {
            ui.add_space(8.0);
            fluent_card(ui, palette, |ui| {
                let mut a = crate::views::monitor::OnionooActions::default();
                crate::views::monitor::render_onionoo_manager(ui, palette, v, &mut a);
                if a.sync {
                    action = Some(SettingsAction::OnionooSync);
                }
                if let Some((auto, hours)) = a.auto {
                    action = Some(SettingsAction::OnionooAuto(auto, hours));
                }
                if a.sync_uptime {
                    action = Some(SettingsAction::OnionooSyncUptime);
                }
                if a.sync_incr {
                    action = Some(SettingsAction::OnionooSyncIncr);
                }
                if let Some(d) = a.full_days {
                    action = Some(SettingsAction::OnionooFullDays(d));
                }
                if let Some(on) = a.uptime_auto {
                    action = Some(SettingsAction::OnionooUptimeAuto(on));
                }
            });
        }
    }
    action
}

fn toggle_country(list: &mut Vec<String>, code: &str, enable: bool) {
    let c = code.to_string();
    if enable {
        if !list.contains(&c) {
            list.push(c);
        }
    } else {
        list.retain(|x| x != code);
    }
}

/// Whether a node list contains the `{cc}` entry for a country.
fn list_has_cc(list: &[String], cc: &str) -> bool {
    list.iter().any(|e| {
        e.trim()
            .strip_prefix('{')
            .and_then(|x| x.strip_suffix('}'))
            .is_some_and(|x| x.trim().eq_ignore_ascii_case(cc))
    })
}

/// Adds or removes the `{cc}` entry of a country in a node list.
fn toggle_list_cc(list: &mut Vec<String>, cc: &str, enable: bool) {
    let has = list_has_cc(list, cc);
    if enable && !has {
        list.push(format!("{{{}}}", cc.to_ascii_lowercase()));
    } else if !enable && has {
        list.retain(|e| {
            !e.trim()
                .strip_prefix('{')
                .and_then(|x| x.strip_suffix('}'))
                .is_some_and(|x| x.trim().eq_ignore_ascii_case(cc))
        });
    }
}

/// Removes every `{cc}` entry (keeps fingerprints / IPs) from a node list.
fn clear_list_countries(list: &mut Vec<String>) {
    list.retain(|e| {
        let t = e.trim();
        !(t.starts_with('{') && t.ends_with('}'))
    });
}

fn count_list_countries(list: &[String]) -> usize {
    tcp_core::config::ListsConfig::countries_in(list).len()
}

/// Width of a country table column headed by `icon` and `text`: never narrower than the
/// heading, which is longer in some languages.
fn icon_heading_width(fonts: &egui::text::Fonts, icon: &str, text: &str, min: f32) -> f32 {
    let job = colored_icon_text(icon, egui::Color32::WHITE, text, egui::Color32::WHITE);
    (fonts.layout_job(job).size().x + 18.0).max(min)
}

#[cfg(test)]
mod country_heading_tests {
    use super::{colored_icon_text, icon_heading_width};

    #[test]
    fn the_exclude_and_favorite_headings_are_not_cut() {
        let ctx = egui::Context::default();
        let _ = ctx.run(Default::default(), |_| {});
        for (key, icon) in [("settings.filter.exclude", "⛔"), ("settings.filter.favorite", "★")] {
            let t = crate::i18n_ui::UI_TEXTS.iter().find(|t| t.0 == key).unwrap();
            for text in [t.1, t.2] {
                let job = colored_icon_text(icon, egui::Color32::WHITE, text, egui::Color32::WHITE);
                let (w, col) = ctx.fonts(|f| (f.layout_job(job).size().x, icon_heading_width(f, icon, text, 60.0)));
                assert!(col >= w + 8.0 && col >= 60.0, "{text}: {w} in {col}");
            }
        }
    }
}

/// Country table of the Node selection strategy page. `cfg.lists` holds the strategy's
/// countries as `{cc}` entries while this runs (the caller swaps the real lists out);
/// `route_locked` makes the entry / middle / exit columns read-only (a template scope
/// decides them), while exclude and ★ favorites stay editable. `show_roles` shows the
/// entry / middle / exit columns (advanced mode or the custom scope);
/// `show_exclude_exit` adds the "exclude as exit only" column (advanced mode).
#[allow(clippy::too_many_arguments)]
pub(crate) fn render_country_table(
    ui: &mut Ui,
    palette: &FluentPalette,
    t: &Texts,
    cfg: &mut AppConfig,
    routers: &[RouterInfo],
    filter_search: &mut String,
    only_selected: &mut bool,
    jump_country: &mut Option<String>,
    template_store: &mut FilterTemplateStore,
    template_name_draft: &mut String,
    selected_template_idx: &mut usize,
    templates_path: &Path,
    route_locked: bool,
    show_roles: bool,
    show_exclude_exit: bool,
) -> Option<SettingsAction> {
    let mut action: Option<SettingsAction> = None;

    // Aggregate relay statistics per country
    let mut stats: HashMap<String, (usize, usize, usize, usize)> = HashMap::new();
    for r in routers {
        if cfg.filter.exclude_bridges_when_counting && r.is_bridge {
            continue;
        }
        let cc = r.country_code.to_ascii_lowercase();
        if cc.is_empty() {
            continue;
        }
        let ent = stats.entry(cc).or_insert((0, 0, 0, 0));
        ent.0 += 1;
        if r.flags.contains(RouterFlags::GUARD) {
            ent.1 += 1;
        }
        if r.flags.contains(RouterFlags::EXIT) {
            ent.2 += 1;
        }
        if r.port_alive == Some(true) {
            ent.3 += 1;
        }
    }
    let filter_sel_id = Id::new("filter_selected_cc");
    if let Some(ref jc) = jump_country {
        let jc_lower = jc.to_ascii_lowercase();
        ui.ctx().data_mut(|d| d.insert_temp(filter_sel_id, Some(jc_lower)));
    }

    let entry_country_allowed = !cfg.network.use_bridges;
    let lists_before = (
        cfg.lists.entry_nodes.clone(),
        cfg.lists.middle_nodes.clone(),
        cfg.lists.exit_nodes.clone(),
        cfg.lists.exclude_nodes.clone(),
    );

    // One card: totals and the selected country on top, then the toolbar and the table.
    fluent_card(ui, palette, |ui| {
        // Selected countries per position, with the table's own icons and colours. An
        // empty position list means no limit, i.e. every country.
        crate::reflow::wrapped(ui, |ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            let tc = palette.text_primary;
            let all = stats.len();
            let pos = |n: usize| {
                if n == 0 {
                    crate::trf!("strategy.countries.sum_all", n = all)
                } else {
                    crate::trf!("strategy.countries.sum_n", n = n)
                }
            };
            ui.label(RichText::new(crate::i18n::tr("strategy.countries.sum_selected")).size(13.0).color(tc));
            let items: [(&str, egui::Color32, &str, String); 6] = [
                ("🛡", palette.accent, crate::i18n::tr("strategy.countries.sum_entry"), pos(count_list_countries(&cfg.lists.entry_nodes))),
                ("🔗", COL_MIDDLE, crate::i18n::tr("strategy.countries.sum_middle"), pos(count_list_countries(&cfg.lists.middle_nodes))),
                ("🚪", palette.status_ok, crate::i18n::tr("strategy.countries.sum_exit"), pos(count_list_countries(&cfg.lists.exit_nodes))),
                ("⛔", palette.status_err, crate::i18n::tr("strategy.countries.sum_exclude"), crate::trf!("strategy.countries.sum_n", n = count_list_countries(&cfg.lists.exclude_nodes))),
                ("⛔", palette.status_warn, crate::i18n::tr("strategy.countries.sum_exclude_exit"), crate::trf!("strategy.countries.sum_n", n = count_list_countries(&cfg.lists.exclude_exit_nodes))),
                ("★", egui::Color32::from_rgb(245, 189, 25), crate::i18n::tr("strategy.countries.sum_favorite"), crate::trf!("strategy.countries.sum_n", n = cfg.filter.favorite_countries.len())),
            ];
            for (i, (icon, col, name, val)) in items.into_iter().enumerate() {
                let sep = if i > 0 { crate::widgets::RowSep::Dot(palette.text_secondary) } else { crate::widgets::RowSep::None };
                crate::widgets::row_texts(ui, sep, vec![colored_icon_text(icon, col, &format!("{name} {val}"), tc).into()]);
            }
            // What the table's columns do.
            let note = if route_locked {
                crate::i18n::tr("strategy.countries.locked_note")
            } else {
                crate::i18n::tr("strategy.countries.custom_note")
            };
            let hint = format!("{note}\n\n{}", crate::i18n::tr("strategy.countries.hint"));
            ui.add_space(4.0);
            let (mark, mark_resp) = ui.allocate_exact_size(egui::vec2(18.0, 18.0), egui::Sense::click());
            crate::widgets::paint_help_mark(ui.painter(), mark.center(), mark_resp.hovered());
            crate::widgets::pinned_hint(ui.ctx(), mark_resp.id, mark, &hint);
            mark_resp.outer_tip(hint);
        });
        if !cfg.lists.middle_nodes.is_empty() {
            ui.label(
                RichText::new(crate::i18n::tr("strategy.countries.middle_warn"))
                    .size(12.0)
                    .color(palette.status_warn),
            );
        }
        ui.add_space(4.0);
        fluent_card_divider(ui, palette);
        ui.add_space(4.0);
        crate::reflow::wrapped(ui, |ui| {
            ui.spacing_mut().interact_size.y = 28.0;
            // Alliance / continent filter (same groups as the relay list).
            {
                let grp_id = Id::new("flt_country_group");
                let mut grp = ui.ctx().data(|d| d.get_temp::<String>(grp_id)).unwrap_or_else(|| "ALL".to_string());
                // Same dots as the relay list: green for alliances, blue for continents.
                let green = egui::Color32::from_rgb(34, 197, 94);
                let blue = egui::Color32::from_rgb(59, 130, 246);
                let tc = palette.text_primary;
                let plain = |s: &str| {
                    let mut j = egui::text::LayoutJob::default();
                    j.append(s, 0.0, egui::TextFormat::simple(egui::FontId::proportional(13.5), tc));
                    j
                };
                let opts: Vec<(String, egui::text::LayoutJob)> = vec![
                    ("ALL".to_string(), plain(t.lbl_all_countries)),
                    ("GRP:5EYES".to_string(), colored_icon_text("●", green, t.grp_5eyes, tc)),
                    ("GRP:9EYES".to_string(), colored_icon_text("●", green, t.grp_9eyes, tc)),
                    ("GRP:14EYES".to_string(), colored_icon_text("●", green, t.grp_14eyes, tc)),
                    ("GRP:EU".to_string(), colored_icon_text("●", green, t.grp_eu, tc)),
                    ("GRP:NA".to_string(), colored_icon_text("●", blue, t.grp_na, tc)),
                    ("GRP:SA".to_string(), colored_icon_text("●", blue, t.grp_sa, tc)),
                    ("GRP:EU_GEO".to_string(), colored_icon_text("●", blue, t.grp_eu_geo, tc)),
                    ("GRP:AS".to_string(), colored_icon_text("●", blue, t.grp_as, tc)),
                    ("GRP:OC".to_string(), colored_icon_text("●", blue, t.grp_oc, tc)),
                    ("GRP:AF".to_string(), colored_icon_text("●", blue, t.grp_af, tc)),
                ];
                crate::widgets::fluent_dropdown_jobs(ui, palette, grp_id.with("dd"), &mut grp, &opts, 140.0);
                ui.ctx().data_mut(|d| d.insert_temp(grp_id, grp));
            }
            ui.add_space(10.0);
            // Country weights: a switch that adds the weight columns to the table. Without
            // the relay data it is greyed out and asks for the download.
            let state = crate::views::monitor::onionoo_state(ui.ctx());
            let missing = state == crate::views::monitor::OnionooDataState::Missing;
            let sw_pal = if missing { crate::views::monitor::dimmed(palette) } else { *palette };
            let mut on = cfg.filter.show_country_weights && !missing;
            // Only as wide as its label, so the buttons after it keep their place.
            let w_label = crate::i18n::tr("strategy.countries.weights_toggle");
            let w_width = ui
                .painter()
                .layout_no_wrap(w_label.to_string(), egui::FontId::proportional(14.0), palette.text_primary)
                .size()
                .x
                + 56.0;
            let r = ui
                .allocate_ui_with_layout(egui::vec2(w_width, 28.0), egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    crate::widgets::fluent_toggle(ui, &sw_pal, &mut on, w_label)
                })
                .inner;
            let r = r.on_hover_text(if missing { crate::i18n::tr("rank.open_tip_need") } else { crate::i18n::tr("rank.open_tip") });
            if r.changed() {
                if on && missing {
                    ui.ctx().data_mut(|d| {
                        d.insert_temp(
                            Id::new(crate::views::monitor::ONIONOO_GATE_REQ_ID),
                            Some(crate::views::strategy::OnionooGate::CountryWeights),
                        )
                    });
                } else {
                    cfg.filter.show_country_weights = on;
                }
            }
            // "清除國家" flat dropdown button with dynamic rotating V chevron
            let clr_id = Id::new("flt_clear_cc_dd");
            let clr_popup_id = clr_id.with("popup");
            let clr_galley = ui.painter().layout_no_wrap(
                t.btn_clear_countries.to_string(),
                egui::FontId::proportional(13.5),
                palette.text_primary,
            );
            let clr_w = (clr_galley.size().x + 34.0).max(88.0);
            // "Clear countries" and "…" sit at the right end of the row.
            // (on a line of their own when a narrow card has no room left).
            let need = clr_w + 28.0 + 2.0 * ui.spacing().item_spacing.x;
            if ui.available_size_before_wrap().x < need + 8.0 {
                ui.end_row();
            }
            let pad = (ui.available_size_before_wrap().x - need).max(0.0);
            ui.add_space(pad);
            let (clr_rect, clr_resp) = ui.allocate_exact_size(egui::vec2(clr_w, 28.0), egui::Sense::click());
            if clr_resp.clicked() {
                ui.memory_mut(|m| m.toggle_popup(clr_popup_id));
            }
            let is_clr_open = ui.memory(|m| m.is_popup_open(clr_popup_id));
            let clr_open_t = crate::motion::spring_bool(ui.ctx(), clr_id.with("open"), is_clr_open);
            let clr_hov_t = crate::motion::animate_bool_ease_in_out(
                ui.ctx(),
                clr_id.with("hov"),
                is_clr_open
                    || (!crate::widgets::hover_blocked_by_popup(ui)
                        && ui.rect_contains_pointer(clr_rect)),
            );
            if ui.is_rect_visible(clr_rect) {
                let p = ui.painter();
                let bg = if clr_hov_t > 0.01 {
                    crate::theme_win11::rgba(255, 255, 255, (18.0 * clr_hov_t) as u8)
                } else {
                    egui::Color32::TRANSPARENT
                };
                if bg != egui::Color32::TRANSPARENT {
                    p.rect_filled(clr_rect, egui::CornerRadius::same(5), bg);
                }
                p.galley(
                    egui::pos2(clr_rect.left() + 10.0, clr_rect.center().y - clr_galley.size().y * 0.5),
                    clr_galley,
                    palette.text_primary,
                );
                crate::motion::paint_morph_chevron(
                    p,
                    egui::pos2(clr_rect.right() - 12.0, clr_rect.center().y),
                    3.5,
                    1.8,
                    clr_open_t,
                    palette.text_secondary,
                );
            }
            let _ = clr_resp.clone().on_hover_cursor(egui::CursorIcon::PointingHand);
            fluent_popup_below(
                ui,
                palette,
                clr_popup_id,
                &clr_resp,
                190.0,
                |ui| {
                    ui.set_min_width(180.0);
                    let tc = palette.text_primary;
                    // Items whose list has no countries do nothing: shown disabled.
                    let has = |l: &[String]| count_list_countries(l) > 0;
                    let (h_ent, h_mid, h_ext) = (has(&cfg.lists.entry_nodes), has(&cfg.lists.middle_nodes), has(&cfg.lists.exit_nodes));
                    let (h_exc, h_exx, h_fav) = (has(&cfg.lists.exclude_nodes), has(&cfg.lists.exclude_exit_nodes), !cfg.filter.favorite_countries.is_empty());
                    // (id, icon, colour, label, tip, has countries, hidden while a
                    // template scope decides the positions)
                    type ClearItem<'a> = (&'a str, &'a str, egui::Color32, &'a str, Option<&'a str>, bool, bool);
                    let items: [ClearItem; 6] = [
                        ("ent", "🛡", palette.accent, t.btn_clear_entry_cc, Some(t.tip_guard), h_ent, true),
                        ("mid", "🔗", COL_MIDDLE, t.btn_clear_mid_cc, Some(t.tip_middle), h_mid, true),
                        ("ext", "🚪", palette.status_ok, t.btn_clear_exit_cc, Some(t.tip_exit), h_ext, true),
                        ("exc", "⛔", palette.status_err, crate::i18n::tr("settings.filter.remove_countries_from_exclude_list"), None, h_exc, false),
                        ("exx", "⛔", palette.status_warn, crate::i18n::tr("strategy.countries.clear_exclude_exit"), None, h_exx, false),
                        ("fav", "★", egui::Color32::from_rgb(245, 189, 25), crate::i18n::tr("settings.filter.clear_favorite_exit_countries"), None, h_fav, false),
                    ];
                    let mut picked: Option<&str> = None;
                    for (id, icon, col, label, tip, enabled, positional) in items {
                        if positional && route_locked {
                            continue;
                        }
                        let r = ui
                            .add_enabled_ui(enabled, |ui| {
                                fluent_menu_item(ui, palette, clr_id.with(id), colored_icon_text(icon, col, label, tc))
                            })
                            .inner;
                        let r = match tip {
                            Some(tip) => r.on_hover_text(tip),
                            None => r,
                        };
                        if r.clicked() {
                            picked = Some(id);
                        }
                    }
                    // "All positions" only adds something when more than one has countries.
                    let positions_with = [h_ent, h_mid, h_ext].iter().filter(|b| **b).count();
                    if !route_locked && positions_with > 1 {
                        ui.separator();
                        let all_job = egui::text::LayoutJob::single_section(
                            t.btn_clear_all_selected.to_string(),
                            egui::TextFormat::simple(egui::FontId::proportional(13.0), tc),
                        );
                        if fluent_menu_item(ui, palette, clr_id.with("all"), all_job).clicked() {
                            picked = Some("all");
                        }
                    }
                    if let Some(id) = picked {
                        match id {
                            "ent" => clear_list_countries(&mut cfg.lists.entry_nodes),
                            "mid" => clear_list_countries(&mut cfg.lists.middle_nodes),
                            "ext" => clear_list_countries(&mut cfg.lists.exit_nodes),
                            "exc" => clear_list_countries(&mut cfg.lists.exclude_nodes),
                            "exx" => clear_list_countries(&mut cfg.lists.exclude_exit_nodes),
                            "fav" => {
                                cfg.filter.favorite_countries.clear();
                                action = Some(SettingsAction::SaveConfig);
                            }
                            _ => {
                                clear_list_countries(&mut cfg.lists.entry_nodes);
                                clear_list_countries(&mut cfg.lists.middle_nodes);
                                clear_list_countries(&mut cfg.lists.exit_nodes);
                            }
                        }
                        ui.memory_mut(|m| m.close_popup());
                    }
                },
            );

            // "..." button for filter display options & settings checkboxes
            let opts_popup_id = Id::new("flt_opts_popup");
            let opts_btn = draw_ellipsis_button(ui, palette, Id::new("flt_opts_ellipsis_btn"));
            if opts_btn.clicked() {
                ui.memory_mut(|m| m.toggle_popup(opts_popup_id));
            }
            fluent_popup_below(
                ui,
                palette,
                opts_popup_id,
                &opts_btn,
                240.0,
                |ui| {
                    ui.style_mut().interaction.selectable_labels = false;
                    ui.set_min_width(240.0);
                    fluent_checkbox(ui, palette, only_selected, t.chk_only_selected_cc);
                    fluent_checkbox(ui, palette, &mut cfg.filter.hide_unused_countries, t.chk_hide_unused_cc);
                    fluent_checkbox(ui, palette, &mut cfg.filter.exclude_bridges_when_counting, t.chk_excl_bridges_count);
                    ui.separator();
                    if fluent_flat_text_button_sized(
                        ui,
                        palette,
                        opts_popup_id.with("metrics_cc"),
                        Some("↗"),
                        crate::i18n::tr("monitor.default.country_weight_ranking_metrics"),
                        12.5,
                    )
                    .clicked()
                    {
                        crate::widgets::open_link(ui.ctx(), tcp_core::metrics::aggregate_country_url());
                        ui.memory_mut(|m| m.close_popup());
                    }
                },
            );
        });

        ui.add_space(6.0);
        // Template save / load / delete bar (custom countries only)
        if !route_locked {
        crate::reflow::wrapped(ui, |ui| {
            crate::widgets::row_group(ui, Id::new("tpl_save_grp"), |ui| {
                row_label(ui, palette, t.lbl_tpl_mgmt);
                ui.add(
                    egui::TextEdit::singleline(template_name_draft)
                        .hint_text(t.hint_tpl_name)
                        .desired_width(130.0),
                );
                if fluent_flat_text_button(
                    ui,
                    palette,
                    Id::new("flt_tpl_save_btn"),
                    Some("💾"),
                    t.btn_save_tpl,
                )
                .clicked()
                {
                    let name = template_name_draft.trim().to_string();
                    if !name.is_empty() {
                        let tpl = FilterTemplate::from_lists(&name, &cfg.lists);
                        if let Some(pos) = template_store.templates.iter().position(|t| t.name == name) {
                            template_store.templates[pos] = tpl;
                            *selected_template_idx = pos;
                        } else {
                            template_store.templates.push(tpl);
                            *selected_template_idx = template_store.templates.len() - 1;
                        }
                        save_templates(ui.ctx(), template_store, templates_path);
                    }
                }
            });
            let has_tpls = !template_store.templates.is_empty();
            crate::widgets::row_group(ui, Id::new("tpl_use_grp"), |ui| {
                ui.add_enabled_ui(has_tpls, |ui| {
                    if has_tpls && *selected_template_idx >= template_store.templates.len() {
                        *selected_template_idx = 0;
                    }
                    let t_opts: Vec<(usize, String)> = if has_tpls {
                        template_store
                            .templates
                            .iter()
                            .enumerate()
                            .map(|(i, t)| (i, t.name.clone()))
                            .collect()
                    } else {
                        vec![(0, crate::i18n::tr("settings.filter.no_templates").to_string())]
                    };
                    let t_refs: Vec<(usize, &str)> = t_opts.iter().map(|(i, s)| (*i, s.as_str())).collect();
                    fluent_dropdown(ui, palette, Id::new("tpl_sel"), selected_template_idx, &t_refs, 140.0);
                    if fluent_flat_text_button(
                        ui,
                        palette,
                        Id::new("flt_tpl_load_btn"),
                        Some("📂"),
                        crate::i18n::tr("settings.filter.load_template"),
                    )
                    .clicked()
                        && has_tpls
                    {
                        if let Some(tpl) = template_store.templates.get(*selected_template_idx) {
                            tpl.apply_to(&mut cfg.lists);
                        }
                    }
                    if fluent_flat_text_button(
                        ui,
                        palette,
                        Id::new("flt_tpl_del_btn"),
                        Some("🗑"),
                        crate::i18n::tr("settings.filter.delete_template"),
                    )
                    .clicked()
                        && has_tpls
                        && *selected_template_idx < template_store.templates.len()
                    {
                        template_store.templates.remove(*selected_template_idx);
                        *selected_template_idx = 0;
                        save_templates(ui.ctx(), template_store, templates_path);
                    }
                });
            });
        });
        }

        if cfg.network.use_bridges {
            ui.add_space(6.0);
            fluent_card(ui, palette, |ui| {
                ui.label(
                    RichText::new(crate::i18n::tr("settings.filter.bridges_enabled_entry_country_selection_disabled"))
                    .size(12.0)
                    .color(palette.accent),
                );
            });
        }

        ui.add_space(6.0);

        let mut all_countries: Vec<(String, String)> = COMMON_COUNTRIES
            .iter()
            .map(|c| ((*c).to_string(), crate::views::icons::country_name(c)))
            .collect();
        let mut extra_ccs: Vec<String> = stats
            .keys()
            .filter(|cc| !COMMON_COUNTRIES.iter().any(|c| c.eq_ignore_ascii_case(cc)))
            .cloned()
            .collect();
        extra_ccs.sort();
        for cc in extra_ccs {
            let cname = crate::views::icons::country_name(&cc);
            all_countries.push((cc, cname));
        }

        let jump_cc_for_scroll = jump_country.take().map(|s| s.to_ascii_lowercase());
        if let Some(ref jc) = jump_cc_for_scroll {
            ui.ctx().data_mut(|d| d.insert_temp(filter_sel_id, Some(jc.clone())));
            let matches_current_search = filter_search.is_empty()
                || all_countries.iter().any(|(code, name)| {
                    code.eq_ignore_ascii_case(jc)
                        && (code.contains(&filter_search.to_ascii_lowercase())
                            || name.to_ascii_lowercase().contains(&filter_search.to_ascii_lowercase()))
                });
            if !matches_current_search {
                filter_search.clear();
            }
            if *only_selected {
                let is_in_lists = list_has_cc(&cfg.lists.entry_nodes, jc)
                    || list_has_cc(&cfg.lists.middle_nodes, jc)
                    || list_has_cc(&cfg.lists.exit_nodes, jc)
                    || list_has_cc(&cfg.lists.exclude_nodes, jc)
                    || cfg.filter.favorite_countries.iter().any(|x| x.eq_ignore_ascii_case(jc));
                if !is_in_lists {
                    *only_selected = false;
                }
            }
        }
        let q = filter_search.to_ascii_lowercase();
        let grp = ui.ctx().data(|d| d.get_temp::<String>(Id::new("flt_country_group"))).unwrap_or_else(|| "ALL".to_string());
        let rows: Vec<(String, String)> = all_countries
            .into_iter()
            .filter(|(c, name)| {
                let match_q = (q.is_empty() || c.contains(&q) || name.to_ascii_lowercase().contains(&q))
                    && (grp == "ALL" || crate::views::icons::country_group_contains(&grp, c));
                let in_any = list_has_cc(&cfg.lists.entry_nodes, c)
                    || list_has_cc(&cfg.lists.middle_nodes, c)
                    || list_has_cc(&cfg.lists.exit_nodes, c)
                    || list_has_cc(&cfg.lists.exclude_nodes, c)
                    || cfg.filter.favorite_countries.iter().any(|x| x == c);
                let match_sel = !*only_selected || in_any;
                let is_used = stats.get(c.as_str()).is_some_and(|v| v.0 > 0) || in_any;
                match_q && match_sel && (!cfg.filter.hide_unused_countries || is_used)
            })
            .collect();
        // Column sort chosen by clicking a header (none: the default order).
        let sort_id = Id::new("flt_country_sort");
        let sort: Option<(u8, bool)> = ui.ctx().data(|d| d.get_temp::<Option<(u8, bool)>>(sort_id)).flatten();
        let mut rows = rows;
        let rk_sort = ui
            .ctx()
            .data(|d| d.get_temp::<std::sync::Arc<tcp_core::ranking::RelayRanking>>(Id::new(crate::views::monitor::RANKING_DATA_ID)))
            .unwrap_or_default();
        let cw_sort: HashMap<&str, &tcp_core::ranking::RankRow> = rk_sort.by_country.iter().map(|r| (r.key.as_str(), r)).collect();
        // A weight column sorted while the columns are hidden falls back to no sort.
        let sort = sort.filter(|(c, _)| *c < 6 || cfg.filter.show_country_weights);
        if let Some((sc, asc)) = sort {
            let st = |c: &str| stats.get(c).copied().unwrap_or((0, 0, 0, 0));
            rows.sort_by(|a, b| {
                let o = match sc {
                    0 => a.0.cmp(&b.0),
                    1 => a.1.cmp(&b.1),
                    2 => st(&a.0).0.cmp(&st(&b.0).0),
                    3 => st(&a.0).1.cmp(&st(&b.0).1),
                    4 => st(&a.0).2.cmp(&st(&b.0).2),
                    5 => st(&a.0).3.cmp(&st(&b.0).3),
                    k @ 6..=9 => {
                        let v = |c: &str| {
                            cw_sort.get(c).map_or(0.0, |r| match k {
                                6 => r.weight,
                                7 => r.guard,
                                8 => r.middle,
                                _ => r.exit,
                            })
                        };
                        v(&a.0).total_cmp(&v(&b.0))
                    }
                    _ => std::cmp::Ordering::Equal,
                };
                if asc { o } else { o.reverse() }
            });
        }
        let jump_row_idx = jump_cc_for_scroll
            .as_deref()
            .and_then(|jc| rows.iter().position(|(code, _)| code.eq_ignore_ascii_case(jc)));
        let pending_flt_scroll_id = Id::new("filter_pending_scroll_row");
        if let Some(idx) = jump_row_idx {
            ui.ctx().data_mut(|d| d.insert_temp(pending_flt_scroll_id, Some((idx, 2u8))));
        }
        let active_flt_scroll = ui
            .ctx()
            .data(|d| d.get_temp::<Option<(usize, u8)>>(pending_flt_scroll_id).flatten());
        let scroll_flt_row = if let Some((idx, rem)) = active_flt_scroll {
            if rem > 1 {
                ui.ctx().data_mut(|d| d.insert_temp(pending_flt_scroll_id, Some((idx, rem - 1))));
            } else {
                ui.ctx().data_mut(|d| d.insert_temp::<Option<(usize, u8)>>(pending_flt_scroll_id, None));
            }
            ui.ctx().request_repaint();
            Some(idx)
        } else {
            None
        };
        let selected_cc = ui
            .ctx()
            .data(|d| d.get_temp::<Option<String>>(filter_sel_id))
            .flatten();

        let max_h = remaining_viewport_height(ui, 36.0, 220.0).min(360.0);
        let tbl_top = ui.cursor().top() + 24.0;
        let tbl_left = ui.cursor().left();
        let tbl_avail_w = ui.available_width();
        let outer_clip = ui.clip_rect();
        let table_layer_id = ui.layer_id();
        let hover_pos = ui.ctx().input(|i| i.pointer.hover_pos());
        let pointer_dragging =
            ui.ctx().input(|i| i.pointer.any_down()) || ui.ctx().dragged_id().is_some();
        let pointer_over_table = hover_pos.is_some_and(|pos| ui.ctx().layer_id_at(pos) == Some(table_layer_id));
        let any_popup_open = ui.memory(|m| m.any_popup_open()) || !pointer_over_table;
        let hover_row_id = Id::new("filter_hovered_row_idx");
        let prev_hovered_idx = if any_popup_open || pointer_dragging {
            None
        } else {
            ui.ctx().data(|d| d.get_temp::<Option<usize>>(hover_row_id)).flatten()
        };
        let mut next_hovered_idx: Option<usize> = None;
        let body_clip = outer_clip.intersect(egui::Rect::from_min_max(
            egui::pos2(tbl_left - 4.0, tbl_top),
            egui::pos2(tbl_left + tbl_avail_w + 4.0, tbl_top + max_h),
        ));
        let tbl_ctx = ui.ctx().clone();
        // Lists without any country allow every country in that role.
        let entry_any = tcp_core::config::ListsConfig::countries_in(&cfg.lists.entry_nodes).is_empty();
        let exit_any = tcp_core::config::ListsConfig::countries_in(&cfg.lists.exit_nodes).is_empty();
        let row_pitch = 26.0 + ui.spacing().item_spacing.y;
        ui.style_mut().interaction.selectable_labels = false;
        // Column widths follow the card width (no resizing), so the table never runs past
        // the card's right edge.
        // Column widths follow the card width; the user can still drag the separators
        // (same look and behaviour as the relay list).
        let show_w = cfg.filter.show_country_weights;
        let wstate = crate::views::monitor::onionoo_state(ui.ctx());
        let rk = ui
            .ctx()
            .data(|d| d.get_temp::<std::sync::Arc<tcp_core::ranking::RelayRanking>>(Id::new(crate::views::monitor::RANKING_DATA_ID)))
            .unwrap_or_default();
        let cw: HashMap<&str, &tcp_core::ranking::RankRow> = rk.by_country.iter().map(|r| (r.key.as_str(), r)).collect();
        let max_cw = rk.by_country.first().map_or(1.0, |r| r.weight).max(1e-9);
        let n_cols = 9 + if show_roles { 3 } else { 0 } + usize::from(show_exclude_exit) + if show_w { 4 } else { 0 };
        // The exclude and favorite headers are longer in some languages: their columns are
        // never narrower than the header text.
        let (ex_w, ex_exit_w, fav_w) = ui.fonts(|f| {
            (
                icon_heading_width(f, "⛔", crate::i18n::tr("settings.filter.exclude"), 60.0),
                icon_heading_width(f, "⛔", crate::i18n::tr("strategy.countries.exclude_exit"), 84.0),
                icon_heading_width(f, "★", crate::i18n::tr("settings.filter.favorite"), 60.0),
            )
        });
        let fixed = 374.0
            + if show_roles { 180.0 } else { 0.0 }
            + ex_w
            + fav_w
            + if show_exclude_exit { ex_exit_w } else { 0.0 }
            + if show_w { 300.0 } else { 0.0 };
        let gaps = (n_cols - 1) as f32 * ui.spacing().item_spacing.x;
        // Never wider than the base widths: spare room goes to an empty last column, so
        // names and checkboxes stay close together.
        // Columns keep their widths; a card narrower than the table scrolls sideways
        // instead of squeezing the columns.
        let need_w = fixed + gaps + 24.0;
        let k = 1.0_f32;
        let col = |w: f32| Column::initial(w * k).at_least(w * 0.6).clip(true);
        let avail_w = ui.available_width().max(240.0);
        egui::ScrollArea::horizontal()
            .id_salt("strategy_countries_hscroll")
            .max_width(avail_w)
            .auto_shrink([false, true])
            .show(ui, |ui| {
        let table_w = avail_w.max(need_w);
        ui.set_min_width(table_w);
        ui.set_max_width(table_w);
        let rem_w = (table_w - need_w + 16.0).max(16.0);
        let mut tb = TableBuilder::new(ui)
            .id_salt("strategy_countries_table_v2")
            .striped(false)
            .resizable(true)
            .sense(egui::Sense::click())
            .auto_shrink([false, true])
            .min_scrolled_height(max_h.min(220.0))
            .max_scroll_height(max_h)
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(col(40.0))
            .column(col(118.0))
            .column(col(52.0))
            .column(col(56.0))
            .column(col(56.0))
            .column(col(52.0));
        if show_w {
            tb = tb.column(col(120.0)).column(col(60.0)).column(col(60.0)).column(col(60.0));
        }
        if show_roles {
            tb = tb.column(col(60.0)).column(col(60.0)).column(col(60.0));
        }
        tb = tb.column(Column::initial(ex_w).at_least(ex_w).clip(true));
        if show_exclude_exit {
            tb = tb.column(Column::initial(ex_exit_w).at_least(ex_exit_w).clip(true));
        }
        tb = tb.column(Column::initial(fav_w).at_least(fav_w).clip(true)).column(Column::initial(rem_w).at_least(4.0).clip(true).resizable(false));
        if let Some(idx) = scroll_flt_row {
            let target_y = ((idx as f32 + 0.5) * row_pitch - max_h * 0.5).max(0.0);
            tb = tb.vertical_scroll_offset(target_y);
        }
        // Header that sorts by its column (click again to reverse), as in the relay list.
        let sort_hdr = |ui: &mut Ui, icon: Option<(&str, egui::Color32)>, label: &str, col: u8, tip: Option<&str>| {
            let active = sort.is_some_and(|(c, _)| c == col);
            let arrow = match sort {
                Some((c, asc)) if c == col => if asc { " ▲" } else { " ▼" },
                _ => "",
            };
            let text = format!("{label}{arrow}");
            let col_txt = if active { palette.accent } else { palette.text_primary };
            let job = match icon {
                Some((ic, ic_col)) => colored_icon_text(ic, ic_col, &text, col_txt),
                None => {
                    let mut j = egui::text::LayoutJob::default();
                    j.append(&text, 0.0, egui::TextFormat::simple(egui::FontId::proportional(13.5), col_txt));
                    j
                }
            };
            let mut r = ui.add(egui::Label::new(job).sense(egui::Sense::click())).on_hover_cursor(egui::CursorIcon::PointingHand);
            if let Some(tip) = tip {
                r = r.on_hover_text(tip);
            }
            if r.clicked() {
                let next = match sort {
                    Some((c, asc)) if c == col => Some((col, !asc)),
                    // Names / codes ascending first, counts largest first.
                    _ => Some((col, col <= 1)),
                };
                ui.ctx().data_mut(|d| d.insert_temp(sort_id, next));
            }
        };
        tb.header(24.0, |mut h| {
                h.col(|ui| {
                    ui.add_space(7.0);
                    sort_hdr(ui, None, "ID", 0, Some(crate::i18n::tr("strategy.countries.hdr_id_tip")));
                });
                h.col(|ui| { sort_hdr(ui, None, crate::i18n::tr("settings.filter.country"), 1, Some(crate::i18n::tr("strategy.countries.hdr_country_tip"))); });
                h.col(|ui| { sort_hdr(ui, None, crate::i18n::tr("settings.filter.total"), 2, Some(crate::i18n::tr("strategy.countries.hdr_total_tip"))); });
                let tc = palette.text_primary;
                h.col(|ui| {
                    sort_hdr(ui, Some(("🛡", palette.accent)), crate::i18n::tr("settings.filter.guard"), 3, Some(crate::i18n::tr("settings.filter.relays_country_guard_flag_hop_1")));
                });
                h.col(|ui| {
                    sort_hdr(ui, Some(("🚪", palette.status_ok)), crate::i18n::tr("settings.filter.exit"), 4, Some(crate::i18n::tr("settings.filter.relays_country_exit_flag_last_hop")));
                });
                h.col(|ui| { sort_hdr(ui, None, crate::i18n::tr("settings.filter.alive_2"), 5, Some(crate::i18n::tr("strategy.countries.hdr_alive_tip"))); });
                if show_w {
                    h.col(|ui| { sort_hdr(ui, Some(("⚖", palette.accent)), crate::i18n::tr("rank.col_weight"), 6, Some(crate::i18n::tr("rank.col_weight_tip"))); });
                    h.col(|ui| { sort_hdr(ui, Some(("🛡", palette.accent)), crate::i18n::tr("rank.col_guard"), 7, Some(crate::i18n::tr("rank.col_guard_tip"))); });
                    h.col(|ui| { sort_hdr(ui, Some(("🔗", COL_MIDDLE)), crate::i18n::tr("rank.col_middle"), 8, Some(crate::i18n::tr("rank.col_middle_tip"))); });
                    h.col(|ui| { sort_hdr(ui, Some(("🚪", palette.status_ok)), crate::i18n::tr("rank.col_exit"), 9, Some(crate::i18n::tr("rank.col_exit_tip"))); });
                }
                if show_roles {
                    h.col(|ui| {
                        ui.with_layout(egui::Layout::top_down(egui::Align::Center), |ui| {
                            ui.add_space(3.0);
                            ui.label(colored_icon_text("🛡", palette.accent, crate::i18n::tr("settings.filter.entry"), tc))
                                .on_hover_text(crate::i18n::tr("settings.filter.add_entry_node_list_entrynodes_hop"));
                        });
                    });
                    h.col(|ui| {
                        ui.with_layout(egui::Layout::top_down(egui::Align::Center), |ui| {
                            ui.add_space(3.0);
                            ui.label(colored_icon_text("🔗", COL_MIDDLE, crate::i18n::tr("settings.filter.middle_2"), tc))
                                .on_hover_text(crate::i18n::tr("settings.filter.add_middle_node_list_middlenodes_hop"));
                        });
                    });
                    h.col(|ui| {
                        ui.with_layout(egui::Layout::top_down(egui::Align::Center), |ui| {
                            ui.add_space(3.0);
                            ui.label(colored_icon_text("🚪", palette.status_ok, crate::i18n::tr("settings.filter.exit"), tc))
                                .on_hover_text(crate::i18n::tr("settings.filter.add_exit_node_list_exitnodes_decides"));
                        });
                    });
                }
                h.col(|ui| {
                    ui.with_layout(egui::Layout::top_down(egui::Align::Center), |ui| {
                        ui.add_space(3.0);
                        ui.label(colored_icon_text("⛔", palette.status_err, crate::i18n::tr("settings.filter.exclude"), tc))
                            .on_hover_text(crate::i18n::tr("settings.filter.add_exclude_list_excludenodes_never_used"));
                    });
                });
                if show_exclude_exit {
                    h.col(|ui| {
                        ui.with_layout(egui::Layout::top_down(egui::Align::Center), |ui| {
                            ui.add_space(3.0);
                            ui.label(colored_icon_text("⛔", palette.status_warn, crate::i18n::tr("strategy.countries.exclude_exit"), tc))
                                .on_hover_text(crate::i18n::tr("strategy.countries.exclude_exit_tip"));
                        });
                    });
                }
                h.col(|ui| {
                    ui.with_layout(egui::Layout::top_down(egui::Align::Center), |ui| {
                        ui.add_space(3.0);
                        ui.label(colored_icon_text("★", egui::Color32::from_rgb(245, 189, 25), crate::i18n::tr("settings.filter.favorite"), tc))
                            .on_hover_text(crate::i18n::tr("settings.filter.favorite_exit_countries_shown_first_quick"));
                    });
                });
                h.col(|_| {});
            })
            .body(|mut body| {
                // Another scope, filter or sort: countries move to their new places.
                let cc_keys: Vec<u64> = rows.iter().map(|(cc, _)| crate::list_anim::key(cc)).collect();
                let order = body.ui_mut().ctx().data(|d| d.get_temp::<i32>(Id::new("strategy_countries_order"))).unwrap_or(0);
                let mut anim = crate::list_anim::ListAnim::begin(
                    body.ui_mut().ctx(),
                    Id::new("strategy_countries_table_v2"),
                    crate::list_anim::key(&cc_keys),
                    order,
                    0,
                    26.0,
                    || cc_keys.clone(),
                );
                anim.set_viewport(body.ui_mut());
                body.rows(26.0, rows.len(), |mut row| {
                    row.set_hovered(false);
                    row.set_selected(false);
                    let row_idx = row.index();
                    let (ref cc, ref cname) = rows[row_idx];
                    let cc = cc.as_str();
                    let cname = cname.as_str();
                    let (tot, grd, ext, alv) = stats.get(cc).copied().unwrap_or((0, 0, 0, 0));
                    row.col(|ui| { anim.paint(ui, row_idx, cc_keys[row_idx], |ui| {
                        let cell_r = ui.max_rect();
                        let row_r = egui::Rect::from_min_max(
                            egui::pos2(tbl_left, cell_r.top() + 1.0),
                            egui::pos2(tbl_left + tbl_avail_w, cell_r.bottom() - 1.0),
                        );
                        let is_sel = selected_cc.as_deref().is_some_and(|s| s.eq_ignore_ascii_case(cc));
                        // A layer painter: the cell's own painter is clipped to this
                        // column, so the highlight would only cover the ID cell.
                        let p = ui.ctx().layer_painter(ui.layer_id()).with_clip_rect(body_clip);
                        if is_sel {
                            let sel_fill = crate::theme_win11::rgba(
                                palette.accent.r(),
                                palette.accent.g(),
                                palette.accent.b(),
                                52,
                            );
                            p.rect_filled(row_r, egui::CornerRadius::same(6), sel_fill);
                            let bar = egui::Rect::from_min_size(
                                egui::pos2(row_r.left() + 1.0, row_r.top() + 3.0),
                                egui::vec2(3.0, (row_r.height() - 6.0).max(4.0)),
                            );
                            p.rect_filled(bar, egui::CornerRadius::same(2), palette.accent);
                        } else if prev_hovered_idx == Some(row_idx) {
                            let hl = if palette.dark {
                                crate::theme_win11::rgba(255, 255, 255, 24)
                            } else {
                                crate::theme_win11::rgba(0, 0, 0, 14)
                            };
                            p.rect_filled(row_r, egui::CornerRadius::same(6), hl);
                        }
                        ui.add_space(7.0);
                        ui.label(cc.to_ascii_uppercase());
                    });
});
                    row.col(|ui| { anim.paint(ui, row_idx, cc_keys[row_idx], |ui| {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 5.0;
                            draw_country_flag(ui, cc);
                            ui.add(egui::Label::new(cname).truncate());
                        });
                    });
});
                    row.col(|ui| { anim.paint(ui, row_idx, cc_keys[row_idx], |ui| { ui.label(tot.to_string()); });
});
                    // Guards / exits this country can contribute under the current
                    // lists (scope): shown in the accent colour when the option lowers them.
                    let excluded = list_has_cc(&cfg.lists.exclude_nodes, cc);
                    let entry_ok = !excluded && (entry_any || list_has_cc(&cfg.lists.entry_nodes, cc));
                    let exit_ok = !excluded
                        && !list_has_cc(&cfg.lists.exclude_exit_nodes, cc)
                        && (exit_any || list_has_cc(&cfg.lists.exit_nodes, cc));
                    let count_cell = |ui: &mut Ui, all: usize, ok: bool| {
                        let n = if ok { all } else { 0 };
                        if n != all {
                            ui.label(RichText::new(n.to_string()).color(palette.accent).strong())
                                .on_hover_text(crate::trf!("strategy.countries.usable_tip", all = all, n = n));
                        } else {
                            ui.label(n.to_string());
                        }
                    };
                    row.col(|ui| count_cell(ui, grd, entry_ok || !entry_country_allowed));
                    row.col(|ui| count_cell(ui, ext, exit_ok));
                    row.col(|ui| { anim.paint(ui, row_idx, cc_keys[row_idx], |ui| { ui.label(alv.to_string()); });
});
                    if show_w {
                        let r = cw.get(cc).copied();
                        let ready = wstate == crate::views::monitor::OnionooDataState::Ready;
                        let pct = |v: f64| format!("{:.2}%", v * 100.0);
                        row.col(|ui| { anim.paint(ui, row_idx, cc_keys[row_idx], |ui| {
                            match r.filter(|_| ready) {
                                Some(r) => {
                                    let (rect, _) = ui.allocate_exact_size(egui::vec2(44.0, 7.0), egui::Sense::hover());
                                    ui.painter().rect_filled(rect, 3.0, palette.bg_control);
                                    let w = (rect.width() * (r.weight / max_cw) as f32).max(1.0);
                                    ui.painter().rect_filled(egui::Rect::from_min_size(rect.min, egui::vec2(w, rect.height())), 3.0, palette.accent);
                                    ui.label(pct(r.weight));
                                }
                                None if !ready => {
                                    ui.label(RichText::new("…").color(palette.text_secondary))
                                        .on_hover_text(crate::i18n::tr("rank.wait_download"));
                                }
                                None => {
                                    ui.label(RichText::new("-").color(palette.text_secondary));
                                }
                            }
                        });
});
                        for v in [r.map(|r| r.guard), r.map(|r| r.middle), r.map(|r| r.exit)] {
                            row.col(|ui| { anim.paint(ui, row_idx, cc_keys[row_idx], |ui| {
                                let txt = match v.filter(|_| ready) {
                                    Some(v) => pct(v),
                                    None if !ready => "…".to_string(),
                                    None => "-".to_string(),
                                };
                                ui.label(RichText::new(txt).color(if ready { palette.text_primary } else { palette.text_secondary }));
                            });
});
                        }
                    }
                    if show_roles {
                        row.col(|ui| { anim.paint(ui, row_idx, cc_keys[row_idx], |ui| {
                            let mut v = list_has_cc(&cfg.lists.entry_nodes, cc);
                            ui.add_enabled_ui(entry_country_allowed && !route_locked, |ui| {
                                if !entry_country_allowed || route_locked {
                                    ui.multiply_opacity(0.45);
                                }
                                crate::widgets::center_pad(ui, 22.0);
                                if fluent_checkbox_compact(ui, palette, Id::new(("filter_en_cb", cc)), &mut v)
                                    .on_hover_text(if entry_country_allowed {
                                        crate::i18n::tr("settings.filter.add_entry_node_list_entrynodes")
                                    } else {
                                        crate::i18n::tr("settings.filter.bridges_enabled_entry_hop_always_bridge")
                                    })
                                    .changed()
                                {
                                    toggle_list_cc(&mut cfg.lists.entry_nodes, cc, v);
                                }
                            });
                        });
});
                        row.col(|ui| { anim.paint(ui, row_idx, cc_keys[row_idx], |ui| {
                            let mut v = list_has_cc(&cfg.lists.middle_nodes, cc);
                            ui.add_enabled_ui(!route_locked, |ui| {
                                if route_locked {
                                    ui.multiply_opacity(0.45);
                                }
                                crate::widgets::center_pad(ui, 22.0);
                                if fluent_checkbox_compact(ui, palette, Id::new(("filter_mid_cb", cc)), &mut v)
                                    .on_hover_text(crate::i18n::tr("strategy.countries.middle_tip"))
                                    .changed()
                                {
                                    toggle_list_cc(&mut cfg.lists.middle_nodes, cc, v);
                                }
                            });
                        });
});
                        row.col(|ui| { anim.paint(ui, row_idx, cc_keys[row_idx], |ui| {
                            let mut v = list_has_cc(&cfg.lists.exit_nodes, cc);
                            ui.add_enabled_ui(!route_locked, |ui| {
                                if route_locked {
                                    ui.multiply_opacity(0.45);
                                }
                                crate::widgets::center_pad(ui, 22.0);
                                if fluent_checkbox_compact(ui, palette, Id::new(("filter_ex_cb", cc)), &mut v)
                                    .on_hover_text(crate::i18n::tr("settings.filter.add_exit_node_list_exitnodes"))
                                    .changed()
                                {
                                    toggle_list_cc(&mut cfg.lists.exit_nodes, cc, v);
                                }
                            });
                        });
});
                    }
                    row.col(|ui| { anim.paint(ui, row_idx, cc_keys[row_idx], |ui| {
                        let mut v = list_has_cc(&cfg.lists.exclude_nodes, cc);
                        crate::widgets::center_pad(ui, 22.0);
                        if fluent_checkbox_compact(ui, palette, Id::new(("filter_xc_cb", cc)), &mut v)
                            .on_hover_text(crate::i18n::tr("settings.filter.add_exclude_list_excludenodes"))
                            .changed()
                        {
                            toggle_list_cc(&mut cfg.lists.exclude_nodes, cc, v);
                        }
                    });
});
                    if show_exclude_exit {
                        row.col(|ui| { anim.paint(ui, row_idx, cc_keys[row_idx], |ui| {
                            let mut v = list_has_cc(&cfg.lists.exclude_exit_nodes, cc);
                            crate::widgets::center_pad(ui, 22.0);
                            if fluent_checkbox_compact(ui, palette, Id::new(("filter_xx_cb", cc)), &mut v)
                                .on_hover_text(crate::i18n::tr("strategy.countries.exclude_exit_tip"))
                                .changed()
                            {
                                toggle_list_cc(&mut cfg.lists.exclude_exit_nodes, cc, v);
                            }
                        });
});
                    }
                    row.col(|ui| { anim.paint(ui, row_idx, cc_keys[row_idx], |ui| {
                        let is_fav = cfg.filter.favorite_countries.iter().any(|x| x.eq_ignore_ascii_case(cc));
                        crate::widgets::center_pad(ui, 26.0);
                        let (s_rect, s_resp) =
                            ui.allocate_exact_size(egui::vec2(26.0, 22.0), egui::Sense::click());
                        if ui.is_rect_visible(s_rect) {
                            paint_favorite_star(
                                ui.painter(),
                                s_rect.center(),
                                7.2,
                                is_fav,
                                s_resp.hovered(),
                                palette,
                            );
                        }
                        if s_resp
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .on_hover_text(if is_fav {
                                crate::i18n::tr("settings.filter.click_remove_from_favorite_exit_countries")
                            } else {
                                crate::i18n::tr("settings.filter.click_add_favorite_exit_countries_top")
                            })
                            .clicked()
                        {
                            toggle_country(&mut cfg.filter.favorite_countries, cc, !is_fav);
                            action = Some(SettingsAction::SaveConfig);
                        }
                    });
});
                    row.col(|_| {});
                    let r_resp = row.response();
                    let r_rect = r_resp.rect;
                    if !any_popup_open && r_resp.clicked() {
                        tbl_ctx.data_mut(|d| d.insert_temp(filter_sel_id, Some(cc.to_string())));
                    }
                    if !any_popup_open
                        && !pointer_dragging
                        && hover_pos.is_some_and(|pos| r_rect.contains(pos) && pos.x < body_clip.right() - 16.0)
                    {
                        next_hovered_idx = Some(row_idx);
                    }
                    r_resp.context_menu(|ui| {
                        ui.label(
                            RichText::new(crate::i18n::tr("settings.filter.tor_metrics_lookup"))
                                .strong()
                                .size(12.0)
                                .color(palette.text_secondary),
                        );
                        ui.separator();
                        if ui.button(crate::i18n::tr("settings.filter.all_relays_country")).clicked() {
                            crate::widgets::open_link(ui.ctx(), 
                                tcp_core::metrics::relay_search_country_url(cc),
                            );
                            ui.close_menu();
                        }
                        if ui.button(crate::i18n::tr("settings.filter.exit_relays_country")).clicked() {
                            crate::widgets::open_link(ui.ctx(), 
                                tcp_core::metrics::relay_search_country_exits_url(cc),
                            );
                            ui.close_menu();
                        }
                        if ui.button(crate::i18n::tr("settings.filter.direct_users_from_country")).clicked() {
                            crate::widgets::open_link(ui.ctx(), 
                                tcp_core::metrics::country_relay_users_url(cc),
                            );
                            ui.close_menu();
                        }
                        if ui.button(crate::i18n::tr("settings.filter.bridge_users_from_country")).clicked() {
                            crate::widgets::open_link(ui.ctx(), 
                                tcp_core::metrics::country_bridge_users_url(cc),
                            );
                            ui.close_menu();
                        }
                        ui.separator();
                        if ui.button(crate::i18n::tr("settings.filter.global_country_consensus_weight_ranking")).clicked() {
                            crate::widgets::open_link(ui.ctx(), 
                                tcp_core::metrics::aggregate_country_url(),
                            );
                            ui.close_menu();
                        }
                        if ui.button(crate::i18n::tr("settings.filter.global_asn_concentration_ranking")).clicked() {
                            crate::widgets::open_link(ui.ctx(), 
                                tcp_core::metrics::aggregate_as_url(),
                            );
                            ui.close_menu();
                        }
                    });
                });
            });
            });
        if next_hovered_idx != prev_hovered_idx {
            ui.ctx().data_mut(|d| d.insert_temp(hover_row_id, next_hovered_idx));
            ui.ctx().request_repaint();
        }
    });
    let lists_after = (
        &cfg.lists.entry_nodes,
        &cfg.lists.middle_nodes,
        &cfg.lists.exit_nodes,
        &cfg.lists.exclude_nodes,
    );
    if action.is_none()
        && (lists_before.0 != *lists_after.0
            || lists_before.1 != *lists_after.1
            || lists_before.2 != *lists_after.2
            || lists_before.3 != *lists_after.3)
    {
        action = Some(SettingsAction::ListsChanged);
    }
    action
}

/// What tor reports about the relay while it runs: reachability, external address,
/// descriptor and hibernation (STATUS_SERVER events).
fn render_server_live(ui: &mut Ui, palette: &FluentPalette, live: &crate::live_status::ServerLive) {
    fluent_card(ui, palette, |ui| {
        fluent_section_heading(ui, palette, crate::i18n::tr("live.server_title"));
        let row = |ui: &mut Ui, k: &str, v: String, c: egui::Color32| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(k).size(12.5).color(palette.text_secondary));
                ui.add(egui::Label::new(RichText::new(v).size(12.5).color(c)).wrap());
            });
        };
        let unknown = || crate::i18n::tr("live.unknown").to_string();
        let (reach, rc) = match (live.or_reachable, live.checking) {
            (_, true) => (crate::i18n::tr("live.checking").to_string(), palette.text_secondary),
            (Some(true), _) => (crate::i18n::tr("live.reachable").to_string(), palette.status_ok),
            (Some(false), _) => (crate::i18n::tr("live.unreachable").to_string(), palette.status_err),
            (None, _) => (unknown(), palette.text_secondary),
        };
        row(ui, crate::i18n::tr("live.k_reach"), reach, rc);
        row(ui, crate::i18n::tr("live.k_address"), live.external_address.clone().unwrap_or_else(unknown), palette.text_primary);
        let (desc, dc) = match &live.descriptor {
            Some((true, _)) => (crate::i18n::tr("live.desc_ok").to_string(), palette.status_ok),
            Some((false, r)) => (crate::trf!("live.desc_bad", r = r), palette.status_err),
            None => (unknown(), palette.text_secondary),
        };
        row(ui, crate::i18n::tr("live.k_desc"), desc, dc);
        let (hib, hc) = match live.hibernation.as_deref() {
            Some("AWAKE") => (crate::i18n::tr("live.awake").to_string(), palette.status_ok),
            Some("SOFT") => (crate::i18n::tr("live.soft").to_string(), palette.status_warn),
            Some("HARD") => (crate::i18n::tr("live.hard").to_string(), palette.status_warn),
            Some(o) => (o.to_string(), palette.text_primary),
            None => (unknown(), palette.text_secondary),
        };
        row(ui, crate::i18n::tr("live.k_hib"), hib, hc);
        if let Some(d) = &live.dns_problem {
            row(ui, crate::i18n::tr("live.k_dns"), d.clone(), palette.status_err);
        }
        ui.label(RichText::new(crate::i18n::tr("live.server_note")).size(11.5).color(palette.text_secondary));
    });
}

/// Warning about running a server in the Tor instance that is also the personal proxy.
const SERVER_MODES: [ServerMode; 3] = [ServerMode::Relay, ServerMode::Exit, ServerMode::Bridge];

/// Place of a server type in its switch.
fn server_mode_order(mode: ServerMode) -> usize {
    SERVER_MODES.iter().position(|m| *m == mode).unwrap_or(0)
}

/// Content for some server types only: when the type changes, it leaves or comes in by
/// itself while what all types share stays. `order` is the place of the type, the same
/// one for types with the same content.
fn server_mode_part(ui: &mut Ui, id: &str, order: usize, add: impl FnOnce(&mut Ui)) {
    let slide = crate::list_anim::SwitchSlide::begin(ui, Id::new(id), order as i32);
    add(ui);
    slide.end(ui);
}

fn server_shared_use_warning(ui: &mut Ui, palette: &FluentPalette, mode: ServerMode) {
    let line = |ui: &mut Ui, key: &'static str| {
        ui.add(egui::Label::new(RichText::new(crate::i18n::tr(key)).size(12.0).color(palette.text_secondary)).wrap());
    };
    let order = server_mode_order(mode);
    egui::Frame::NONE
        .fill(palette.status_warn.gamma_multiply(0.12))
        .stroke(egui::Stroke::new(1.0_f32, palette.status_warn.gamma_multiply(0.45)))
        .corner_radius(egui::CornerRadius::same(6))
        .inner_margin(egui::Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_top(|ui| {
                ui.label(RichText::new("⚠").size(15.0).color(palette.status_warn));
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new(crate::i18n::tr("settings.server.shared_warn_title"))
                            .size(13.0)
                            .strong()
                            .color(palette.text_primary),
                    );
                    ui.spacing_mut().item_spacing.y = 0.0;
                    line(ui, "settings.server.shared_warn_body");
                    let public = mode != ServerMode::Bridge;
                    server_mode_part(ui, "srv_warn_public", if public { 0 } else { order }, |ui| {
                        if public {
                            line(ui, "settings.server.shared_warn_public");
                        }
                    });
                    server_mode_part(ui, "srv_warn_exit", order, |ui| {
                        if mode == ServerMode::Exit {
                            line(ui, "settings.server.shared_warn_exit");
                        }
                    });
                    line(ui, "settings.server.shared_warn_advice");
                });
            });
        });
}

#[allow(clippy::too_many_arguments)]
fn render_server(
    ui: &mut Ui,
    palette: &FluentPalette,
    t: &Texts,
    cfg: &mut AppConfig,
    upnp_status: &mut String,
    server_check_running: bool,
    server_check_report: Option<&ServerSelfCheckReport>,
    tor_data_dir: &Path,
    which: Option<SettingsSub>,
) -> Option<SettingsAction> {
    let mut action = None;
    if which.is_none() {
    fluent_card(ui, palette, |ui| {
        // Server type + an explicit on/off switch. Tor only picks up a server mode when
        // it restarts, so turning the switch (or changing the type while it is on)
        // saves and restarts Tor right away instead of waiting for the next connect.
        if cfg.server.preset_exit_policy() {
            action = Some(SettingsAction::SaveConfig);
        }
        let prev_mode = cfg.server.mode;
        let mut enabled = cfg.server.mode != ServerMode::None;
        crate::reflow::wrapped(ui, |ui| {
            crate::widgets::row_group(ui, Id::new("srv_mode_grp"), |ui| {
                row_label(ui, palette, t.lbl_work_mode);
                let mut idx = server_mode_order(cfg.server.preferred_mode);
                if crate::widgets::fluent_segmented(ui, palette, Id::new("srv_mode_seg"), &mut idx, &[t.srv_relay, t.srv_exit, t.srv_bridge]) {
                    cfg.server.preferred_mode = SERVER_MODES[idx];
                    action = Some(SettingsAction::SaveConfig);
                }
            });
            // The switch at the right end of its line.
            let grp = Id::new("srv_enable_grp");
            let w = ui.ctx().data(|d| d.get_temp::<egui::Vec2>(grp)).map_or(100.0, |s| s.x) + 12.0;
            crate::widgets::wrap_before(ui, w);
            ui.add_space((ui.available_size_before_wrap().x - w).max(0.0));
            crate::widgets::row_group(ui, grp, |ui| {
                ui.label(RichText::new(crate::i18n::tr("settings.server.enable")).color(palette.text_primary));
                fluent_toggle(ui, palette, &mut enabled, "");
            });
        });
        cfg.server.mode = if enabled { cfg.server.preferred_mode } else { ServerMode::None };
        ui.label(
            RichText::new(crate::i18n::tr("settings.server.enable_switch_hint"))
                .size(12.0)
                .color(palette.text_secondary),
        );
        if cfg.server.mode != prev_mode {
            action = Some(SettingsAction::SaveAndApplyConfig);
        }
        let server_enabled = cfg.server.mode != ServerMode::None;
        // Shown with the type, before turning it on as well as while it runs.
        ui.add_space(6.0);
        server_shared_use_warning(ui, palette, cfg.server.preferred_mode);
        // Options follow the selected type and stay visible (editable) while the
        // switch is off, so they can be prepared before turning the server on.
        let is_bridge = cfg.server.preferred_mode == ServerMode::Bridge;
        let is_exit = cfg.server.preferred_mode == ServerMode::Exit;
        let mode_order = server_mode_order(cfg.server.preferred_mode);
        let bridge_order = if is_bridge { mode_order } else { 0 };
        if is_bridge {
            cfg.server.dir_cache = true;
        }
        let bridge_has_transport = is_bridge
            && !cfg.server.bridge_transport.is_empty()
            && cfg.server.bridge_transport != "none";

        if server_enabled
            && (cfg.network.use_bridges
                || !cfg.network.reachable_addresses.trim().is_empty()
                || !cfg.network.client_use_ipv4)
        {
            ui.add_space(4.0);
            ui.label(
                RichText::new(crate::i18n::tr("settings.server.tor_server_mode_requires_unrestricted_internet"))
                .size(12.0)
                .color(palette.status_warn),
            );
        }

        {
        ui.add_space(4.0);
        fluent_card_divider(ui, palette);
        ui.add_space(4.0);

        // Integrated Relay Identity edit row (Nickname, ContactInfo, Address)
        let id_dlg_open = Id::new("srv_identity_edit_open");
        let id_dlg_draft = Id::new("srv_identity_edit_draft");
        let unset = crate::i18n::tr("settings.win11_text_setting_row_inner.not_set").to_string();
        let nick = if cfg.server.nickname.trim().is_empty() { unset.clone() } else { cfg.server.nickname.clone() };
        let contact = if cfg.server.contact_info.trim().is_empty() { unset.clone() } else { cfg.server.contact_info.clone() };
        let addr = if cfg.server.address.trim().is_empty() { unset } else { cfg.server.address.clone() };
        let id_items = [
            (t.lbl_nickname, nick, false),
            (t.lbl_contact_info, contact, false),
            (t.lbl_manual_addr, addr, false),
        ];
        edit_summary_row(
            ui,
            Id::new("srv_identity_summary_row"),
            70.0,
            |ui, max_w| {
                muted_kv_grid(ui, palette, "srv_identity_grid", &id_items, max_w, Some(if max_w >= 540.0 { 3 } else { 2 }));
            },
            |ui| {
                if fluent_right_flat_button(
                    ui,
                    palette,
                    Id::new("srv_identity_edit_btn"),
                    crate::i18n::tr("settings.win11_text_setting_row_inner.edit"),
                )
                .clicked()
                {
                    ui.ctx().data_mut(|d| {
                        d.insert_temp(id_dlg_open, true);
                        d.insert_temp(
                            id_dlg_draft,
                            [
                                cfg.server.nickname.clone(),
                                cfg.server.contact_info.clone(),
                                cfg.server.address.clone(),
                            ],
                        );
                    });
                }
            },
        );
        if ui.ctx().data(|d| d.get_temp::<bool>(id_dlg_open)).unwrap_or(false) {
            let mut draft = ui.ctx().data(|d| {
                d.get_temp::<[String; 3]>(id_dlg_draft).unwrap_or_else(|| {
                    [
                        cfg.server.nickname.clone(),
                        cfg.server.contact_info.clone(),
                        cfg.server.address.clone(),
                    ]
                })
            });
            let mut close = false;
            let mut commit = false;
            fluent_content_dialog(
                ui.ctx(),
                palette,
                Id::new("srv_identity_edit_dlg"),
                crate::i18n::tr("settings.server.edit_relay_identity"),
                460.0,
                |ui| {
                    let fields = [
                        (t.lbl_nickname, "Unnamed"),
                        (t.lbl_contact_info, "admin@example.com"),
                        (t.lbl_manual_addr, "203.0.113.1"),
                    ];
                    for (i, (lbl, hint)) in fields.iter().enumerate() {
                        ui.label(RichText::new(*lbl).size(13.5).color(palette.text_primary));
                        ui.add_space(4.0);
                        fluent_text_edit(ui, palette, &mut draft[i], hint, false, ui.available_width());
                        if i + 1 < fields.len() {
                            ui.add_space(10.0);
                        }
                    }
                },
                |ui| {
                    if let Some(res) = win11_dialog_footer_buttons(ui, palette, Id::new("srv_id_dlg"), t.btn_save, t.btn_cancel) {
                        commit = res;
                        close = true;
                    }
                },
            );
            ui.ctx().data_mut(|d| {
                d.insert_temp(id_dlg_draft, draft.clone());
                if close {
                    d.insert_temp(id_dlg_open, false);
                }
            });
            if commit {
                cfg.server.nickname = draft[0].clone();
                cfg.server.contact_info = draft[1].clone();
                cfg.server.address = draft[2].clone();
            }
        }

        ui.add_space(4.0);
        fluent_card_divider(ui, palette);
        ui.add_space(4.0);

        // Integrated Server Ports & Bandwidth edit row
        let srv_perf_open = Id::new("srv_perf_edit_open");
        let srv_perf_draft = Id::new("srv_perf_edit_draft");
        let auto_lbl = crate::i18n::tr("settings.val.auto").to_string();
        let unlim_lbl = crate::i18n::tr("settings.val.unlimited").to_string();
        let mut perf_items = vec![(t.lbl_or_port, cfg.server.or_port.to_string(), false)];
        if bridge_has_transport {
            perf_items.push((t.lbl_transport_port, cfg.server.transport_port.to_string(), false));
        }
        perf_items.push((
            t.lbl_num_cpus,
            if cfg.server.num_cpus == 0 { auto_lbl.clone() } else { cfg.server.num_cpus.to_string() },
            false,
        ));
        perf_items.push((
            t.lbl_max_mem,
            if cfg.server.max_mem_in_queues_mb == 0 {
                unlim_lbl.clone()
            } else {
                format!("{} MB", cfg.server.max_mem_in_queues_mb)
            },
            false,
        ));
        perf_items.push((
            t.lbl_avg_speed,
            if cfg.server.relay_bandwidth_rate_kb == 0 {
                unlim_lbl.clone()
            } else {
                format!("{} KB/s", cfg.server.relay_bandwidth_rate_kb)
            },
            false,
        ));
        perf_items.push((
            t.lbl_peak_speed,
            if cfg.server.relay_bandwidth_burst_kb == 0 {
                unlim_lbl
            } else {
                format!("{} KB/s", cfg.server.relay_bandwidth_burst_kb)
            },
            false,
        ));
        perf_items.push((
            t.lbl_adv_bw,
            if cfg.server.max_advertised_bandwidth_kb == 0 {
                auto_lbl
            } else {
                format!("{} KB/s", cfg.server.max_advertised_bandwidth_kb)
            },
            false,
        ));
        edit_summary_row(
            ui,
            Id::new("srv_perf_summary_row"),
            70.0,
            |ui, max_w| {
                muted_kv_grid(ui, palette, "srv_perf_grid", &perf_items, max_w, Some(if max_w >= 540.0 { 3 } else { 2 }));
            },
            |ui| {
                if fluent_right_flat_button(
                    ui,
                    palette,
                    Id::new("srv_perf_edit_btn"),
                    crate::i18n::tr("settings.win11_text_setting_row_inner.edit"),
                )
                .clicked()
                {
                    ui.ctx().data_mut(|d| {
                        d.insert_temp(srv_perf_open, true);
                        d.insert_temp(
                            srv_perf_draft,
                            [
                                cfg.server.or_port.to_string(),
                                cfg.server.transport_port.to_string(),
                                cfg.server.num_cpus.to_string(),
                                cfg.server.max_mem_in_queues_mb.to_string(),
                                cfg.server.relay_bandwidth_rate_kb.to_string(),
                                cfg.server.relay_bandwidth_burst_kb.to_string(),
                                cfg.server.max_advertised_bandwidth_kb.to_string(),
                            ],
                        );
                    });
                }
            },
        );
        if ui.ctx().data(|d| d.get_temp::<bool>(srv_perf_open)).unwrap_or(false) {
            let mut draft = ui.ctx().data(|d| {
                d.get_temp::<[String; 7]>(srv_perf_draft).unwrap_or_else(|| {
                    [
                        cfg.server.or_port.to_string(),
                        cfg.server.transport_port.to_string(),
                        cfg.server.num_cpus.to_string(),
                        cfg.server.max_mem_in_queues_mb.to_string(),
                        cfg.server.relay_bandwidth_rate_kb.to_string(),
                        cfg.server.relay_bandwidth_burst_kb.to_string(),
                        cfg.server.max_advertised_bandwidth_kb.to_string(),
                    ]
                })
            });
            let mut close = false;
            let mut commit = false;
            fluent_content_dialog(
                ui.ctx(),
                palette,
                Id::new("srv_perf_edit_dlg"),
                crate::i18n::tr("settings.server.edit_ports_bandwidth"),
                460.0,
                |ui| {
                    let auto_l = crate::i18n::tr("settings.val.auto");
                    let unlim_l = crate::i18n::tr("settings.val.unlimited");
                    let fields = [
                        (t.lbl_or_port.trim_end_matches(':').to_string(), "9001"),
                        (t.lbl_transport_port.trim_end_matches(':').to_string(), "9002"),
                        (format!("{} (0={auto_l})", t.lbl_num_cpus.trim_end_matches(':')), "0"),
                        (format!("{} (MB, 0={unlim_l})", t.lbl_max_mem.trim_end_matches(':')), "0"),
                        (format!("{} (KB/s, 0={unlim_l})", t.lbl_avg_speed.trim_end_matches(':')), "0"),
                        (format!("{} (KB/s, 0={unlim_l})", t.lbl_peak_speed.trim_end_matches(':')), "0"),
                        (format!("{} (KB/s, 0={auto_l})", t.lbl_adv_bw.trim_end_matches(':')), "0"),
                    ];
                    for (i, (lbl, hint)) in fields.iter().enumerate() {
                        if i == 1 && !bridge_has_transport {
                            continue;
                        }
                        ui.label(RichText::new(lbl).size(13.5).color(palette.text_primary));
                        ui.add_space(4.0);
                        fluent_text_edit(ui, palette, &mut draft[i], hint, false, ui.available_width());
                        if i + 1 < fields.len() {
                            ui.add_space(8.0);
                        }
                    }
                },
                |ui| {
                    if let Some(res) = win11_dialog_footer_buttons(ui, palette, Id::new("srv_perf_dlg"), t.btn_save, t.btn_cancel) {
                        commit = res;
                        close = true;
                    }
                },
            );
            ui.ctx().data_mut(|d| {
                d.insert_temp(srv_perf_draft, draft.clone());
                if close {
                    d.insert_temp(srv_perf_open, false);
                }
            });
            if commit {
                if let Ok(v) = draft[0].trim().parse::<u16>() { if v >= 1 { cfg.server.or_port = v; } }
                if let Ok(v) = draft[1].trim().parse::<u16>() { if v >= 1 { cfg.server.transport_port = v; } }
                if let Ok(v) = draft[2].trim().parse::<u8>() { cfg.server.num_cpus = v.min(64); }
                if let Ok(v) = draft[3].trim().parse::<u32>() { cfg.server.max_mem_in_queues_mb = v.min(65536); }
                if let Ok(v) = draft[4].trim().parse::<u32>() { cfg.server.relay_bandwidth_rate_kb = v.min(1_000_000); }
                if let Ok(v) = draft[5].trim().parse::<u32>() { cfg.server.relay_bandwidth_burst_kb = v.min(1_000_000); }
                if let Ok(v) = draft[6].trim().parse::<u32>() { cfg.server.max_advertised_bandwidth_kb = v.min(1_000_000); }
            }
        }

        ui.add_space(4.0);
        fluent_card_divider(ui, palette);
        ui.add_space(4.0);
        server_mode_part(ui, "srv_part_family", bridge_order, |ui| {
        if is_bridge {
            crate::reflow::wrapped(ui, |ui| {
                crate::widgets::row_group(ui, Id::new("br_dist_grp"), |ui| {
                    row_label(ui, palette, t.lbl_br_dist);
                    let dists = [
                        ("any".to_string(), t.dist_any),
                        ("https".to_string(), "HTTPS"),
                        ("email".to_string(), t.dist_email),
                        ("settings".to_string(), t.dist_settings),
                        ("none".to_string(), t.dist_none),
                    ];
                    fluent_dropdown(ui, palette, Id::new("br_dist"), &mut cfg.server.bridge_distribution, &dists, 175.0);
                });
                ui.add_space(16.0);
                crate::widgets::row_group(ui, Id::new("srv_br_pt_grp"), |ui| {
                    row_label(ui, palette, crate::i18n::tr("settings.server.bridge_type"));
                    let br_pts = [
                        ("none".to_string(), crate::i18n::tr("settings.server.plain_vanilla")),
                        ("obfs4".to_string(), "obfs4"),
                    ];
                    fluent_dropdown(ui, palette, Id::new("srv_br_pt_dd"), &mut cfg.server.bridge_transport, &br_pts, 145.0);
                });
            });
        }
        if !is_bridge {
            let family_count = cfg
                .server
                .my_family
                .split(',')
                .filter(|s| !s.trim().is_empty())
                .count();
            let family_lbl = crate::trf!("settings.server.total", a0 = t.lbl_my_family, a1 = family_count);
            ui.vertical(|ui| {
                win11_csv_list_row(ui, palette, t, Id::new("srv_family"), &family_lbl, &mut cfg.server.my_family, "$FINGERPRINT");
            })
            .response
            .help(crate::i18n::tr("settings.server.my_family_hint"));
            // This relay's own fingerprint (DataDirectory\fingerprint), to put into the
            // MyFamily of your other relays.
            let own_fp = local_relay_fingerprint(ui.ctx(), tor_data_dir);
            crate::reflow::wrapped_controls(ui, |ui| {
                ui.add_space(4.0);
                let own_label = RichText::new(crate::i18n::tr("settings.server.own_fingerprint")).size(12.5).color(palette.text_secondary);
                match &own_fp {
                    Some(fp) => {
                        let listed = cfg.server.my_family.to_ascii_uppercase().contains(&fp.to_ascii_uppercase());
                        // As much of it as leaves the buttons on the same line.
                        let mut used = 4.0 + crate::widgets::text_width(ui, crate::i18n::tr("settings.server.own_fingerprint"), 12.5);
                        used += crate::widgets::flat_button_width(ui, Some("📋"), crate::i18n::tr("settings.server.copy"));
                        if !listed {
                            used += crate::widgets::flat_button_width(ui, Some("+"), crate::i18n::tr("settings.server.add_to_my_family"));
                        }
                        let space = ui.max_rect().width() - used - 5.0 * ui.spacing().item_spacing.x;
                        let (fp_job, _) = crate::ident::fitted(ui, palette, &format!("${fp}"), egui::FontId::monospace(12.0), palette.text_primary, space);
                        crate::widgets::row_texts(ui, crate::widgets::RowSep::None, vec![own_label.into(), fp_job.into()]);
                        if fluent_flat_text_button(ui, palette, Id::new("srv_copy_own_fp"), Some("📋"), crate::i18n::tr("settings.server.copy")).clicked() {
                            ui.ctx().copy_text(format!("${fp}"));
                        }
                        if !listed
                            && fluent_flat_text_button(ui, palette, Id::new("srv_add_own_fp"), Some("+"), crate::i18n::tr("settings.server.add_to_my_family")).clicked()
                        {
                            let mut v: Vec<String> = cfg
                                .server
                                .my_family
                                .split(',')
                                .map(|x| x.trim().to_string())
                                .filter(|x| !x.is_empty())
                                .collect();
                            v.push(format!("${fp}"));
                            cfg.server.my_family = v.join(",");
                            action = Some(SettingsAction::SaveConfig);
                        }
                    }
                    None => {
                        let missing = RichText::new(crate::i18n::tr("settings.server.own_fingerprint_missing"))
                            .size(12.0)
                            .color(palette.text_secondary);
                        crate::widgets::row_texts(ui, crate::widgets::RowSep::None, vec![own_label.into(), missing.into()]);
                    }
                }
            });
        }
        if bridge_has_transport {
            win11_text_setting_row(ui, palette, t, Id::new("srv_pt_opts"), t.lbl_srv_pt_opts, &mut cfg.server.server_transport_options, "obfs4 key=value", false);
        }
        });
        fluent_setting_toggle_row(ui, palette, &mut cfg.server.publish_server_descriptor, t.tog_pub_desc);
        fluent_setting_toggle_row(ui, palette, &mut cfg.server.hs_dir_stats, crate::i18n::tr("settings.server.collect_statistics_about_your_role_as"));
        fluent_setting_toggle_row(ui, palette, &mut cfg.server.dir_req_stats, crate::i18n::tr("settings.server.collect_directory_request_statistics"));
        server_mode_part(ui, "srv_part_dir_cache", bridge_order, |ui| {
        if !is_bridge {
            fluent_setting_toggle_row(ui, palette, &mut cfg.server.dir_cache, t.tog_dir_cache);
            if !cfg.server.dir_cache {
                ui.label(
                    RichText::new(t.warn_dir_cache)
                        .small()
                        .color(palette.status_warn),
                );
            }
        }
        });
        fluent_setting_toggle_row(ui, palette, &mut cfg.server.assume_reachable, t.tog_assume_reach);
        fluent_setting_toggle_row(ui, palette, &mut cfg.server.listen_ipv6, t.tog_listen_v6);
        server_mode_part(ui, "srv_part_exit", mode_order, |ui| {
        if is_exit && cfg.server.listen_ipv6 {
            fluent_setting_toggle_row(ui, palette, &mut cfg.server.ipv6_exit, t.tog_v6_exit);
        }
        if is_exit {
            ui.add_space(4.0);
            crate::reflow::wrapped(ui, |ui| {
                row_label_hint(
                    ui,
                    palette,
                    crate::i18n::tr("settings.server.exit_policy"),
                    crate::i18n::tr("settings.server.which_destinations_tor_users_may_reach"),
                );
                const EP_MODES: [ExitPolicyMode; 3] = [ExitPolicyMode::Default, ExitPolicyMode::Reduced, ExitPolicyMode::Custom];
                let labels = [
                    crate::i18n::tr("settings.server.default"),
                    crate::i18n::tr("settings.server.reduced_recommended"),
                    crate::i18n::tr("settings.server.custom"),
                ];
                let mut idx = EP_MODES.iter().position(|m| *m == cfg.server.exit_policy_mode).unwrap_or(0);
                if crate::widgets::fluent_segmented(ui, palette, Id::new("srv_exit_policy_mode_seg"), &mut idx, &labels) {
                    cfg.server.exit_policy_mode = EP_MODES[idx];
                    action = Some(SettingsAction::SaveConfig);
                }
            });
            cfg.server.reduced_exit_policy = cfg.server.exit_policy_mode == ExitPolicyMode::Reduced;
            let custom = cfg.server.exit_policy_mode == ExitPolicyMode::Custom;
            let slide = crate::list_anim::SwitchSlide::begin(ui, Id::new("srv_exit_policy_slide"), i32::from(custom));
            if custom {
                win11_csv_list_row(ui, palette, t, Id::new("srv_exit_pol"), t.lbl_custom_exit_pol, &mut cfg.server.custom_exit_policy, "accept *:443");
            }
            slide.end(ui);
        }
        });
        ui.add_space(4.0);
        crate::reflow::wrapped_controls(ui, |ui| {
            ui.add_space(4.0);
            ui.label(RichText::new(t.tog_upnp).size(13.5).color(palette.text_primary));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add_space(30.0);
                fluent_toggle(ui, palette, &mut cfg.server.enable_upnp, "");
                if cfg.server.enable_upnp {
                    ui.add_space(8.0);
                    if fluent_flat_text_button(
                        ui,
                        palette,
                        Id::new("srv_upnp_check_btn"),
                        None,
                        t.btn_upnp_check,
                    )
                    .clicked()
                    {
                        *upnp_status = match check_upnp_support(1800) {
                            Ok(msg) => msg,
                            Err(err) => err,
                        };
                    }
                }
            });
        });
        if !upnp_status.is_empty() {
            ui.horizontal(|ui| {
                ui.add_space(4.0);
                ui.label(RichText::new(upnp_status.as_str()).small().color(palette.text_secondary));
            });
        }
        }
    });
    }

    if which == Some(SettingsSub::ServerFlood) {
    fluent_card(ui, palette, |ui| {
        fluent_section_heading(ui, palette, crate::i18n::tr("settings.sub.server_flood_heading"));
        fluent_setting_toggle_row(ui, palette, &mut cfg.server.dos_begin_dir_rate_enabled, t.tog_dos_rate);
        ui.add_space(4.0);
        fluent_card_divider(ui, palette);
        ui.add_space(4.0);

        let dos_open_id = Id::new("srv_dos_edit_open");
        let dos_draft_id = Id::new("srv_dos_edit_draft");
        let dt_label = match cfg.server.dos_begin_dir_defense_type {
            DosDefenseType::LogOnly => t.dos_log_only,
            DosDefenseType::RefuseStream => t.dos_refuse_stream,
            DosDefenseType::CloseCircuit => t.dos_close_circ,
        };
        ui.horizontal(|ui| {
            crate::reflow::wrapped(ui, |ui| {
                crate::widgets::row_texts(ui, crate::widgets::RowSep::None, vec![RichText::new("Rate:").color(palette.text_primary).into(), RichText::new(cfg.server.dos_begin_dir_rate.to_string()).color(palette.text_secondary).into()]);
                ui.add_space(14.0);
                crate::widgets::row_texts(ui, crate::widgets::RowSep::None, vec![RichText::new("Burst:").color(palette.text_primary).into(), RichText::new(cfg.server.dos_begin_dir_burst.to_string()).color(palette.text_secondary).into()]);
                ui.add_space(14.0);
                crate::widgets::row_texts(ui, crate::widgets::RowSep::None, vec![RichText::new("DefenseType:").color(palette.text_primary).into(), RichText::new(dt_label).color(palette.text_secondary).into()]);
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if fluent_right_flat_button(
                    ui,
                    palette,
                    Id::new("srv_dos_edit_btn"),
                    crate::i18n::tr("settings.win11_text_setting_row_inner.edit"),
                )
                .clicked()
                {
                    ui.ctx().data_mut(|d| {
                        d.insert_temp(dos_open_id, true);
                        d.insert_temp(
                            dos_draft_id,
                            (
                                cfg.server.dos_begin_dir_rate.to_string(),
                                cfg.server.dos_begin_dir_burst.to_string(),
                                cfg.server.dos_begin_dir_defense_type,
                            ),
                        );
                    });
                }
            });
        });

        if ui.ctx().data(|d| d.get_temp::<bool>(dos_open_id)).unwrap_or(false) {
            let mut draft = ui.ctx().data(|d| {
                d.get_temp::<(String, String, DosDefenseType)>(dos_draft_id).unwrap_or_else(|| {
                    (
                        cfg.server.dos_begin_dir_rate.to_string(),
                        cfg.server.dos_begin_dir_burst.to_string(),
                        cfg.server.dos_begin_dir_defense_type,
                    )
                })
            });
            let mut close = false;
            let mut commit = false;
            fluent_content_dialog(
                ui.ctx(),
                palette,
                Id::new("srv_dos_edit_dlg"),
                crate::i18n::tr("settings.server.edit_dos_defense_parameters"),
                460.0,
                |ui| {
                    ui.label(RichText::new("Rate").size(13.5).color(palette.text_primary));
                    ui.add_space(4.0);
                    fluent_text_edit(ui, palette, &mut draft.0, "10", false, ui.available_width());
                    ui.add_space(10.0);
                    ui.label(RichText::new("Burst").size(13.5).color(palette.text_primary));
                    ui.add_space(4.0);
                    fluent_text_edit(ui, palette, &mut draft.1, "50", false, ui.available_width());
                    ui.add_space(10.0);
                    ui.label(RichText::new("DefenseType").size(13.5).color(palette.text_primary));
                    ui.add_space(4.0);
                    let dts = [
                        (DosDefenseType::LogOnly, t.dos_log_only),
                        (DosDefenseType::RefuseStream, t.dos_refuse_stream),
                        (DosDefenseType::CloseCircuit, t.dos_close_circ),
                    ];
                    fluent_dropdown(ui, palette, Id::new("dos_dt_dlg"), &mut draft.2, &dts, ui.available_width());
                },
                |ui| {
                    if let Some(res) = win11_dialog_footer_buttons(ui, palette, Id::new("srv_dos_dlg"), t.btn_save, t.btn_cancel) {
                        commit = res;
                        close = true;
                    }
                },
            );
            ui.ctx().data_mut(|d| {
                d.insert_temp(dos_draft_id, draft.clone());
                if close {
                    d.insert_temp(dos_open_id, false);
                }
            });
            if commit {
                if let Ok(v) = draft.0.trim().parse::<u32>() {
                    cfg.server.dos_begin_dir_rate = v.clamp(1, 10000);
                }
                if let Ok(v) = draft.1.trim().parse::<u32>() {
                    cfg.server.dos_begin_dir_burst = v.clamp(1, 50000);
                }
                cfg.server.dos_begin_dir_defense_type = draft.2;
            }
        }
    });
    }

    if which.is_none() && cfg.server.mode != ServerMode::None {
        ui.add_space(10.0);
        fluent_card(ui, palette, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(crate::i18n::tr("settings.server.server_self_check_troubleshooting"))
                    .size(16.0)
                    .strong()
                    .color(palette.text_primary),
                );
                if let Some(rep) = server_check_report {
                    let ok_n = rep.items.iter().filter(|i| i.level == ServerCheckLevel::Ok).count();
                    let warn_n = rep.items.iter().filter(|i| i.level == ServerCheckLevel::Warn).count();
                    let err_n = rep.items.iter().filter(|i| i.level == ServerCheckLevel::Error).count();
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new(crate::trf!("settings.server.passed_warnings_errors", ok_n = ok_n, warn_n = warn_n, err_n = err_n, a0 = rep.checked_at))
                        .size(12.0)
                        .color(palette.text_secondary),
                    );
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let btn_lbl = if server_check_running {
                        crate::i18n::tr("settings.server.checking")
                    } else { crate::i18n::tr("settings.server.re_run_check") };
                    let clicked = ui
                        .add_enabled_ui(!server_check_running, |ui| {
                            fluent_flat_text_button(
                                ui,
                                palette,
                                Id::new("srv_self_check_btn"),
                                Some("🔍"),
                                btn_lbl,
                            )
                        })
                        .inner
                        .clicked();
                    if clicked {
                        action = Some(SettingsAction::RunServerSelfCheck);
                    }
                });
            });

            ui.add_space(4.0);
            fluent_card_divider(ui, palette);
            ui.add_space(4.0);

            if let Some(rep) = server_check_report {
                if rep.local_ip.is_some() || rep.public_ip.is_some() {
                    crate::reflow::wrapped(ui, |ui| {
                        ui.label(
                            RichText::new(crate::trf!("settings.server.addresses_local_ip_public_ip", a0 = rep.local_ip.as_deref().unwrap_or(crate::i18n::tr("settings.server.unknown")), a1 = rep.public_ip.as_deref().unwrap_or(crate::i18n::tr("settings.server.unknown"))))
                            .size(12.0)
                            .color(palette.text_secondary),
                        );
                    });
                    ui.add_space(6.0);
                }
                for (i, item) in rep.items.iter().enumerate() {
                    if i > 0 {
                        ui.add_space(4.0);
                        fluent_subcard_divider(ui, palette);
                        ui.add_space(4.0);
                    }
                    let (icon, col) = match item.level {
                        ServerCheckLevel::Ok => ("✅", palette.status_ok),
                        ServerCheckLevel::Warn => ("⚠", palette.status_warn),
                        ServerCheckLevel::Error => ("❌", palette.status_err),
                    };
                    crate::reflow::wrapped(ui, |ui| {
                        ui.label(RichText::new(icon).color(col).strong());
                        ui.label(RichText::new(&item.title).strong().size(13.0).color(palette.text_primary));
                        ui.label(RichText::new(&item.summary).size(12.5).color(col));
                    });
                    if let Some(ref rem) = item.remedy {
                        ui.horizontal(|ui| {
                            ui.add_space(20.0);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(crate::trf!("settings.server.how_fix", rem = rem))
                                        .size(12.0)
                                        .color(if item.level == ServerCheckLevel::Error {
                                            palette.status_warn
                                        } else {
                                            palette.text_secondary
                                        }),
                                )
                                .wrap(),
                            );
                        });
                    }
                }
            } else if server_check_running {
                ui.label(
                    RichText::new(crate::i18n::tr("settings.server.checking_configuration_compatibility_local_ports_direct"))
                        .size(12.5)
                        .color(palette.text_secondary),
                );
            }
        });
    }
    action
}

/// "New local onion service" dialog state.
#[derive(Clone, Default)]
struct HsNewDlg {
    name: String,
    virt: String,
    target: String,
    /// Create one authorized client (key pair made here).
    auth: bool,
    error: String,
    /// After creating with authorization: (service, client private key), shown once.
    made: Option<(String, Zeroizing<String>)>,
}

#[derive(Clone, Default)]
struct EphDlg {
    label: String,
    virt: String,
    target: String,
    auth: bool,
    error: String,
}

/// Temporary onion services: published through the control port without changing
/// torrc or restarting Tor; they end when Tor or this program stops.
#[allow(clippy::too_many_arguments)]
fn render_ephemeral_card(
    ui: &mut Ui,
    palette: &FluentPalette,
    t: &Texts,
    cfg: &AppConfig,
    list: &[tcp_core::ephemeral::EphemeralService],
    busy: bool,
    tor_running: bool,
    new_key: Option<(&str, &str)>,
) -> Option<SettingsAction> {
    use tcp_core::ephemeral::{EphemeralOwner, EphemeralPort, EphemeralSpec};
    let mut action = None;
    let dlg_id = Id::new("eph_new_dlg");
    // Same place and style as the button for local onion services above; the
    // explanation is in the "?" bubble next to it.
    ui.horizontal(|ui| {
        ui.add_enabled_ui(tor_running && !busy, |ui| {
            let lbl = if busy {
                crate::i18n::tr("eph.adding").to_string()
            } else {
                format!("➕ {}", crate::i18n::tr("eph.add"))
            };
            let r = fluent_flat_text_button_sized(ui, palette, Id::new("eph_add"), None, &lbl, 15.0);
            let r = if tor_running { r } else { r.on_disabled_hover_text(crate::i18n::tr("eph.need_tor")) };
            if r.clicked() {
                // A ready-to-use name, like "serviceN" for local services.
                let mut n = list.len() + 1;
                while list.iter().any(|e| e.label.eq_ignore_ascii_case(&format!("temp{n}"))) {
                    n += 1;
                }
                let label = format!("temp{n}");
                // A free local port, filled in: random, checked by binding it, and not
                // one the panel, an onion service or another temporary service uses.
                let mut avoid: Vec<u16> = vec![
                    cfg.network.socks_port,
                    cfg.network.http_tunnel_port,
                    cfg.network.control_port,
                    cfg.network.dns_port,
                    cfg.network.trans_port,
                    cfg.network.metrics_port.unwrap_or(0),
                    cfg.server.or_port,
                    cfg.server.transport_port,
                ];
                for h in &cfg.hidden_services.services {
                    for line in &h.ports {
                        avoid.extend(line.split(|c: char| !c.is_ascii_digit()).filter_map(|t| t.parse::<u16>().ok()));
                    }
                }
                avoid.extend(list.iter().flat_map(|e| e.ports.iter().map(|p| p.target)));
                let target = tcp_core::tools::pick_free_local_port(&avoid).map(|p| p.to_string()).unwrap_or_default();
                ui.ctx().data_mut(|d| {
                    d.insert_temp(dlg_id, Some(EphDlg { label, virt: "80".into(), target, auth: true, ..Default::default() }))
                });
            }
        });
        let (mark_rect, mark_resp) = ui.allocate_exact_size(egui::vec2(18.0, 18.0), egui::Sense::hover());
        crate::widgets::paint_help_mark(ui.painter(), mark_rect.center(), mark_resp.hovered());
        mark_resp.outer_tip(crate::i18n::tr("eph.intro"));
        if !tor_running {
            ui.label(RichText::new(crate::i18n::tr("eph.need_tor")).size(12.0).color(palette.text_secondary));
        }
    });
    ui.add_space(8.0);
    // One card per running service, laid out like the local services' headers.
    for svc in list {
        let owner = match svc.owner {
            EphemeralOwner::User => crate::i18n::tr("eph.owner_user"),
            EphemeralOwner::FileShare => crate::i18n::tr("eph.owner_share"),
        };
        fluent_card(ui, palette, |ui| {
            crate::widgets::trailing_row(
                ui,
                |ui| {
                    if fluent_flat_text_button(ui, palette, Id::new(("eph_stop", &svc.service_id)), Some("■"), crate::i18n::tr("eph.stop")).clicked() {
                        action = Some(SettingsAction::EphemeralStop(svc.service_id.clone()));
                    }
                },
                |ui| {
                    ui.add(egui::Label::new(RichText::new(&svc.label).size(16.0).strong().color(palette.text_primary)).truncate());
                    if fluent_flat_text_button(
                        ui,
                        palette,
                        Id::new(("eph_copy", &svc.service_id)),
                        Some("📋"),
                        crate::i18n::tr("settings.hidden_services.copy_public_domain"),
                    )
                    .clicked()
                    {
                        ui.ctx().copy_text(svc.onion_address());
                    }
                },
            );
            ui.add_space(4.0);
            fluent_card_divider(ui, palette);
            ui.add_space(4.0);
            crate::reflow::wrapped(ui, |ui| {
                let access = RichText::new(crate::i18n::tr("hs.auth.k_access")).size(12.5).color(palette.text_secondary);
                let (txt, col) = if svc.client_auth > 0 {
                    (crate::trf!("eph.auth_n", n = svc.client_auth), palette.status_ok)
                } else {
                    (crate::i18n::tr("hs.auth.badge_open").to_string(), palette.status_warn)
                };
                crate::widgets::row_texts(ui, crate::widgets::RowSep::None, vec![access.into(), RichText::new(txt).size(12.5).strong().color(col).into()]);
                crate::widgets::row_texts(ui, crate::widgets::RowSep::None, vec![RichText::new(format!("· {owner}")).size(12.5).color(palette.text_secondary).into()]);
            });
            let ports: Vec<String> = svc.ports.iter().map(|p| format!("{} → 127.0.0.1:{}", p.virt, p.target)).collect();
            let line = format!("{}  ({})", svc.onion_address(), ports.join(", "));
            let (job, _) = crate::ident::fitted(ui, palette, &line, egui::FontId::monospace(11.5), palette.text_secondary, ui.available_width());
            ui.add(egui::Label::new(job).wrap());
        });
        ui.add_space(8.0);
    }
    // New service dialog.
    if let Some(mut st) = ui.ctx().data(|d| d.get_temp::<Option<EphDlg>>(dlg_id).flatten()) {
        let mut done: Option<bool> = None;
        fluent_content_dialog(
            ui.ctx(),
            palette,
            dlg_id.with("win"),
            crate::i18n::tr("eph.add"),
            460.0,
            |ui| {
                ui.label(RichText::new(crate::i18n::tr("eph.name")).size(13.5));
                ui.add_space(4.0);
                fluent_text_edit(ui, palette, &mut st.label, crate::i18n::tr("eph.name_hint"), false, ui.available_width());
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    let w = (ui.available_width() - 12.0) / 2.0;
                    ui.vertical(|ui| {
                        ui.set_width(w);
                        ui.label(RichText::new(crate::i18n::tr("eph.virt")).size(13.5));
                        fluent_text_edit(ui, palette, &mut st.virt, "80", false, w);
                    });
                    ui.add_space(12.0);
                    ui.vertical(|ui| {
                        ui.set_width(w);
                        ui.label(RichText::new(crate::i18n::tr("eph.target")).size(13.5));
                        fluent_text_edit(ui, palette, &mut st.target, "8080", false, w);
                    });
                });
                ui.label(RichText::new(crate::i18n::tr("eph.target_note")).size(11.5).color(palette.text_secondary));
                ui.add_space(8.0);
                fluent_setting_toggle_row(ui, palette, &mut st.auth, crate::i18n::tr("eph.auth"))
                    .help(crate::i18n::tr("eph.auth_tip"));
                if !st.error.is_empty() {
                    ui.label(RichText::new(format!("⚠ {}", st.error)).size(12.0).color(palette.status_warn));
                }
            },
            |ui| {
                done = win11_dialog_footer_buttons(ui, palette, dlg_id, crate::i18n::tr("eph.publish"), t.btn_cancel);
            },
        );
        match done {
            Some(true) => {
                let virt = st.virt.trim().parse::<u16>().ok().filter(|p| *p > 0);
                let target = st.target.trim().parse::<u16>().ok().filter(|p| *p > 0);
                match (virt, target) {
                    (Some(virt), Some(target)) => {
                        let (keys, priv_key) = if st.auth {
                            let kp = tcp_core::hs_auth::generate_client_keypair();
                            (vec![kp.public_b32], Some(kp.private_b32))
                        } else {
                            (Vec::new(), None)
                        };
                        let label = if st.label.trim().is_empty() { crate::i18n::tr("eph.default_name").to_string() } else { st.label.trim().chars().take(40).collect() };
                        let spec = EphemeralSpec {
                            owner: EphemeralOwner::User,
                            label,
                            ports: vec![EphemeralPort { virt, target }],
                            client_auth_v3: keys,
                            keep_key: false,
                            reuse_key: None,
                            max_streams: 0,
                        };
                        action = Some(SettingsAction::EphemeralStart(spec, priv_key));
                        ui.ctx().data_mut(|d| d.insert_temp::<Option<EphDlg>>(dlg_id, None));
                    }
                    _ => {
                        st.error = crate::i18n::tr("eph.bad_port").to_string();
                        ui.ctx().data_mut(|d| d.insert_temp(dlg_id, Some(st)));
                    }
                }
            }
            Some(false) => ui.ctx().data_mut(|d| d.insert_temp::<Option<EphDlg>>(dlg_id, None)),
            None => ui.ctx().data_mut(|d| d.insert_temp(dlg_id, Some(st))),
        }
    }
    // The client's private key, shown once after the service is up.
    if let Some((id, key)) = new_key {
        let mut close = false;
        fluent_content_dialog(
            ui.ctx(),
            palette,
            Id::new("eph_key_dlg"),
            crate::i18n::tr("eph.key_title"),
            520.0,
            |ui| {
                let addr = format!("{id}.onion");
                for (label, value, salt) in [
                    (crate::i18n::tr("eph.address"), addr.clone(), "a"),
                    (crate::i18n::tr("hs.auth.private_for_browser"), key.to_string(), "k"),
                    (crate::i18n::tr("hs.auth.full_line"), tcp_core::hs_auth::client_auth_line(&addr, key), "l"),
                ] {
                    crate::widgets::copy_field(ui, palette, Id::new(("eph_key_cp", salt)), label, &value);
                }
                ui.add(egui::Label::new(RichText::new(crate::i18n::tr("hs.auth.private_warning")).size(12.0).color(palette.status_warn)).wrap());
            },
            |ui| {
                ui.horizontal(|ui| {
                    let btn_w = 136.0;
                    ui.add_space(((ui.available_width() - btn_w) * 0.5).max(0.0));
                    if fluent_button(ui, palette, Id::new("eph_key_done"), crate::i18n::tr("settings.list.done"), btn_w).clicked() {
                        close = true;
                    }
                });
            },
        );
        if close {
            action = Some(SettingsAction::EphemeralKeyShown);
        }
    }
    action
}

#[derive(Clone, Default)]
struct HsAuthDlg {
    /// 0 = list, 1 = new key pair, 2 = add a client's public key.
    mode: u8,
    name: String,
    key: String,
    error: String,
    /// Key pair just made: (client name, private key) shown once.
    made: Option<(String, Zeroizing<String>)>,
    changed: bool,
}

/// "Client authorization" row of one onion service, with its manager dialog.
fn hs_client_auth_row(
    ui: &mut Ui,
    palette: &FluentPalette,
    t: &Texts,
    idx: usize,
    hs: &mut HiddenServiceEntry,
    onion_addr: Option<&str>,
    hs_dir: &Path,
) -> Option<SettingsAction> {
    let mut action = None;
    let id = Id::new(("hs_client_auth", idx));
    let foreign = tcp_core::hs_auth::foreign_auth_files(hs_dir);
    let n = hs.authorized_clients.len();
    let summary = if n + foreign == 0 {
        crate::i18n::tr("hs.auth.summary_off").to_string()
    } else if foreign > 0 {
        crate::trf!("hs.auth.summary_on_foreign", n = n, f = foreign)
    } else {
        crate::trf!("hs.auth.summary_on", n = n)
    };
    if fluent_setting_edit_row(
        ui,
        palette,
        id.with("btn"),
        crate::i18n::tr("hs.auth.title"),
        &summary,
        crate::i18n::tr("settings.list.manage"),
    ) {
        ui.ctx().data_mut(|d| d.insert_temp(id, Some(HsAuthDlg::default())));
    }
    let mut st = ui.ctx().data(|d| d.get_temp::<Option<HsAuthDlg>>(id).flatten())?;
    let mut close = false;
    let title = crate::trf!("settings.list.manage_title", title = crate::i18n::tr("hs.auth.title"));
    let mut remove: Option<usize> = None;
    fluent_content_dialog(
        ui.ctx(),
        palette,
        id.with("dlg"),
        &title,
        640.0,
        |ui| {
            ui.add(egui::Label::new(RichText::new(crate::i18n::tr("hs.auth.intro")).size(12.5).color(palette.text_secondary)).wrap());
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if fluent_flat_text_button(ui, palette, id.with("gen"), Some("+"), crate::i18n::tr("hs.auth.generate")).clicked() {
                    st.mode = 1;
                    st.name.clear();
                    st.error.clear();
                    st.made = None;
                }
                ui.add_space(6.0);
                if fluent_flat_text_button(ui, palette, id.with("add"), Some("+"), crate::i18n::tr("hs.auth.add_public")).clicked() {
                    st.mode = 2;
                    st.name.clear();
                    st.key.clear();
                    st.error.clear();
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new(crate::trf!("settings.win11_hosts_style_list_row_core.entries_2", a0 = hs.authorized_clients.len()))
                            .size(12.0)
                            .color(palette.text_secondary),
                    );
                });
            });
            ui.add_space(8.0);
            fluent_card_divider(ui, palette);
            ui.add_space(4.0);
            egui::ScrollArea::vertical()
                .id_salt(id.with("scroll"))
                .min_scrolled_height(200.0)
                .max_height(320.0)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    if hs.authorized_clients.is_empty() {
                        ui.add_space(24.0);
                        ui.centered_and_justified(|ui| {
                            ui.label(RichText::new(crate::i18n::tr("hs.auth.none")).size(13.0).color(palette.text_secondary));
                        });
                    }
                    for (i, c) in hs.authorized_clients.iter().enumerate() {
                        let row_id = id.with(("row", i));
                        let was_hov = ui.ctx().data(|d| d.get_temp::<bool>(row_id).unwrap_or(false));
                        let resp = egui::Frame::NONE
                            .fill(if was_hov { palette.bg_control_hover } else { egui::Color32::TRANSPARENT })
                            .corner_radius(egui::CornerRadius::same(6))
                            .inner_margin(egui::Margin::symmetric(8, 5))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                crate::widgets::trailing_row(
                                    ui,
                                    |ui| {
                                        if fluent_flat_text_button(ui, palette, id.with(("del", i)), None, "🗑")
                                            .on_hover_text(crate::i18n::tr("hs.auth.remove_tip"))
                                            .clicked()
                                        {
                                            remove = Some(i);
                                        }
                                    },
                                    |ui| {
                                        let name_w = 140.0_f32.min(ui.available_width() * 0.35);
                                        ui.add_sized(
                                            [name_w, 20.0],
                                            egui::Label::new(RichText::new(&c.name).strong().size(13.0)).truncate(),
                                        );
                                        ui.add_space(8.0);
                                        let key = format!("descriptor:x25519:{}", c.public_key);
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(&key).monospace().size(11.5).color(palette.text_secondary),
                                            )
                                            .truncate(),
                                        );
                                    },
                                );
                            })
                            .response;
                        ui.ctx().data_mut(|d| d.insert_temp(row_id, resp.hovered()));
                    }
                });
            if st.changed {
                ui.add_space(6.0);
                ui.label(RichText::new(crate::i18n::tr("hs.auth.apply_note")).size(12.0).color(palette.status_warn));
            }
        },
        |ui| {
            ui.horizontal(|ui| {
                let btn_w = 136.0;
                ui.add_space(((ui.available_width() - btn_w) * 0.5).max(0.0));
                if fluent_button(ui, palette, id.with("done"), crate::i18n::tr("settings.list.done"), btn_w).clicked() {
                    close = true;
                }
            });
        },
    );
    if let Some(i) = remove {
        hs.authorized_clients.remove(i);
        st.changed = true;
    }
    // Sub-dialog: new key pair, or a client's own public key.
    if st.mode != 0 {
        let mut sub_close = false;
        let mut submit = false;
        let sub_title = if st.mode == 1 { crate::i18n::tr("hs.auth.generate") } else { crate::i18n::tr("hs.auth.add_public") };
        fluent_top_dialog(
            ui.ctx(),
            palette,
            id.with("sub"),
            sub_title,
            520.0,
            |ui| {
                if let Some((name, priv_key)) = st.made.clone() {
                    // Shown once: the panel keeps only the public key.
                    ui.label(RichText::new(crate::trf!("hs.auth.made_for", name = name)).size(13.5).strong());
                    ui.add_space(10.0);
                    let copy_row = |ui: &mut Ui, label: &str, value: &str, salt: &str| {
                        crate::widgets::copy_field(ui, palette, id.with(salt), label, value);
                    };
                    copy_row(ui, crate::i18n::tr("hs.auth.private_for_browser"), priv_key.as_str(), "cp_priv");
                    match onion_addr {
                        Some(addr) => {
                            let line = tcp_core::hs_auth::client_auth_line(addr, &priv_key);
                            copy_row(ui, crate::i18n::tr("hs.auth.full_line"), &line, "cp_line");
                        }
                        None => {
                            ui.label(RichText::new(crate::i18n::tr("hs.auth.no_address_yet")).size(12.0).color(palette.text_secondary));
                        }
                    }
                    ui.add(
                        egui::Label::new(RichText::new(crate::i18n::tr("hs.auth.private_warning")).size(12.0).color(palette.status_warn))
                            .wrap(),
                    );
                } else {
                    ui.add_space(6.0);
                    ui.label(RichText::new(crate::i18n::tr("hs.auth.name")).size(13.5));
                    ui.add_space(6.0);
                    fluent_text_edit(ui, palette, &mut st.name, "alice", false, ui.available_width());
                    ui.add_space(6.0);
                    ui.add(
                        egui::Label::new(RichText::new(crate::i18n::tr("hs.auth.name_rule")).size(11.5).color(palette.text_secondary))
                            .wrap(),
                    );
                    if st.mode == 2 {
                        ui.add_space(14.0);
                        ui.label(RichText::new(crate::i18n::tr("hs.auth.public_key")).size(13.5));
                        ui.add_space(6.0);
                        fluent_text_edit(ui, palette, &mut st.key, "descriptor:x25519:…", false, ui.available_width());
                    } else {
                        ui.add_space(12.0);
                        ui.add(
                            egui::Label::new(RichText::new(crate::i18n::tr("hs.auth.generate_desc")).size(12.0).color(palette.text_secondary))
                                .wrap(),
                        );
                    }
                    if !st.error.is_empty() {
                        ui.add_space(10.0);
                        ui.add(
                            egui::Label::new(RichText::new(format!("⚠ {}", st.error)).size(12.0).color(palette.status_warn))
                                .wrap(),
                        );
                    }
                    ui.add_space(8.0);
                }
            },
            |ui| {
                ui.horizontal(|ui| {
                    let btn_w = 136.0;
                    let gap = 12.0;
                    if st.made.is_some() {
                        ui.add_space(((ui.available_width() - btn_w) * 0.5).max(0.0));
                        if fluent_button(ui, palette, id.with("sub_done"), crate::i18n::tr("settings.list.done"), btn_w).clicked() {
                            sub_close = true;
                        }
                        return;
                    }
                    ui.add_space(((ui.available_width() - (btn_w * 2.0 + gap)) * 0.5).max(0.0));
                    let ok_lbl = if st.mode == 1 { crate::i18n::tr("hs.auth.do_generate") } else { crate::i18n::tr("settings.win11_hosts_style_list_row_core.add") };
                    if fluent_button(ui, palette, id.with("sub_ok"), ok_lbl, btn_w).clicked() {
                        submit = true;
                    }
                    ui.add_space(gap);
                    if fluent_button(ui, palette, id.with("sub_cancel"), t.btn_cancel, btn_w).clicked() {
                        sub_close = true;
                    }
                });
            },
        );
        if submit {
            let name = st.name.trim().to_string();
            if !tcp_core::hs_auth::valid_client_name(&name) {
                st.error = crate::i18n::tr("hs.auth.bad_name").to_string();
            } else if hs.authorized_clients.iter().any(|c| c.name.eq_ignore_ascii_case(&name)) {
                st.error = crate::i18n::tr("hs.auth.dup_name").to_string();
            } else if st.mode == 1 {
                let kp = tcp_core::hs_auth::generate_client_keypair();
                hs.authorized_clients.push(tcp_core::config::HsAuthorizedClient { name: name.clone(), public_key: kp.public_b32 });
                st.made = Some((name, kp.private_b32));
                st.changed = true;
                st.error.clear();
            } else {
                match tcp_core::hs_auth::parse_public_key(&st.key) {
                    Some(key) => {
                        hs.authorized_clients.push(tcp_core::config::HsAuthorizedClient { name, public_key: key });
                        st.changed = true;
                        sub_close = true;
                    }
                    None => st.error = crate::i18n::tr("hs.auth.bad_key").to_string(),
                }
            }
        }
        if sub_close {
            st.mode = 0;
            st.made = None;
            st.name.clear();
            st.key.clear();
            st.error.clear();
        }
    }
    if close {
        if st.changed {
            action = Some(SettingsAction::SaveAndApplyConfig);
        }
        ui.ctx().data_mut(|d| d.insert_temp::<Option<HsAuthDlg>>(id, None));
    } else {
        ui.ctx().data_mut(|d| d.insert_temp(id, Some(st)));
    }
    action
}

#[allow(clippy::too_many_arguments)]
fn render_hidden_services(
    ui: &mut Ui,
    palette: &FluentPalette,
    t: &Texts,
    cfg: &mut AppConfig,
    tor_data_dir: &Path,
    circuits: &HashMap<String, CircuitInfo>,
    hs_desc_logs: &[HsDescLogEntry],
    hs_prom_metrics: Option<&HsPrometheusMetrics>,
    hs_prom_error: Option<&str>,
) -> Option<SettingsAction> {
    let mut action = None;
    ui.heading(RichText::new(t.title_hs).size(22.0).strong());
    ui.add_space(8.0);
    fluent_card(ui, palette, |ui| {
        ui.add(
            egui::Label::new(RichText::new(t.hs_intro).color(palette.text_secondary).size(12.5)).wrap(),
        );
    });
    ui.add_space(8.0);

    let new_dlg_id = Id::new("hs_new_dlg");
    if fluent_flat_text_button_sized(
        ui,
        palette,
        Id::new("hs_add_btn"),
        None,
        t.btn_add_hs,
        15.0,
    )
    .clicked()
    {
        let mut idx = cfg.hidden_services.services.len() + 1;
        while cfg.hidden_services.services.iter().any(|s| s.name == format!("service{idx}")) {
            idx += 1;
        }
        let st = HsNewDlg { name: format!("service{idx}"), virt: "80".into(), target: "8080".into(), auth: true, ..Default::default() };
        ui.ctx().data_mut(|d| d.insert_temp(new_dlg_id, Some(st)));
    }
    ui.add_space(8.0);
    if let Some(mut st) = ui.ctx().data(|d| d.get_temp::<Option<HsNewDlg>>(new_dlg_id).flatten()) {
        let mut done: Option<bool> = None;
        fluent_content_dialog(
            ui.ctx(),
            palette,
            new_dlg_id.with("win"),
            crate::i18n::tr("hs.new.title"),
            460.0,
            |ui| {
                if let Some((svc, key)) = &st.made {
                    ui.add(
                        egui::Label::new(RichText::new(crate::trf!("hs.new.made", name = svc)).size(12.5).color(palette.text_secondary)).wrap(),
                    );
                    ui.add_space(8.0);
                    crate::widgets::copy_field(ui, palette, Id::new("hs_new_key_cp"), crate::i18n::tr("hs.auth.private_for_browser"), key);
                    ui.add(egui::Label::new(RichText::new(crate::i18n::tr("hs.new.made_note")).size(12.0).color(palette.text_secondary)).wrap());
                    ui.add_space(4.0);
                    ui.add(egui::Label::new(RichText::new(crate::i18n::tr("hs.auth.private_warning")).size(12.0).color(palette.status_warn)).wrap());
                    return;
                }
                ui.label(RichText::new(crate::i18n::tr("hs.new.name")).size(13.5));
                ui.add_space(4.0);
                fluent_text_edit(ui, palette, &mut st.name, "service1", false, ui.available_width());
                ui.add_space(6.0);
                ui.add(egui::Label::new(RichText::new(crate::i18n::tr("hs.new.name_note")).size(11.5).color(palette.text_secondary)).wrap());
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    let w = (ui.available_width() - 12.0) / 2.0;
                    ui.vertical(|ui| {
                        ui.set_width(w);
                        ui.label(RichText::new(crate::i18n::tr("eph.virt")).size(13.5));
                        fluent_text_edit(ui, palette, &mut st.virt, "80", false, w);
                    });
                    ui.add_space(12.0);
                    ui.vertical(|ui| {
                        ui.set_width(w);
                        ui.label(RichText::new(crate::i18n::tr("eph.target")).size(13.5));
                        fluent_text_edit(ui, palette, &mut st.target, "8080", false, w);
                    });
                });
                ui.add_space(6.0);
                ui.add(egui::Label::new(RichText::new(crate::i18n::tr("eph.target_note")).size(11.5).color(palette.text_secondary)).wrap());
                ui.add_space(10.0);
                fluent_setting_toggle_row(ui, palette, &mut st.auth, crate::i18n::tr("eph.auth"))
                    .help(crate::i18n::tr("hs.new.auth_tip"));
                ui.add_space(6.0);
                ui.add(egui::Label::new(RichText::new(crate::i18n::tr("hs.new.more_note")).size(11.5).color(palette.text_secondary)).wrap());
                if !st.error.is_empty() {
                    ui.label(RichText::new(format!("⚠ {}", st.error)).size(12.0).color(palette.status_warn));
                }
            },
            |ui| {
                if st.made.is_some() {
                    ui.horizontal(|ui| {
                        let btn_w = 136.0;
                        ui.add_space(((ui.available_width() - btn_w) * 0.5).max(0.0));
                        if fluent_button(ui, palette, new_dlg_id.with("done"), crate::i18n::tr("settings.list.done"), btn_w).clicked() {
                            done = Some(false);
                        }
                    });
                } else {
                    done = win11_dialog_footer_buttons(ui, palette, new_dlg_id, crate::i18n::tr("hs.new.create"), t.btn_cancel);
                }
            },
        );
        match done {
            Some(true) => {
                let name = st.name.trim().to_string();
                let virt = st.virt.trim().parse::<u16>().ok().filter(|p| *p > 0);
                let target = st.target.trim().parse::<u16>().ok().filter(|p| *p > 0);
                let name_ok = !name.is_empty()
                    && name.len() <= 40
                    && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
                let err = if !name_ok {
                    Some(crate::i18n::tr("hs.new.bad_name"))
                } else if cfg.hidden_services.services.iter().any(|s| s.name.eq_ignore_ascii_case(&name)) {
                    Some(crate::i18n::tr("hs.new.name_taken"))
                } else if virt.is_none() || target.is_none() {
                    Some(crate::i18n::tr("eph.bad_port"))
                } else {
                    None
                };
                match (err, virt, target) {
                    (None, Some(virt), Some(target)) => {
                        let mut entry = HiddenServiceEntry {
                            name: name.clone(),
                            ports: vec![format!("{virt} 127.0.0.1:{target}")],
                            ..Default::default()
                        };
                        if st.auth {
                            // One client to start with; more can be added under its settings.
                            let kp = tcp_core::hs_auth::generate_client_keypair();
                            entry.authorized_clients.push(tcp_core::config::HsAuthorizedClient {
                                name: "client1".into(),
                                public_key: kp.public_b32,
                            });
                            st.made = Some((name, kp.private_b32));
                            st.error.clear();
                            ui.ctx().data_mut(|d| d.insert_temp(new_dlg_id, Some(st)));
                        } else {
                            ui.ctx().data_mut(|d| d.insert_temp::<Option<HsNewDlg>>(new_dlg_id, None));
                        }
                        cfg.hidden_services.services.push(entry);
                    }
                    (e, _, _) => {
                        st.error = e.unwrap_or_default().to_string();
                        ui.ctx().data_mut(|d| d.insert_temp(new_dlg_id, Some(st)));
                    }
                }
            }
            Some(false) => ui.ctx().data_mut(|d| d.insert_temp::<Option<HsNewDlg>>(new_dlg_id, None)),
            None => ui.ctx().data_mut(|d| d.insert_temp(new_dlg_id, Some(st))),
        }
    }

    // Aggregate global Tor Hidden Service circuit counts and bandwidth from ControlPort circuits
    let mut hs_intro_circs = 0usize;
    let mut hs_rend_circs = 0usize;
    let mut hs_hsdir_circs = 0usize;
    let mut hs_rx_bytes = 0u64;
    let mut hs_tx_bytes = 0u64;
    for c in circuits.values() {
        let pu = c.purpose.to_ascii_uppercase();
        if pu.starts_with("HS_SERVICE_") || pu.contains("HS_VANGUARDS") {
            if pu.contains("INTRO") {
                hs_intro_circs += 1;
            } else if pu.contains("REND") {
                hs_rend_circs += 1;
            } else if pu.contains("HSDIR") {
                hs_hsdir_circs += 1;
            }
            hs_rx_bytes = hs_rx_bytes.saturating_add(c.circ_bw_read.max(c.bytes_read));
            hs_tx_bytes = hs_tx_bytes.saturating_add(c.circ_bw_written.max(c.bytes_written));
        }
    }

    let format_bytes_short = |bytes: u64| -> String {
        const KB: f64 = 1024.0;
        const MB: f64 = KB * 1024.0;
        let b = bytes as f64;
        if b >= MB {
            format!("{:.2} MB", b / MB)
        } else if b >= KB {
            format!("{:.1} KB", b / KB)
        } else {
            format!("{bytes} B")
        }
    };

    let mut remove_idx = None;
    for (idx, hs) in cfg.hidden_services.services.iter_mut().enumerate() {
        let hs_dir = if !hs.dir.trim().is_empty() {
            std::path::PathBuf::from(&hs.dir)
        } else {
            let primary = tor_data_dir.join("hidden_services").join(&hs.name);
            if primary.exists() {
                primary
            } else {
                tor_data_dir.join(format!("hs_{}", hs.name))
            }
        };
        let hostname_path = hs_dir.join("hostname");
        let onion_addr = std::fs::read_to_string(&hostname_path)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let onion_key = onion_addr
            .as_deref()
            .map(|a| a.trim_end_matches(".onion").to_ascii_lowercase());

        let exp_id = Id::new(("hs_settings_expanded", idx));
        let mut expanded = crate::widgets::fold_get(ui.ctx(), &crate::widgets::fold_key(exp_id), false);
        let hov_id = Id::new(("hs_hdr_hov", idx));
        let was_hdr_hov = ui.ctx().data(|d| d.get_temp::<bool>(hov_id).unwrap_or(false));
        let hdr_hov_t = crate::motion::animate_bool_ease_in_out(
            ui.ctx(),
            Id::new(("hs_hdr_h", idx)),
            was_hdr_hov,
        );
        let exp_t = crate::motion::spring_bool(
            ui.ctx(),
            Id::new(("hs_exp_anim", idx)),
            expanded,
        );

        fluent_card(ui, palette, |ui| {
            let bg_slot = ui.painter().add(egui::Shape::Noop);
            let hdr_rect_id = Id::new(("hs_hdr_rect", idx));
            let prev_hdr_rect = ui
                .ctx()
                .data(|d| d.get_temp::<egui::Rect>(hdr_rect_id))
                .unwrap_or_else(|| {
                    egui::Rect::from_min_size(ui.cursor().min, egui::vec2(ui.available_width(), 32.0))
                });
            // Register header click BEFORE child buttons so buttons sit on top in egui hit-testing.
            let hdr_click = ui.interact(
                prev_hdr_rect,
                Id::new(("hs_hdr_click", idx)),
                egui::Sense::click(),
            );
            crate::widgets::suppress_press_feedback(ui.ctx(), hdr_click.id);
            let hdr_scope = ui.scope(|ui| {
                let mut hdr_btn_clicked = false;
                let mut hdr_btn_hovered = false;

                ui.horizontal(|ui| {
                    let allow_hover = !crate::widgets::hover_blocked_by_popup(ui);
                    let tog_resp = fluent_toggle(ui, palette, &mut hs.enabled, "");
                    if tog_resp.hovered() || (allow_hover && ui.rect_contains_pointer(tog_resp.rect)) {
                        hdr_btn_hovered = true;
                    }
                    if tog_resp.clicked() {
                        hdr_btn_clicked = true;
                    }
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(&hs.name)
                        .size(16.0)
                        .strong()
                        .color(palette.text_primary),
                    );
                    if let Some(ref addr) = onion_addr {
                        let copy_btn = fluent_flat_text_button(
                            ui,
                            palette,
                            Id::new(("hs_copy_onion", idx)),
                            Some("📋"),
                            crate::i18n::tr("settings.hidden_services.copy_public_domain"),
                        );
                        if copy_btn.hovered() || (allow_hover && ui.rect_contains_pointer(copy_btn.rect)) {
                            hdr_btn_hovered = true;
                        }
                        if copy_btn.clicked() {
                            ui.ctx().copy_text(addr.clone());
                            hdr_btn_clicked = true;
                        }
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let (chev_rect, _) =
                            ui.allocate_exact_size(egui::vec2(18.0, 22.0), egui::Sense::hover());
                        if ui.is_rect_visible(chev_rect) {
                            crate::motion::paint_morph_chevron(
                                ui.painter(),
                                chev_rect.center(),
                                4.0,
                                2.0,
                                exp_t,
                                palette.text_secondary,
                            );
                        }
                        ui.label(
                            RichText::new(crate::i18n::tr("settings.hidden_services.settings"))
                                .size(12.0)
                                .color(palette.text_secondary),
                        );
                        ui.add_space(4.0);
                        let del_btn = fluent_right_flat_button(
                            ui,
                            palette,
                            Id::new(("hs_del_btn", idx)),
                            crate::i18n::tr("settings.win11_hosts_style_list_row_core.delete"),
                        );
                        if del_btn.hovered() || (allow_hover && ui.rect_contains_pointer(del_btn.rect)) {
                            hdr_btn_hovered = true;
                        }
                        if del_btn.clicked() {
                            remove_idx = Some(idx);
                            hdr_btn_clicked = true;
                        }
                    });
                });
                (hdr_btn_clicked, hdr_btn_hovered)
            });

            let (hdr_btn_clicked, hdr_btn_hovered) = hdr_scope.inner;
            let hdr_rect = hdr_scope.response.rect;
            ui.ctx().data_mut(|d| d.insert_temp(hdr_rect_id, hdr_rect));
            let div_y = hdr_rect.bottom() + 10.0;
            let full_hdr_rect = egui::Rect::from_min_max(
                egui::pos2(hdr_rect.left() - 14.0, hdr_rect.top() - 14.0),
                egui::pos2(hdr_rect.right() + 14.0, div_y),
            );
            let hovered_now = hdr_click.hovered() && !hdr_btn_hovered;
            let pressed_now = hdr_click.is_pointer_button_down_on() && !hdr_btn_hovered;
            ui.ctx().data_mut(|d| d.insert_temp(hov_id, hovered_now));
            if hdr_hov_t > 0.01 || pressed_now {
                let bg = if pressed_now {
                    if palette.dark {
                        Color32::from_black_alpha(46)
                    } else {
                        crate::theme_win11::rgba(255, 255, 255, 80)
                    }
                } else if palette.dark {
                    crate::theme_win11::rgba(255, 255, 255, (14.0 * hdr_hov_t) as u8)
                } else {
                    crate::theme_win11::rgba(0, 0, 0, (12.0 * hdr_hov_t) as u8)
                };
                let cr = egui::CornerRadius {
                    nw: 8,
                    ne: 8,
                    sw: 0,
                    se: 0,
                };
                ui.painter()
                    .set(bg_slot, egui::Shape::rect_filled(full_hdr_rect, cr, bg));
            }
            {
                let cut_col = if palette.dark {
                    Color32::from_rgb(20, 20, 20)
                } else {
                    Color32::from_rgb(228, 228, 228)
                };
                ui.painter().line_segment(
                    [
                        egui::pos2(full_hdr_rect.left(), div_y + 1.0),
                        egui::pos2(full_hdr_rect.right(), div_y + 1.0),
                    ],
                    egui::Stroke::new(2.0_f32, cut_col),
                );
            }
            if hovered_now {
                hdr_click
                    .clone()
                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                    .on_hover_text(if expanded {
                        crate::i18n::tr("settings.hidden_services.click_collapse_settings_sub_card")
                    } else {
                        crate::i18n::tr("settings.hidden_services.click_expand_settings_sub_card")
                    });
            }
            if !hdr_btn_clicked && hdr_click.clicked() {
                expanded = !expanded;
                crate::widgets::fold_set(ui.ctx(), &crate::widgets::fold_key(exp_id), expanded);
            }
            let body_t = crate::widgets::fold_anim_progress(ui.ctx(), exp_id, expanded);
            ui.add_space((12.0 - ui.spacing().item_spacing.y).max(2.0));

            crate::widgets::animated_fold_body(ui, exp_id, expanded, |ui| {
                ui.add_space(2.0);
                let sub_w = (ui.available_width() - 20.0).max(120.0);
                egui::Frame::NONE
                    .fill(egui::Color32::TRANSPARENT)
                    .inner_margin(egui::Margin {
                        left: 16,
                        right: 4,
                        top: 4,
                        bottom: 6,
                    })
                    .show(ui, |ui| {
                        ui.set_width(sub_w);
                        ui.set_max_width(sub_w);

                        // Integrated Service Name, Intro Points, Max Streams, Port Forwarding edit row
                        let hs_edit_open = Id::new(("hs_core_edit_open", idx));
                        let hs_edit_draft = Id::new(("hs_core_edit_draft", idx));
                        let ports_summary = if hs.ports.is_empty() {
                            crate::i18n::tr("settings.win11_text_setting_row_inner.not_set").to_string()
                        } else {
                            hs.ports.join(crate::i18n::tr("settings.hidden_services.text"))
                        };
                        let core_left_w = (ui.available_width() - 68.0).max(120.0);
                        ui.horizontal(|ui| {
                            ui.allocate_ui_with_layout(
                                egui::vec2(core_left_w, 0.0),
                                egui::Layout::top_down(egui::Align::Min),
                                |ui| {
                                    ui.set_max_width(core_left_w);
                                    crate::reflow::wrapped(ui, |ui| {
                                        crate::widgets::row_texts(ui, crate::widgets::RowSep::None, vec![RichText::new(crate::i18n::tr("settings.hidden_services.service_name")).color(palette.text_primary).into(), RichText::new(&hs.name).color(palette.text_secondary).into()]);
                                        ui.add_space(12.0);
                                        crate::widgets::row_texts(ui, crate::widgets::RowSep::None, vec![RichText::new(crate::i18n::tr("settings.hidden_services.introduction_points")).color(palette.text_primary).into(), RichText::new(hs.num_intro_points.to_string()).color(palette.text_secondary).into()]);
                                        ui.add_space(12.0);
                                        crate::widgets::row_texts(ui, crate::widgets::RowSep::None, vec![RichText::new(crate::i18n::tr("settings.hidden_services.max_streams")).color(palette.text_primary).into(), RichText::new(hs.max_streams.to_string()).color(palette.text_secondary).into()]);
                                    });
                                    ui.add_space(4.0);
                                    crate::reflow::wrapped(ui, |ui| {
                                        crate::widgets::row_texts(ui, crate::widgets::RowSep::None, vec![RichText::new(crate::i18n::tr("settings.hidden_services.port_forwarding")).color(palette.text_primary).into(), RichText::new(&ports_summary).color(palette.text_secondary).into()]);
                                    });
                                },
                            );
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if fluent_right_flat_button(
                                    ui,
                                    palette,
                                    Id::new(("hs_core_edit_btn", idx)),
                                    crate::i18n::tr("settings.win11_text_setting_row_inner.edit"),
                                )
                                .clicked()
                                {
                                    ui.ctx().data_mut(|d| {
                                        d.insert_temp(hs_edit_open, true);
                                        d.insert_temp(
                                            hs_edit_draft,
                                            [
                                                hs.name.clone(),
                                                hs.num_intro_points.to_string(),
                                                hs.max_streams.to_string(),
                                                hs.ports.join("\n"),
                                            ],
                                        );
                                    });
                                }
                            });
                        });
                        if ui.ctx().data(|d| d.get_temp::<bool>(hs_edit_open)).unwrap_or(false) {
                            let mut draft = ui.ctx().data(|d| {
                                d.get_temp::<[String; 4]>(hs_edit_draft).unwrap_or_else(|| {
                                    [
                                        hs.name.clone(),
                                        hs.num_intro_points.to_string(),
                                        hs.max_streams.to_string(),
                                        hs.ports.join("\n"),
                                    ]
                                })
                            });
                            let mut close = false;
                            let mut commit = false;
                            fluent_content_dialog(
                                ui.ctx(),
                                palette,
                                Id::new(("hs_core_edit_dlg", idx)),
                                crate::i18n::tr("settings.hidden_services.edit_hidden_service"),
                                500.0,
                                |ui| {
                                    ui.label(RichText::new(crate::i18n::tr("settings.hidden_services.service_name_2")).size(13.5).color(palette.text_primary));
                                    ui.add_space(4.0);
                                    fluent_text_edit(ui, palette, &mut draft[0], "service1", false, ui.available_width());
                                    ui.add_space(10.0);
                                    ui.label(RichText::new(crate::i18n::tr("settings.hidden_services.introduction_points_3_20")).size(13.5).color(palette.text_primary));
                                    ui.add_space(4.0);
                                    fluent_text_edit(ui, palette, &mut draft[1], "3", false, ui.available_width());
                                    ui.add_space(10.0);
                                    ui.label(RichText::new(crate::i18n::tr("settings.hidden_services.max_streams_0_unlimited")).size(13.5).color(palette.text_primary));
                                    ui.add_space(4.0);
                                    fluent_text_edit(ui, palette, &mut draft[2], "0", false, ui.available_width());
                                    ui.add_space(10.0);
                                    ui.label(RichText::new(crate::i18n::tr("settings.hidden_services.port_forwarding_hiddenserviceport")).size(13.5).color(palette.text_primary));
                                    ui.add_space(4.0);
                                    egui::Frame::NONE
                                        .fill(palette.bg_control)
                                        .corner_radius(egui::CornerRadius::same(5))
                                        .inner_margin(egui::Margin::same(8))
                                        .show(ui, |ui| {
                                            ui.add(
                                                egui::TextEdit::multiline(&mut draft[3])
                                                    .frame(false)
                                                    .desired_rows(4)
                                                    .desired_width(ui.available_width())
                                                    .hint_text("80 127.0.0.1:8080"),
                                            );
                                        });
                                },
                                |ui| {
                                    if let Some(res) = win11_dialog_footer_buttons(ui, palette, Id::new(("hs_core_dlg", idx)), t.btn_save, t.btn_cancel) {
                                        commit = res;
                                        close = true;
                                    }
                                },
                            );
                            ui.ctx().data_mut(|d| {
                                d.insert_temp(hs_edit_draft, draft.clone());
                                if close {
                                    d.insert_temp(hs_edit_open, false);
                                }
                            });
                            if commit {
                                if !draft[0].trim().is_empty() {
                                    hs.name = draft[0].trim().to_string();
                                }
                                if let Ok(v) = draft[1].trim().parse::<u8>() {
                                    hs.num_intro_points = v.clamp(3, 20);
                                }
                                if let Ok(v) = draft[2].trim().parse::<u32>() {
                                    hs.max_streams = v.min(10000);
                                }
                                hs.ports = draft[3]
                                    .lines()
                                    .map(|l| l.trim().to_string())
                                    .filter(|l| !l.is_empty())
                                    .collect();
                            }
                        }

                        // Hidden when the installed tor is too old for PoW defenses (the
                        // option would not be written to torrc anyway).
                        if crate::widgets::tor_supports(ui.ctx(), tcp_core::models::TorVersion::HIDDEN_SERVICE_POW) {
                        fluent_subcard_divider(ui, palette);
                        // PoW Defense Edit-Card row
                        let pow_open_id = Id::new(("hs_pow_edit_open", idx));
                        let pow_draft_id = Id::new(("hs_pow_edit_draft", idx));
                        let pow_rate_cur = hs.pow_queue_rate.unwrap_or(25);
                        let pow_burst_cur = hs.pow_queue_burst.unwrap_or(250);
                        let pow_left_w = (ui.available_width() - 116.0).max(120.0);
                        ui.horizontal(|ui| {
                            ui.allocate_ui_with_layout(
                                egui::vec2(pow_left_w, 0.0),
                                egui::Layout::top_down(egui::Align::Min),
                                |ui| {
                                    ui.set_max_width(pow_left_w);
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(crate::i18n::tr("settings.hidden_services.enable_tor_0_4_8_proof"))
                                                .size(13.5)
                                                .color(palette.text_primary),
                                        )
                                        .wrap(),
                                    );
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(format!("PoW QueueRate: {pow_rate_cur}  ·  PoW QueueBurst: {pow_burst_cur}"))
                                                .size(12.0)
                                                .color(palette.text_secondary),
                                        )
                                        .wrap(),
                                    );
                                },
                            );
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if fluent_right_flat_button(
                                    ui,
                                    palette,
                                    Id::new(("hs_pow_edit_btn", idx)),
                                    crate::i18n::tr("settings.win11_text_setting_row_inner.edit"),
                                )
                                .clicked()
                                {
                                    ui.ctx().data_mut(|d| {
                                        d.insert_temp(pow_open_id, true);
                                        d.insert_temp(
                                            pow_draft_id,
                                            [pow_rate_cur.to_string(), pow_burst_cur.to_string()],
                                        );
                                    });
                                }
                                ui.add_space(6.0);
                                fluent_toggle(ui, palette, &mut hs.pow_defenses_enabled, "");
                            });
                        });
                        if ui.ctx().data(|d| d.get_temp::<bool>(pow_open_id)).unwrap_or(false) {
                            let mut draft = ui.ctx().data(|d| {
                                d.get_temp::<[String; 2]>(pow_draft_id)
                                    .unwrap_or_else(|| [pow_rate_cur.to_string(), pow_burst_cur.to_string()])
                            });
                            let mut close = false;
                            let mut commit = false;
                            fluent_content_dialog(
                                ui.ctx(),
                                palette,
                                Id::new(("hs_pow_edit_dlg", idx)),
                                crate::i18n::tr("settings.hidden_services.edit_pow_defense_parameters"),
                                460.0,
                                |ui| {
                                    ui.label(RichText::new("PoW QueueRate (1-100000)").size(13.5).color(palette.text_primary));
                                    ui.add_space(4.0);
                                    fluent_text_edit(ui, palette, &mut draft[0], "25", false, ui.available_width());
                                    ui.add_space(10.0);
                                    ui.label(RichText::new("PoW QueueBurst (1-100000)").size(13.5).color(palette.text_primary));
                                    ui.add_space(4.0);
                                    fluent_text_edit(ui, palette, &mut draft[1], "250", false, ui.available_width());
                                },
                                |ui| {
                                    if let Some(res) = win11_dialog_footer_buttons(
                                        ui,
                                        palette,
                                        Id::new(("hs_pow_dlg", idx)),
                                        t.btn_save,
                                        t.btn_cancel,
                                    ) {
                                        commit = res;
                                        close = true;
                                    }
                                },
                            );
                            ui.ctx().data_mut(|d| {
                                d.insert_temp(pow_draft_id, draft.clone());
                                if close {
                                    d.insert_temp(pow_open_id, false);
                                }
                            });
                            if commit {
                                if let Ok(v) = draft[0].trim().parse::<u32>() {
                                    hs.pow_queue_rate = Some(v.clamp(1, 100_000));
                                }
                                if let Ok(v) = draft[1].trim().parse::<u32>() {
                                    hs.pow_queue_burst = Some(v.clamp(1, 100_000));
                                }
                                action = Some(SettingsAction::SaveConfig);
                            }
                        }

                        }
                        fluent_subcard_divider(ui, palette);

                        // Intro DoS Defense Edit-Card row
                        let idos_open_id = Id::new(("hs_idos_edit_open", idx));
                        let idos_draft_id = Id::new(("hs_idos_edit_draft", idx));
                        let idos_rate_cur = hs.intro_dos_rate_per_sec.unwrap_or(25);
                        let idos_burst_cur = hs.intro_dos_burst_per_sec.unwrap_or(200);
                        let idos_left_w = (ui.available_width() - 116.0).max(120.0);
                        ui.horizontal(|ui| {
                            ui.allocate_ui_with_layout(
                                egui::vec2(idos_left_w, 0.0),
                                egui::Layout::top_down(egui::Align::Min),
                                |ui| {
                                    ui.set_max_width(idos_left_w);
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(crate::i18n::tr("settings.hidden_services.enable_introduction_point_dos_defense_hiddenserviceenableintrodosdefense"))
                                                .size(13.5)
                                                .color(palette.text_primary),
                                        )
                                        .wrap(),
                                    );
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(crate::trf!("settings.hidden_services.rate_ratepersec_burst_burstpersec", idos_rate_cur = idos_rate_cur, idos_burst_cur = idos_burst_cur))
                                                .size(12.0)
                                                .color(palette.text_secondary),
                                        )
                                        .wrap(),
                                    );
                                },
                            );
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if fluent_right_flat_button(
                                    ui,
                                    palette,
                                    Id::new(("hs_idos_edit_btn", idx)),
                                    crate::i18n::tr("settings.win11_text_setting_row_inner.edit"),
                                )
                                .clicked()
                                {
                                    ui.ctx().data_mut(|d| {
                                        d.insert_temp(idos_open_id, true);
                                        d.insert_temp(
                                            idos_draft_id,
                                            [idos_rate_cur.to_string(), idos_burst_cur.to_string()],
                                        );
                                    });
                                }
                                ui.add_space(6.0);
                                fluent_toggle(ui, palette, &mut hs.enable_intro_dos_defense, "");
                            });
                        });
                        if ui.ctx().data(|d| d.get_temp::<bool>(idos_open_id)).unwrap_or(false) {
                            let mut draft = ui.ctx().data(|d| {
                                d.get_temp::<[String; 2]>(idos_draft_id)
                                    .unwrap_or_else(|| [idos_rate_cur.to_string(), idos_burst_cur.to_string()])
                            });
                            let mut close = false;
                            let mut commit = false;
                            fluent_content_dialog(
                                ui.ctx(),
                                palette,
                                Id::new(("hs_idos_edit_dlg", idx)),
                                crate::i18n::tr("settings.hidden_services.edit_intro_dos_defense_parameters"),
                                460.0,
                                |ui| {
                                    ui.label(RichText::new(crate::i18n::tr("settings.hidden_services.rate_ratepersec_1_10000")).size(13.5).color(palette.text_primary));
                                    ui.add_space(4.0);
                                    fluent_text_edit(ui, palette, &mut draft[0], "25", false, ui.available_width());
                                    ui.add_space(10.0);
                                    ui.label(RichText::new(crate::i18n::tr("settings.hidden_services.burst_burstpersec_1_50000")).size(13.5).color(palette.text_primary));
                                    ui.add_space(4.0);
                                    fluent_text_edit(ui, palette, &mut draft[1], "200", false, ui.available_width());
                                },
                                |ui| {
                                    if let Some(res) = win11_dialog_footer_buttons(
                                        ui,
                                        palette,
                                        Id::new(("hs_idos_dlg", idx)),
                                        t.btn_save,
                                        t.btn_cancel,
                                    ) {
                                        commit = res;
                                        close = true;
                                    }
                                },
                            );
                            ui.ctx().data_mut(|d| {
                                d.insert_temp(idos_draft_id, draft.clone());
                                if close {
                                    d.insert_temp(idos_open_id, false);
                                }
                            });
                            if commit {
                                if let Ok(v) = draft[0].trim().parse::<u32>() {
                                    hs.intro_dos_rate_per_sec = Some(v.clamp(1, 10_000));
                                }
                                if let Ok(v) = draft[1].trim().parse::<u32>() {
                                    hs.intro_dos_burst_per_sec = Some(v.clamp(1, 50_000));
                                }
                                action = Some(SettingsAction::SaveConfig);
                            }
                        }

                        fluent_subcard_divider(ui, palette);
                        fluent_setting_toggle_row(
                            ui,
                            palette,
                            &mut hs.allow_unknown_ports,
                            crate::i18n::tr("settings.hidden_services.allow_unknown_ports_hiddenserviceallowunknownports"),
                        );
                        fluent_setting_toggle_row(
                            ui,
                            palette,
                            &mut hs.max_streams_close_circuit,
                            crate::i18n::tr("settings.hidden_services.close_circuit_when_max_streams_exceeded"),
                        );
                        win11_text_setting_row(
                            ui,
                            palette,
                            t,
                            Id::new(("hs_export_cid", idx)),
                            crate::i18n::tr("settings.hidden_services.export_circuit_id_hiddenserviceexportcircuitid"),
                            &mut hs.export_circuit_id,
                            "haproxy",
                            false,
                        );
                        fluent_subcard_divider(ui, palette);
                        if let Some(a) = hs_client_auth_row(ui, palette, t, idx, hs, onion_addr.as_deref(), &hs_dir) {
                            action = Some(a);
                        }
                    });
            });

            // Bottom section (always visible): Tor HS metrics & Tor HS event logs
            if expanded || body_t > 0.01 {
                ui.add_space(4.0);
                fluent_card_divider(ui, palette);
                ui.add_space(6.0);
            }

            // Service metrics strip
            let ports_str = if hs.ports.is_empty() {
                crate::i18n::tr("settings.hidden_services.no_forwarded_ports").to_string()
            } else {
                hs.ports.join(", ")
            };
            let domain_summary = match &onion_addr {
                Some(addr) => format!("{addr} ({ports_str})"),
                None => crate::trf!("settings.hidden_services.not_generated_yet_created_after_tor", ports_str = ports_str),
            };

            let svc_desc_events: Vec<&HsDescLogEntry> = hs_desc_logs
                .iter()
                .filter(|e| onion_key.as_deref() == Some(e.address.as_str()))
                .collect();
            let desc_uploaded = svc_desc_events.iter().filter(|e| e.action == "UPLOADED").count();
            let desc_failed = svc_desc_events.iter().filter(|e| e.action == "FAILED").count();
            let latest_desc_txt = if let Some(last) = svc_desc_events.last() {
                if let Some(ref rsn) = last.reason {
                    format!("{} ({rsn}) @ {}", last.action, last.time)
                } else {
                    format!("{} @ {}", last.action, last.time)
                }
            } else {
                crate::i18n::tr("settings.hidden_services.no_hs_desc_events_yet").to_string()
            };

            // Who may connect: shown first and in a strong colour, so a service open to
            // anyone who knows the address is never mistaken for a restricted one.
            {
                let auth_dir = hs.resolved_dir(tor_data_dir);
                let n_auth = hs.authorized_clients.len() + tcp_core::hs_auth::foreign_auth_files(&auth_dir);
                let (txt, col) = if n_auth > 0 {
                    (crate::trf!("hs.auth.badge_restricted", n = n_auth), palette.status_ok)
                } else {
                    (crate::i18n::tr("hs.auth.badge_open_long").to_string(), palette.status_warn)
                };
                crate::reflow::wrapped(ui, |ui| {
                    crate::widgets::row_group(ui, Id::new("hs_access_badge"), |ui| {
                        ui.label(RichText::new(crate::i18n::tr("hs.auth.k_access")).strong().size(12.5).color(palette.text_primary));
                        egui::Frame::NONE
                            .fill(col.gamma_multiply(0.18))
                            .stroke(egui::Stroke::new(1.0_f32, col))
                            .corner_radius(egui::CornerRadius::same(10))
                            .inner_margin(egui::Margin::symmetric(8, 2))
                            .show(ui, |ui| {
                                ui.label(RichText::new(txt).strong().size(12.0).color(col));
                            });
                    });
                });
                ui.add_space(4.0);
            }
            crate::reflow::wrapped(ui, |ui| {
                let title_w = crate::widgets::text_width(ui, crate::i18n::tr("settings.hidden_services.public_address"), 12.5);
                let space = ui.max_rect().width() - title_w - ui.spacing().item_spacing.x - 4.0;
                let (domain_job, _) = crate::ident::fitted(ui, palette, &domain_summary, egui::FontId::proportional(12.0), palette.text_secondary, space);
                crate::widgets::row_texts(ui, crate::widgets::RowSep::None, vec![RichText::new(crate::i18n::tr("settings.hidden_services.public_address")).strong().size(12.5).color(palette.text_primary).into(), domain_job.into()]);
                crate::widgets::row_texts(ui, crate::widgets::RowSep::Line, vec![RichText::new(crate::i18n::tr("settings.hidden_services.descriptor_uploads_failures")).strong().size(12.5).color(palette.text_primary).into(), RichText::new(crate::trf!("settings.hidden_services.text_2", desc_uploaded = desc_uploaded, desc_failed = desc_failed, latest_desc_txt = latest_desc_txt))
                        .size(12.0)
                        .color(if desc_failed > 0 { palette.status_warn } else { palette.text_secondary }).into()]);
            });
            ui.add_space(4.0);
            crate::reflow::wrapped(ui, |ui| {
                ui.label(RichText::new(crate::i18n::tr("settings.hidden_services.tor_onion_service_circuits")).strong().size(12.5).color(palette.text_primary));
                ui.label(
                    RichText::new(crate::trf!("settings.hidden_services.intro_rendezvous_directory_uploads_total", hs_intro_circs = hs_intro_circs, hs_rend_circs = hs_rend_circs, hs_hsdir_circs = hs_hsdir_circs, a0 = format_bytes_short(hs_rx_bytes), a1 = format_bytes_short(hs_tx_bytes)))
                    .size(12.0)
                    .color(palette.text_secondary),
                );
            });
            ui.add_space(4.0);
            crate::reflow::wrapped(ui, |ui| {
                ui.label(RichText::new(crate::i18n::tr("settings.hidden_services.metricsport_statistics")).strong().size(12.5).color(palette.text_primary));
                if let Some(pm) = hs_prom_metrics {
                    let st = onion_key
                        .as_ref()
                        .and_then(|k| pm.by_onion.get(k))
                        .unwrap_or(&pm.total);
                    let effort_txt = st
                        .pow_suggested_effort
                        .map(|e| e.to_string())
                        .unwrap_or_else(|| "-".to_string());
                    ui.label(
                        RichText::new(crate::trf!("settings.hidden_services.intro_requests_rejected_rendezvous_errors_suggested", a0 = st.intro_requests, a1 = st.intro_rejected, a2 = st.rdv_requests, a3 = st.rdv_errors, effort_txt = effort_txt))
                        .size(12.0)
                        .color(palette.text_secondary),
                    );
                } else if cfg.network.metrics_port.is_none() {
                    ui.label(
                        RichText::new(crate::i18n::tr("settings.hidden_services.not_enabled_turn_metricsport_under_network"))
                            .size(12.0)
                            .color(palette.text_secondary),
                    );
                } else if let Some(err) = hs_prom_error {
                    ui.label(RichText::new(err).size(12.0).color(palette.status_warn));
                } else {
                    ui.label(
                        RichText::new(crate::i18n::tr("settings.hidden_services.waiting_tor_s_metricsport"))
                            .size(12.0)
                            .color(palette.text_secondary),
                    );
                }
            });

        });
        ui.add_space(8.0);
    }
    if let Some(i) = remove_idx {
        cfg.hidden_services.services.remove(i);
    }
    action
}

/// MetricsPort switch + edit dialog. Only onion-service statistics use it, so it lives
/// in the onion service advanced options.
pub(crate) fn metrics_port_row(ui: &mut Ui, palette: &FluentPalette, t: &Texts, cfg: &mut AppConfig) -> Option<SettingsAction> {
    let mut action = None;
    let mut has_metrics = cfg.network.metrics_port.is_some();
    let metrics_open_id = Id::new("net_metrics_edit_open");
    let metrics_draft_id = Id::new("net_metrics_edit_draft");
    let mp_cur = cfg.network.metrics_port.unwrap_or(9035);
    let mp_policy_cur = if cfg.network.metrics_port_policy.trim().is_empty() {
        crate::i18n::tr("settings.win11_text_setting_row_inner.not_set").to_string()
    } else {
        cfg.network.metrics_port_policy.trim().to_string()
    };
    let mp_left_w = (ui.available_width() - 116.0).max(120.0);
    ui.horizontal(|ui| {
        ui.allocate_ui_with_layout(
            egui::vec2(mp_left_w, 0.0),
            egui::Layout::top_down(egui::Align::Min),
            |ui| {
                ui.set_max_width(mp_left_w);
                crate::widgets::row_label_hint(
                    ui,
                    palette,
                    t.tog_metrics_port,
                    crate::i18n::tr("settings.network.metricsport_open_local_prometheus_format_statistics"),
                );
                ui.add(
                    egui::Label::new(
                        RichText::new(crate::trf!("settings.network.port_metricsport_policy", mp_cur = mp_cur, mp_policy_cur = mp_policy_cur))
                            .size(12.0)
                            .color(palette.text_secondary),
                    )
                    .wrap(),
                );
            },
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let edit_clicked = ui
                .add_enabled_ui(has_metrics, |ui| {
                    fluent_right_flat_button(
                        ui,
                        palette,
                        Id::new("net_metrics_edit_btn"),
                        crate::i18n::tr("settings.win11_text_setting_row_inner.edit"),
                    )
                })
                .inner
                .clicked();
            if edit_clicked {
                ui.ctx().data_mut(|d| {
                    d.insert_temp(metrics_open_id, true);
                    d.insert_temp(
                        metrics_draft_id,
                        [mp_cur.to_string(), cfg.network.metrics_port_policy.clone()],
                    );
                });
            }
            ui.add_space(6.0);
            if fluent_toggle(ui, palette, &mut has_metrics, "").changed() {
                cfg.network.metrics_port = if has_metrics { Some(mp_cur) } else { None };
                // Tor only opens / closes MetricsPort when it starts.
                action = Some(SettingsAction::SaveAndApplyConfig);
            }
        });
    });
    if ui.ctx().data(|d| d.get_temp::<bool>(metrics_open_id)).unwrap_or(false) {
        let mut draft = ui.ctx().data(|d| {
            d.get_temp::<[String; 2]>(metrics_draft_id)
                .unwrap_or_else(|| [mp_cur.to_string(), cfg.network.metrics_port_policy.clone()])
        });
        let mut close = false;
        let mut commit = false;
        fluent_content_dialog(
            ui.ctx(),
            palette,
            Id::new("net_metrics_edit_dlg"),
            crate::i18n::tr("settings.network.edit_metricsport_settings"),
            460.0,
            |ui| {
                ui.label(RichText::new(crate::i18n::tr("settings.network.port_1024_65535")).size(13.5).color(palette.text_primary));
                ui.add_space(4.0);
                fluent_text_edit(ui, palette, &mut draft[0], "9035", false, ui.available_width());
                ui.add_space(10.0);
                ui.label(
                    RichText::new(crate::i18n::tr("settings.network.metricsport_access_policy"))
                        .size(13.5)
                        .color(palette.text_primary),
                );
                ui.add_space(4.0);
                fluent_text_edit(ui, palette, &mut draft[1], "accept 127.0.0.1", false, ui.available_width());
            },
            |ui| {
                if let Some(res) = win11_dialog_footer_buttons(ui, palette, Id::new("net_mp_dlg"), t.btn_save, t.btn_cancel) {
                    commit = res;
                    close = true;
                }
            },
        );
        ui.ctx().data_mut(|d| {
            d.insert_temp(metrics_draft_id, draft.clone());
            if close {
                d.insert_temp(metrics_open_id, false);
            }
        });
        if commit {
            if let Ok(v) = draft[0].trim().parse::<u16>() {
                cfg.network.metrics_port = Some(v.clamp(1024, 65535));
            }
            cfg.network.metrics_port_policy = draft[1].trim().to_string();
            action = Some(SettingsAction::SaveAndApplyConfig);
        }
    }
    action
}

/// This relay's identity fingerprint from `<DataDirectory>\fingerprint`
/// ("Nickname FINGERPRINT"), re-read at most every 5 seconds.
fn local_relay_fingerprint(ctx: &egui::Context, tor_data_dir: &Path) -> Option<String> {
    let id = Id::new("local_relay_fingerprint_cache");
    let now = ctx.input(|i| i.time);
    if let Some((at, v)) = ctx.data(|d| d.get_temp::<(f64, Option<String>)>(id)) {
        if now - at < 5.0 {
            return v;
        }
    }
    let v = std::fs::read_to_string(tor_data_dir.join("fingerprint"))
        .ok()
        .and_then(|t| t.split_whitespace().nth(1).map(str::to_string))
        .filter(|fp| fp.len() == 40 && fp.chars().all(|c| c.is_ascii_hexdigit()));
    ctx.data_mut(|d| d.insert_temp(id, (now, v.clone())));
    v
}

/// Recommendation update settings: off / manual / auto, plus status and actions.
fn render_recommend_card(
    ui: &mut Ui,
    palette: &FluentPalette,
    t: &Texts,
    cfg: &mut AppConfig,
    action: &mut Option<SettingsAction>,
) {
    use tcp_core::config::{OnionooRoute, RecommendUpdateMode};
    fluent_card(ui, palette, |ui| {
        ui.label(
            RichText::new(crate::i18n::tr("settings.recommend_card.recommended_relays"))
                .size(16.5)
                .strong()
                .color(palette.text_primary),
        );
        ui.label(
            RichText::new(
                crate::i18n::tr("settings.recommend_card.picks_entry_middle_exit_relays_recommendation"),
            )
            .size(12.0)
            .color(palette.text_secondary),
        );
        ui.add_space(6.0);
        crate::reflow::wrapped(ui, |ui| {
            ui.spacing_mut().interact_size.y = 28.0;
            crate::widgets::row_group(ui, Id::new("recommend_mode_grp"), |ui| {
                row_label(ui, palette, crate::i18n::tr("settings.recommend_card.update"));
                let modes = [
                    (RecommendUpdateMode::Off, crate::i18n::tr("settings.recommend_card.off")),
                    (RecommendUpdateMode::Manual, crate::i18n::tr("settings.recommend_card.manual_only")),
                    (RecommendUpdateMode::Auto, crate::i18n::tr("settings.recommend_card.automatic")),
                ];
                if fluent_dropdown(ui, palette, Id::new("recommend_mode_dd"), &mut cfg.scanner.recommend_update, &modes, 170.0) {
                    *action = Some(SettingsAction::SaveConfig);
                }
            });
            if cfg.scanner.recommend_update == RecommendUpdateMode::Auto {
                crate::widgets::row_group(ui, Id::new("recommend_hours_grp"), |ui| {
                    row_label(ui, palette, crate::i18n::tr("settings.recommend_card.at_most_every"));
                    if ui
                        .add(
                            egui::DragValue::new(&mut cfg.scanner.recommend_update_interval_hours)
                                .range(1..=168)
                                .suffix(crate::i18n::tr("settings.recommend_card.h")),
                        )
                        .on_hover_text(crate::i18n::tr("settings.recommend_card.triggered_when_tor_gets_new_consensus"))
                        .changed()
                    {
                        *action = Some(SettingsAction::SaveConfig);
                    }
                });
            }
        });
        let r = &cfg.lists.recommend;
        let last = if r.last_update_unix == 0 {
            crate::i18n::tr("settings.recommend_card.not_updated_yet").to_string()
        } else {
            tcp_core::clock::format_local_unix(r.last_update_unix as i64, "%Y-%m-%d %H:%M").unwrap_or_default()
        };
        let onionoo = if !cfg.general.enable_onionoo_api {
            crate::i18n::tr("settings.recommend_card.onionoo_off_no_as_family_uptime")
        } else if cfg.general.onionoo_route == OnionooRoute::ViaTor {
            crate::i18n::tr("settings.recommend_card.onionoo_via_tor")
        } else {
            crate::i18n::tr("settings.recommend_card.onionoo_direct_reveals_your_real_ip")
        };
        ui.label(
            RichText::new(crate::trf!("settings.recommend_card.recommended_entries_entry_middle_exit_remembered", a0 = r.entry.len(), a1 = cfg.lists.entry_nodes.len(), a2 = r.middle.len(), a3 = cfg.lists.middle_nodes.len(), a4 = r.exit.len(), a5 = cfg.lists.exit_nodes.len(), a6 = r.dismissed.len(), last = last, onionoo = onionoo))
            .size(12.0)
            .color(palette.text_secondary),
        );
        ui.add_space(4.0);
        crate::reflow::wrapped(ui, |ui| {
            let enabled = cfg.scanner.recommend_update != RecommendUpdateMode::Off;
            if fluent_flat_text_button(
                ui,
                palette,
                Id::new("list_recompute_btn"),
                Some("🔄"),
                crate::i18n::tr("monitor.relays.recompute_now"),
            )
            .on_hover_text(crate::i18n::tr("monitor.relays.recompute_now_tip"))
            .clicked()
            {
                *action = Some(SettingsAction::RecomputeRecommendations);
            }
            crate::widgets::wrap_before_flat_button(ui, "⚡", t.btn_run_auto_select);
            ui.add_enabled_ui(enabled, |ui| {
                if fluent_flat_text_button(
                    ui,
                    palette,
                    Id::new("list_run_auto_select_btn"),
                    Some("⚡"),
                    t.btn_run_auto_select,
                )
                .on_hover_text(if enabled {
                    crate::i18n::tr("settings.recommend_card.recompute_now_replace_recommender_s_entries")
                } else {
                    crate::i18n::tr("settings.recommend_card.recommendation_updates_off")
                })
                .clicked()
                {
                    *action = Some(SettingsAction::UpdateRecommendations);
                }
            });
            let has_dismissed = !cfg.lists.recommend.dismissed.is_empty();
            crate::widgets::wrap_before_flat_button(ui, "↺", crate::i18n::tr("settings.recommend_card.reset_removed_recommendations"));
            ui.add_enabled_ui(has_dismissed, |ui| {
                if fluent_flat_text_button(
                    ui,
                    palette,
                    Id::new("list_reset_dismissed_btn"),
                    Some("↺"),
                    crate::i18n::tr("settings.recommend_card.reset_removed_recommendations"),
                )
                .on_hover_text(crate::i18n::tr("settings.recommend_card.forget_recommendations_you_removed_by_hand"))
                .clicked()
                {
                    *action = Some(SettingsAction::ResetDismissedRecommendations);
                }
            });
        });
    });
}

/// Source of the built-in fallback directories and their update.
fn render_fallback_update(ui: &mut Ui, palette: &FluentPalette, cfg: &mut AppConfig, fallback: &FallbackView, tor_running: bool) -> Option<SettingsAction> {
    let mut action = None;
    let mut src = crate::i18n::tr(if fallback.cache.is_newer() { "settings.lists.fb_source_online" } else { "settings.moat.source_snapshot" }).to_string();
    if fallback.cache.fetched_unix > 0 {
        let dt = fmt_unix_dt(i64::try_from(fallback.cache.fetched_unix).unwrap_or(0));
        src = format!("{src} · {}", crate::trf!("settings.lists.fb_last_checked", dt = dt));
    }
    crate::reflow::wrapped_controls(ui, |ui| {
        ui.add_space(crate::widgets::ROW_TEXT_INSET);
        crate::widgets::title_hint(ui, palette, crate::i18n::tr("settings.lists.fb_official_title"), 13.5, false, crate::i18n::tr("settings.lists.fb_official_hint"));
        ui.label(RichText::new(src).size(12.0).color(palette.text_secondary));
        let lbl = crate::i18n::tr(if fallback.busy { "settings.moat.updating" } else { "settings.lists.fb_update" });
        crate::widgets::wrap_before_flat_button(ui, "⟳", lbl);
        ui.add_enabled_ui(tor_running && !fallback.busy, |ui| {
            let r = fluent_flat_text_button(ui, palette, Id::new("fb_update_btn"), Some("⟳"), lbl);
            let r = if tor_running { r } else { r.on_disabled_hover_text(crate::i18n::tr("eph.need_tor")) };
            if r.clicked() {
                action = Some(SettingsAction::FallbackUpdate);
            }
        });
        if !fallback.status.is_empty() {
            let color = if fallback.status_ok { palette.status_ok } else { palette.status_warn };
            ui.label(RichText::new(&fallback.status).size(12.0).color(color));
        }
    });
    let label = crate::trf!("settings.lists.fb_auto_update", days = tcp_core::fallback_dirs::UPDATE_DAYS);
    if fluent_setting_toggle_row(ui, palette, &mut cfg.network.fallback_auto_update, &label).changed() {
        action = Some(SettingsAction::SaveConfig);
    }
    ui.add_space(4.0);
    action
}

#[allow(clippy::too_many_arguments)]
fn render_lists(
    ui: &mut Ui,
    palette: &FluentPalette,
    t: &Texts,
    cfg: &mut AppConfig,
    routers: &[RouterInfo],
    tor_data_dir: &Path,
    onion_draft: &mut OnionAuthDraft,
    fallback: &FallbackView,
    tor_running: bool,
) -> Option<SettingsAction> {
    let mut action = None;

    let guard_allowed = !cfg.network.use_bridges;
    // Without advanced mode the "Node selection" strategy writes these lists.
    let node_adv = crate::widgets::node_advanced(ui.ctx());
    if node_adv {
        render_recommend_card(ui, palette, t, cfg, &mut action);
        ui.add_space(8.0);
    }

    fluent_card(ui, palette, |ui| {
        let nl_hint = crate::i18n::tr("settings.lists.supports_fingerprints_ips_cidr_comma_separated");
        let nl_head = ui
            .horizontal(|ui| {
                let lbl = ui
                    .add(
                        egui::Label::new(
                            RichText::new(crate::i18n::tr("settings.lists.node_lists"))
                                .size(16.5)
                                .strong()
                                .color(palette.text_primary),
                        )
                        .sense(egui::Sense::click()),
                    )
                    .on_hover_text(nl_hint);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if fluent_flat_text_button(
                        ui,
                        palette,
                        Id::new("list_clear_all_btn"),
                        Some("🗑"),
                        crate::i18n::tr("settings.lists.clear_all"),
                    )
                    .on_hover_text(crate::i18n::tr("settings.lists.empty_entry_middle_exit_exclude_lists"))
                    .clicked()
                    {
                        cfg.lists.clear_role(tcp_core::config::NodeRole::Entry);
                        cfg.lists.clear_role(tcp_core::config::NodeRole::Middle);
                        cfg.lists.clear_role(tcp_core::config::NodeRole::Exit);
                        cfg.lists.exclude_nodes.clear();
                        // Empty lists are off.
                        cfg.lists.use_entry_nodes = false;
                        cfg.lists.use_middle_nodes = false;
                        cfg.lists.use_exit_nodes = false;
                        cfg.lists.use_exclude_nodes = false;
                        action = Some(SettingsAction::ListsChanged);
                    }
                });
                lbl
            })
            .inner;
        let nl_popup_id = Id::new("list_node_lists_hint_popup");
        if nl_head.secondary_clicked() {
            ui.memory_mut(|m| m.toggle_popup(nl_popup_id));
        }
        fluent_popup_below(
            ui,
            palette,
            nl_popup_id,
            &nl_head,
            240.0,
            |ui| {
                ui.set_min_width(240.0);
                ui.label(RichText::new(nl_hint).size(13.0).color(palette.text_secondary));
            },
        );

        ui.add_space(4.0);
        ui.label(
            RichText::new(
                crate::i18n::tr("settings.lists.these_four_lists_only_node_selection"),
            )
            .size(12.0)
            .color(palette.text_secondary),
        );
        if cfg.network.use_bridges {
            ui.add_space(4.0);
            ui.label(
                RichText::new(crate::i18n::tr("settings.lists.bridges_enabled_so_guard_list_entrynodes"))
                    .size(12.0)
                    .color(palette.text_secondary),
            );
        }

        ui.add_space(6.0);
        fluent_card_divider(ui, palette);
        ui.add_space(4.0);
        if !node_adv {
            ui.label(
                RichText::new(crate::i18n::tr("strategy.lists_managed_note"))
                    .size(12.0)
                    .color(palette.status_warn),
            );
            ui.add_space(4.0);
        }
        // Entry / middle / exit lists are edited by hand only in advanced selection mode;
        // otherwise the node selection strategy writes them and they are hidden here.
        if node_adv {
        ui.add_enabled_ui(guard_allowed, |ui| {
            if !guard_allowed {
                ui.multiply_opacity(0.45);
            }
            ui.scope(|ui| {
                win11_hosts_style_list_row(
                    ui,
                    palette,
                    t,
                    Id::new("list_entry"),
                    t.lbl_entry_nodes_list,
                    &mut cfg.lists.entry_nodes,
                    &mut cfg.lists.use_entry_nodes,
                    routers,
                    crate::i18n::tr("settings.lists.node_fingerprint_country_ip"),
                    crate::i18n::tr("settings.lists.fingerprint"),
                    crate::i18n::tr("settings.lists.enter_fingerprint_country_ip_cidr"),
                );
            })
            .response
            .help(crate::i18n::tr("settings.lists.entry_nodes_hint"));
        });
        {
            ui.scope(|ui| {
                win11_hosts_style_list_row(
                    ui,
                    palette,
                    t,
                    Id::new("list_middle"),
                    t.lbl_middle_nodes_list,
                    &mut cfg.lists.middle_nodes,
                    &mut cfg.lists.use_middle_nodes,
                    routers,
                    crate::i18n::tr("settings.lists.node_fingerprint_country_ip"),
                    crate::i18n::tr("settings.lists.fingerprint_2"),
                    crate::i18n::tr("settings.lists.enter_fingerprint_country_ip_cidr_2"),
                );
            })
            .response
            .help(crate::i18n::tr("settings.lists.middle_nodes_hint"));
            ui.scope(|ui| {
                win11_hosts_style_list_row(
                    ui,
                    palette,
                    t,
                    Id::new("list_exit"),
                    t.lbl_exit_nodes_list,
                    &mut cfg.lists.exit_nodes,
                    &mut cfg.lists.use_exit_nodes,
                    routers,
                    crate::i18n::tr("settings.lists.node_fingerprint_country_ip"),
                    crate::i18n::tr("settings.lists.fingerprint_3"),
                    crate::i18n::tr("settings.lists.enter_fingerprint_country_ip_cidr_3"),
                );
            })
            .response
            .help(crate::i18n::tr("settings.lists.exit_nodes_hint"));
        }
        }
        ui.scope(|ui| {
            win11_hosts_style_list_row(
                ui,
                palette,
                t,
                Id::new("list_exclude"),
                t.lbl_exclude_nodes_list,
                &mut cfg.lists.exclude_nodes,
                &mut cfg.lists.use_exclude_nodes,
                routers,
                crate::i18n::tr("settings.lists.excluded_fingerprint_country_ip"),
                crate::i18n::tr("settings.lists.fingerprint_4"),
                crate::i18n::tr("settings.lists.enter_entry_exclude_from_tor_circuits"),
            );
        })
        .response
        .help(crate::i18n::tr("settings.lists.exclude_nodes_hint"));
        ui.add_space(4.0);
        win11_hosts_style_list_row(
            ui,
            palette,
            t,
            Id::new("list_track_exits"),
            t.lbl_track_host_exits,
            &mut cfg.lists.track_host_exits,
            &mut cfg.lists.use_track_host_exits,
            routers,
            crate::i18n::tr("settings.lists.domain_host_cidr"),
            crate::i18n::tr("settings.lists.example_com_onion"),
            crate::i18n::tr("settings.lists.enter_domain_e_g_example_com"),
        );
        if cfg.lists.use_track_host_exits {
            crate::reflow::wrapped(ui, |ui| {
                crate::widgets::row_group(ui, Id::new("track_expire_grp"), |ui| {
                    row_label(ui, palette, t.lbl_expire_sec);
                    ui.add(egui::DragValue::new(&mut cfg.lists.track_host_exits_expire).range(0..=86400));
                });
            });
        }
        let fb_subtitle = crate::i18n::tr("settings.lists.use_fallback_directory_mirrors_fallbackdir_when");
        let mut use_fb = cfg.network.use_fallback_dirs;
        let builtin = fallback.cache.active();
        fluent_setting_expandable_toggle_row(
            ui,
            palette,
            Id::new("list_fallback_exp"),
            &mut use_fb,
            t.tog_fallback_dirs,
            Some(fb_subtitle),
            false,
            false,
            |ui| {
                let active_entries: Vec<&str> = match cfg.network.fallback_dirs_source {
                    FallbackDirSource::BuiltIn => builtin.lines.iter().map(String::as_str).collect(),
                    FallbackDirSource::Custom => {
                        cfg.network.fallback_dirs.iter().map(String::as_str).collect()
                    }
                };
                let total_fb = active_entries.len();
                let states = fallback_states(&active_entries, cfg, routers);
                let usable_fb = states.iter().filter(|s| s.may_be_used()).count();
                let by_line: std::collections::HashMap<String, FallbackState> =
                    active_entries.iter().map(|l| l.trim().to_string()).zip(states).collect();
                ui.ctx().data_mut(|d| d.insert_temp(Id::new(FALLBACK_STATE_ID), std::sync::Arc::new(by_line)));

                crate::reflow::wrapped(ui, |ui| {
                    crate::widgets::row_group(ui, Id::new("fb_source_grp"), |ui| {
                        row_label(ui, palette, crate::i18n::tr("settings.lists.source"));
                        let mut idx = usize::from(cfg.network.fallback_dirs_source == FallbackDirSource::Custom);
                        let labels = [crate::i18n::tr("settings.lists.built"), crate::i18n::tr("settings.lists.custom")];
                        if crate::widgets::fluent_segmented(ui, palette, Id::new("fb_source_seg"), &mut idx, &labels) {
                            cfg.network.fallback_dirs_source = if idx == 0 { FallbackDirSource::BuiltIn } else { FallbackDirSource::Custom };
                            action = Some(SettingsAction::SaveConfig);
                        }
                    });
                    ui.add_space(12.0);
                    fluent_checkbox(
                        ui,
                        palette,
                        &mut cfg.network.exclude_unsuitable_fallback_dirs,
                        crate::i18n::tr("settings.lists.exclude_unsuitable"),
                    )
                    .on_hover_text(crate::i18n::tr("settings.lists.skip_entries_matched_by_excludenodes_missing"));
                    crate::widgets::trailing_note(ui, palette, crate::trf!("settings.lists.available", usable_fb = usable_fb, total_fb = total_fb));
                });
                ui.add_space(6.0);

                // Built-in or custom: as for the bridges, the new list slides in from the
                // side of the choice.
                let slide = crate::list_anim::SwitchSlide::begin(
                    ui,
                    Id::new("fb_source_slide"),
                    i32::from(cfg.network.fallback_dirs_source == FallbackDirSource::Custom),
                );
                match cfg.network.fallback_dirs_source {
                    FallbackDirSource::BuiltIn => {
                        if let Some(a) = render_fallback_update(ui, palette, cfg, fallback, tor_running) {
                            action = Some(a);
                        }
                        let rows: Vec<FallbackCols> = builtin.lines.iter().filter_map(|l| FallbackCols::parse(l)).collect();
                        render_fallback_rows(ui, palette, &rows, "builtin_fb_tbl", 160.0, Some(builtin.generated_unix));
                        ui.add_space(6.0);
                        if crate::widgets::flat_text_button_line(ui, palette, Id::new("fb_copy_to_custom_btn"), crate::i18n::tr("settings.lists.copy_built_custom_edit")).clicked() {
                            cfg.network.fallback_dirs = builtin.lines.clone();
                            cfg.network.fallback_dirs_source = FallbackDirSource::Custom;
                            action = Some(SettingsAction::SaveConfig);
                        }
                    }
                    FallbackDirSource::Custom => {
                        if win11_hosts_style_list_row_core(
                            ui,
                            palette,
                            t,
                            Id::new("list_fallback_dirs"),
                            crate::i18n::tr("settings.lists.custom_fallback_directories"),
                            &mut cfg.network.fallback_dirs,
                            None,
                            routers,
                            crate::i18n::tr("settings.lists.fallbackdir_entries_paste_multiple_lines"),
                            "193.105.134.18 orport=9001 id=2EC83D2BE136912E749B5FB7C6A5527E1AC85C57",
                            crate::i18n::tr("settings.lists.please_enter_valid_fallbackdir_line"),
                            false,
                        ) {
                            action = Some(SettingsAction::SaveConfig);
                        }
                        ui.add_space(4.0);
                        if crate::widgets::flat_text_button_line(ui, palette, Id::new("fb_load_builtin_btn"), crate::i18n::tr("settings.lists.load_built_defaults")).clicked() {
                            cfg.network.fallback_dirs = builtin.lines.clone();
                            action = Some(SettingsAction::SaveConfig);
                        }
                    }
                }
                slide.end(ui);
            },
        )
        .help(crate::i18n::tr("settings.lists.feature_when_tor_starts_without_cached"));
        cfg.network.use_fallback_dirs = use_fb;
    });

    ui.add_space(10.0);
    fluent_card(ui, palette, |ui| {
        ui.label(RichText::new(crate::i18n::tr("settings.lists.v3_onion_service_client_authorization_keys")).strong());
        ui.label(RichText::new(crate::i18n::tr("settings.onion_auth.storage_note")).size(12.0).color(palette.text_secondary));
        ui.add_space(6.0);
        // Several keys: a management dialog (list, add, replace, delete), like the other
        // multi-entry lists, instead of a one-entry edit box.
        let auth_dlg_id = Id::new("onion_auth_edit_dlg");
        let auth_summary = crate::trf!("settings.lists.saved_keys", a0 = cfg.onion_auth_keys.len());
        let auth_row = ui.scope(|ui| {
            fluent_setting_edit_row(
                ui,
                palette,
                auth_dlg_id.with("btn"),
                crate::i18n::tr("settings.lists.add_v3_onion_client_auth_key"),
                &auth_summary,
                crate::i18n::tr("settings.list.manage"),
            )
        });
        let auth_clicked = auth_row.inner;
        auth_row.response.help(crate::i18n::tr("settings.lists.onion_auth_hint"));
        if auth_clicked {
            ui.ctx().data_mut(|d| {
                d.insert_temp(auth_dlg_id, true);
                d.insert_temp(auth_dlg_id.with("form"), false);
            });
            onion_draft.status.clear();
        }
        if ui.ctx().data(|d| d.get_temp::<bool>(auth_dlg_id)).unwrap_or(false) {
            // Same layout as the other list managers: toolbar (add, filter, count), rows
            // with edit / delete, and the add / replace form in a dialog on top. Keys are
            // stored as soon as they are added, so the footer only has "Done".
            let mut close = false;
            let mut form_open = ui.ctx().data(|d| d.get_temp::<bool>(auth_dlg_id.with("form"))).unwrap_or(false);
            let filter_id = auth_dlg_id.with("filter");
            let mut filter = ui.ctx().data(|d| d.get_temp::<String>(filter_id)).unwrap_or_default();
            let mut remove: Option<String> = None;
            let mut do_save = false;
            let title = crate::trf!("settings.list.manage_title", title = crate::i18n::tr("settings.lists.v3_onion_service_client_authorization_keys"));
            fluent_content_dialog(
                ui.ctx(),
                palette,
                auth_dlg_id.with("win"),
                &title,
                620.0,
                |ui| {
                    ui.horizontal(|ui| {
                        if fluent_flat_text_button(ui, palette, auth_dlg_id.with("add"), Some("+"), crate::i18n::tr("settings.onion_auth.add_key")).clicked() {
                            form_open = true;
                            onion_draft.onion_addr.clear();
                            onion_draft.private_key = Zeroizing::new(String::new());
                            onion_draft.status.clear();
                        }
                        ui.add_space(6.0);
                        fluent_text_edit(
                            ui,
                            palette,
                            &mut filter,
                            crate::i18n::tr("settings.win11_hosts_style_list_row_core.filter_entries"),
                            false,
                            180.0,
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(
                                RichText::new(crate::trf!("settings.win11_hosts_style_list_row_core.entries_2", a0 = cfg.onion_auth_keys.len()))
                                    .size(12.0)
                                    .color(palette.text_secondary),
                            );
                        });
                    });
                    ui.add_space(8.0);
                    fluent_card_divider(ui, palette);
                    ui.add_space(4.0);
                    let q = filter.trim().to_ascii_lowercase();
                    let shown: Vec<&tcp_core::onion_auth::OnionAuthKey> =
                        cfg.onion_auth_keys.iter().filter(|k| q.is_empty() || k.onion_id.contains(&q)).collect();
                    egui::ScrollArea::vertical()
                        .id_salt(auth_dlg_id.with("scroll"))
                        .min_scrolled_height(260.0)
                        .max_height(360.0)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            if shown.is_empty() {
                                ui.add_space(24.0);
                                ui.centered_and_justified(|ui| {
                                    let key = if cfg.onion_auth_keys.is_empty() {
                                        "settings.onion_auth.none"
                                    } else {
                                        "settings.win11_hosts_style_list_row_core.no_entries_match_current_filter"
                                    };
                                    ui.label(RichText::new(crate::i18n::tr(key)).size(13.0).color(palette.text_secondary));
                                });
                            }
                            for k in shown {
                                let row_id = auth_dlg_id.with(("row", &k.onion_id));
                                let was_hov = ui.ctx().data(|d| d.get_temp::<bool>(row_id).unwrap_or(false));
                                let row_resp = egui::Frame::NONE
                                    .fill(if was_hov { palette.bg_control_hover } else { egui::Color32::TRANSPARENT })
                                    .corner_radius(egui::CornerRadius::same(6))
                                    .inner_margin(egui::Margin::symmetric(8, 5))
                                    .show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        crate::widgets::trailing_row(ui, |ui| {
                                                if fluent_flat_text_button(ui, palette, Id::new(("del_oa", &k.onion_id)), None, "🗑")
                                                    .on_hover_text(crate::i18n::tr("settings.win11_hosts_style_list_row_core.delete"))
                                                    .clicked()
                                                {
                                                    remove = Some(k.onion_id.clone());
                                                }
                                                if fluent_flat_text_button(ui, palette, Id::new(("edit_oa", &k.onion_id)), None, "✏")
                                                    .on_hover_text(crate::i18n::tr("settings.onion_auth.replace_key"))
                                                    .clicked()
                                                {
                                                    form_open = true;
                                                    onion_draft.onion_addr = k.onion_id.clone();
                                                    onion_draft.private_key = Zeroizing::new(String::new());
                                                    onion_draft.status.clear();
                                                }
                                            }, |ui| {
                                            crate::ident::label(ui, palette, &format!("{}.onion", k.onion_id), 12.5, palette.text_primary);
                                        });
                                    })
                                    .response;
                                ui.ctx().data_mut(|d| d.insert_temp(row_id, row_resp.hovered()));
                            }
                        });
                    if !onion_draft.status.is_empty() && !form_open {
                        ui.add_space(6.0);
                        ui.add(egui::Label::new(RichText::new(&onion_draft.status).size(12.5)).wrap());
                    }
                },
                |ui| {
                    ui.horizontal(|ui| {
                        let btn_w = 136.0;
                        ui.add_space(((ui.available_width() - btn_w) * 0.5).max(0.0));
                        if fluent_button(ui, palette, auth_dlg_id.with("close"), crate::i18n::tr("settings.list.done"), btn_w).clicked() {
                            close = true;
                        }
                    });
                },
            );
            // Add / replace a key: a dialog on top, like "New entry" in the other lists.
            let mut cancel_form = false;
            if form_open {
                let replacing = cfg.onion_auth_keys.iter().any(|k| k.onion_id == onion_draft.onion_addr.trim().trim_end_matches(".onion"));
                let sub_title = if replacing {
                    crate::i18n::tr("settings.onion_auth.replace_key")
                } else {
                    crate::i18n::tr("settings.onion_auth.add_key")
                };
                let filled = !onion_draft.onion_addr.trim().is_empty() && !onion_draft.private_key.trim().is_empty();
                fluent_top_dialog(
                    ui.ctx(),
                    palette,
                    auth_dlg_id.with("form_dlg"),
                    sub_title,
                    480.0,
                    |ui| {
                        ui.label(RichText::new(crate::i18n::tr("settings.lists.onion_id_56_characters")).size(13.5).color(palette.text_primary));
                        ui.add_space(4.0);
                        fluent_text_edit(ui, palette, &mut onion_draft.onion_addr, crate::i18n::tr("settings.onion_auth.id_hint"), false, ui.available_width());
                        ui.add_space(10.0);
                        ui.label(RichText::new(crate::i18n::tr("settings.lists.x25519_private_key_52_characters")).size(13.5).color(palette.text_primary));
                        ui.add_space(4.0);
                        fluent_text_edit(ui, palette, &mut onion_draft.private_key, "", true, ui.available_width());
                        if !onion_draft.status.is_empty() {
                            ui.add_space(6.0);
                            ui.label(RichText::new(format!("⚠ {}", onion_draft.status)).size(12.0).color(palette.status_warn));
                        }
                    },
                    |ui| {
                        let ok_lbl = if replacing {
                            crate::i18n::tr("settings.win11_hosts_style_list_row_core.apply")
                        } else {
                            crate::i18n::tr("settings.win11_hosts_style_list_row_core.add")
                        };
                        ui.horizontal(|ui| {
                            let btn_w = 136.0;
                            let gap = 12.0;
                            ui.add_space(((ui.available_width() - (btn_w * 2.0 + gap)) * 0.5).max(0.0));
                            ui.add_enabled_ui(filled, |ui| {
                                if fluent_button(ui, palette, auth_dlg_id.with("save"), ok_lbl, btn_w).clicked() {
                                    do_save = true;
                                }
                            });
                            ui.add_space(gap);
                            if fluent_button(ui, palette, auth_dlg_id.with("cancel_form"), t.btn_cancel, btn_w).clicked() {
                                cancel_form = true;
                            }
                        });
                    },
                );
            }
            if cancel_form {
                form_open = false;
                onion_draft.status.clear();
                onion_draft.private_key = Zeroizing::new(String::new());
            }
            if do_save {
                match tcp_core::onion_auth::parse_onion_auth(&onion_draft.onion_addr, &onion_draft.private_key) {
                    Ok(k) => {
                        cfg.onion_auth_keys.retain(|x| x.onion_id != k.onion_id);
                        cfg.onion_auth_keys.push(k);
                        onion_draft.status = crate::i18n::tr("settings.onion_auth.saved").to_string();
                        onion_draft.onion_addr.clear();
                        onion_draft.private_key = Zeroizing::new(String::new());
                        form_open = false;
                        action = Some(SettingsAction::OnionAuthChanged);
                    }
                    Err(e) => onion_draft.status = crate::trf!("settings.lists.error", e = e),
                }
            }
            if let Some(id) = remove {
                cfg.onion_auth_keys.retain(|x| x.onion_id != id);
                action = Some(SettingsAction::OnionAuthChanged);
            }
            ui.ctx().data_mut(|d| {
                d.insert_temp(auth_dlg_id, !close);
                d.insert_temp(auth_dlg_id.with("form"), form_open);
                d.insert_temp(filter_id, if close { String::new() } else { filter });
            });
            if close {
                onion_draft.status.clear();
            }
        }
        let _ = tor_data_dir;
    });
    action
}

fn render_bridges(
    ui: &mut Ui,
    palette: &FluentPalette,
    t: &Texts,
    cfg: &mut AppConfig,
    bridges_text: &mut String,
    moat: &mut MoatView,
    builtin_cache: &tcp_core::moat::BuiltinBridgesCache,
) -> Option<SettingsAction> {
    let mut action = render_bridges_card(ui, palette, t, cfg, bridges_text, moat, builtin_cache);
    if cfg.network.bridge_mode == tcp_core::config::BridgeMode::Custom {
        ui.add_space(10.0);
        if let Some(a) = render_moat_settings_card(ui, palette, cfg, bridges_text, moat) {
            action = Some(a);
        }
    }
    action
}

fn render_pluggable_transports_card(
    ui: &mut Ui,
    palette: &FluentPalette,
    t: &Texts,
    cfg: &mut AppConfig,
) {
    // The list is fixed: bridges of other transports are not accepted, so an added
    // entry would have nothing to handle. Entries are switched off, not removed.
    fluent_card(ui, palette, |ui| {
        let open = crate::widgets::fold_card_header(
            ui,
            palette,
            Id::new("pt_transports_card"),
            false,
            RichText::new(crate::i18n::tr("settings.bridges.pluggable_transports"))
                .size(16.5)
                .strong()
                .color(palette.text_primary),
            |_| {},
        );
        crate::widgets::animated_fold_body(ui, Id::new("pt_transports_card"), open, |ui| {
        ui.add_space(2.0);
        ui.horizontal(|ui| {
            ui.add_space(crate::widgets::ROW_TEXT_INSET);
            if fluent_flat_text_button(ui, palette, Id::new("pt_reset_def_btn"), Some("↺"), crate::i18n::tr("settings.bridges.reset_defaults")).clicked() {
                cfg.transports = tcp_core::config::TransportsConfig::default();
            }
        });

        for (idx, pt) in cfg.transports.entries.iter_mut().enumerate() {
            ui.add_space(4.0);
            fluent_card_divider(ui, palette);
            ui.add_space(4.0);
            let inner_w = (ui.available_width() - 20.0).max(160.0);
            egui::Frame::NONE
                .inner_margin(egui::Margin {
                    left: 20,
                    right: 0,
                    top: 2,
                    bottom: 4,
                })
                .show(ui, |ui| {
                    ui.set_width(inner_w);
                    let title = if pt.protocols.trim().is_empty() {
                        crate::trf!("settings.bridges.transport", a0 = idx + 1)
                    } else {
                        pt.protocols.clone()
                    };
                    ui.horizontal(|ui| {
                        fluent_toggle(ui, palette, &mut pt.enabled, "");
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(&title)
                                .size(15.0)
                                .strong()
                                .color(palette.text_primary),
                        );
                    });
                    ui.add_space(4.0);

                    let pt_open = Id::new(("pt_entry_open", idx));
                    let pt_draft = Id::new(("pt_entry_draft", idx));
                    let pt_meta_draft = Id::new(("pt_entry_meta_draft", idx));
                    let unset = crate::i18n::tr("settings.win11_text_setting_row_inner.not_set");
                    let role_txt = match pt.role.as_str() {
                        "server" => crate::i18n::tr("settings.bridges.server"),
                        "both" => crate::i18n::tr("settings.bridges.both"),
                        _ => crate::i18n::tr("settings.bridges.client"),
                    };
                    let state_txt = match pt.state_mode.as_str() {
                        "enabled" => crate::i18n::tr("settings.bridges.enabled"),
                        "disabled" => crate::i18n::tr("settings.bridges.disabled"),
                        _ => crate::i18n::tr("settings.bridges.auto"),
                    };
                    crate::widgets::text_and_controls(
                        ui,
                        Id::new(("pt_entry_row", idx)),
                        |ui| {
                            crate::reflow::wrapped(ui, |ui| {
                                crate::widgets::row_texts(ui, crate::widgets::RowSep::None, vec![RichText::new(crate::i18n::tr("settings.bridges.type")).color(palette.text_primary).into(), RichText::new(role_txt).color(palette.text_secondary).into()]);
                                ui.add_space(12.0);
                                crate::widgets::row_texts(ui, crate::widgets::RowSep::None, vec![RichText::new(crate::i18n::tr("settings.bridges.state")).color(palette.text_primary).into(), RichText::new(state_txt).color(palette.text_secondary).into()]);
                                ui.add_space(12.0);
                                crate::widgets::row_texts(ui, crate::widgets::RowSep::None, vec![RichText::new(crate::i18n::tr("settings.bridges.executable")).color(palette.text_primary).into(), RichText::new(if pt.executable.trim().is_empty() { unset } else { pt.executable.as_str() }).color(palette.text_secondary).into()]);
                            });
                            ui.add_space(4.0);
                            crate::reflow::wrapped(ui, |ui| {
                                let args_disp = if !pt.use_args {
                                    crate::i18n::tr("settings.bridges.not_used")
                                } else if pt.args.trim().is_empty() {
                                    unset
                                } else {
                                    pt.args.as_str()
                                };
                                let args_label = RichText::new(crate::i18n::tr("settings.bridges.arguments")).color(palette.text_primary);
                                crate::widgets::row_texts(ui, crate::widgets::RowSep::None, vec![args_label.into(), RichText::new(args_disp).color(palette.text_secondary).into()]);
                                ui.add_space(12.0);
                                crate::widgets::row_texts(ui, crate::widgets::RowSep::None, vec![RichText::new("ServerOptions:").color(palette.text_primary).into(), RichText::new(if pt.server_options.trim().is_empty() { unset } else { pt.server_options.as_str() }).color(palette.text_secondary).into()]);
                            });
                        },
                        |ui| {
                            if fluent_right_flat_button(
                                ui,
                                palette,
                                Id::new(("pt_entry_edit_btn", idx)),
                                crate::i18n::tr("settings.win11_text_setting_row_inner.edit"),
                            )
                            .clicked()
                            {
                                ui.ctx().data_mut(|d| {
                                    d.insert_temp(pt_open, true);
                                    d.insert_temp(
                                        pt_draft,
                                        [
                                            pt.protocols.clone(),
                                            pt.executable.clone(),
                                            pt.args.clone(),
                                            pt.server_options.clone(),
                                        ],
                                    );
                                    d.insert_temp(
                                        pt_meta_draft,
                                        (pt.role.clone(), pt.state_mode.clone(), pt.use_args),
                                    );
                                });
                            }
                        },
                    );
                    if ui.ctx().data(|d| d.get_temp::<bool>(pt_open)).unwrap_or(false) {
                        let mut draft = ui.ctx().data(|d| {
                            d.get_temp::<[String; 4]>(pt_draft).unwrap_or_else(|| {
                                [
                                    pt.protocols.clone(),
                                    pt.executable.clone(),
                                    pt.args.clone(),
                                    pt.server_options.clone(),
                                ]
                            })
                        });
                        let mut meta = ui.ctx().data(|d| {
                            d.get_temp::<(String, String, bool)>(pt_meta_draft)
                                .unwrap_or_else(|| (pt.role.clone(), pt.state_mode.clone(), pt.use_args))
                        });
                        let mut close = false;
                        let mut commit = false;
                        fluent_content_dialog(
                            ui.ctx(),
                            palette,
                            Id::new(("pt_entry_dlg", idx)),
                            crate::i18n::tr("settings.bridges.edit_pluggable_transport"),
                            480.0,
                            |ui| {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(crate::i18n::tr("settings.bridges.type_2")).size(13.5).color(palette.text_primary));
                                    let roles = [
                                        ("client".to_string(), crate::i18n::tr("settings.bridges.client")),
                                        ("server".to_string(), crate::i18n::tr("settings.bridges.server")),
                                        ("both".to_string(), crate::i18n::tr("settings.bridges.both")),
                                    ];
                                    fluent_dropdown(ui, palette, Id::new(("pt_role_dd", idx)), &mut meta.0, &roles, 130.0);
                                    ui.add_space(16.0);
                                    ui.label(RichText::new(crate::i18n::tr("settings.bridges.status")).size(13.5).color(palette.text_primary));
                                    let states = [
                                        ("auto".to_string(), crate::i18n::tr("settings.bridges.auto")),
                                        ("enabled".to_string(), crate::i18n::tr("settings.bridges.enabled")),
                                        ("disabled".to_string(), crate::i18n::tr("settings.bridges.disabled")),
                                    ];
                                    fluent_dropdown(ui, palette, Id::new(("pt_state_dd", idx)), &mut meta.1, &states, 130.0);
                                });
                                ui.add_space(10.0);
                                ui.label(RichText::new(crate::i18n::tr("settings.bridges.protocols")).size(13.5).color(palette.text_primary));
                                ui.add_space(4.0);
                                fluent_text_edit(ui, palette, &mut draft[0], "obfs4", false, ui.available_width());
                                ui.add_space(10.0);
                                ui.label(RichText::new(crate::i18n::tr("settings.bridges.executable_path")).size(13.5).color(palette.text_primary));
                                ui.add_space(4.0);
                                fluent_text_edit(ui, palette, &mut draft[1], "lyrebird.exe", false, ui.available_width());
                                ui.add_space(10.0);
                                fluent_checkbox(ui, palette, &mut meta.2, crate::i18n::tr("settings.bridges.custom_arguments_arguments"));
                                ui.add_space(4.0);
                                ui.add_enabled_ui(meta.2, |ui| {
                                    fluent_text_edit(ui, palette, &mut draft[2], "", false, ui.available_width());
                                });
                                ui.add_space(10.0);
                                ui.label(RichText::new("ServerOptions").size(13.5).color(palette.text_primary));
                                ui.add_space(4.0);
                                fluent_text_edit(ui, palette, &mut draft[3], "", false, ui.available_width());
                            },
                            |ui| {
                                if let Some(res) = win11_dialog_footer_buttons(ui, palette, Id::new(("pt_e_dlg", idx)), t.btn_save, t.btn_cancel) {
                                    commit = res;
                                    close = true;
                                }
                            },
                        );
                        ui.ctx().data_mut(|d| {
                            d.insert_temp(pt_draft, draft.clone());
                            d.insert_temp(pt_meta_draft, meta.clone());
                            if close {
                                d.insert_temp(pt_open, false);
                            }
                        });
                        if commit {
                            pt.protocols = draft[0].clone();
                            pt.executable = draft[1].clone();
                            pt.args = draft[2].clone();
                            pt.server_options = draft[3].clone();
                            pt.role = meta.0;
                            pt.state_mode = meta.1;
                            pt.use_args = meta.2;
                        }
                    }
                });
        }
        });
    });
}

fn moat_route_label(route: &str) -> &'static str {
    match route {
        "tor" => crate::i18n::tr("settings.moat.route_tor"),
        "meek" => crate::i18n::tr("settings.moat.route_meek"),
        "direct" => crate::i18n::tr("settings.moat.route_direct"),
        _ => crate::i18n::tr("settings.moat.route_auto"),
    }
}

/// How Moat requests are sent (shared by the built-in update and the recommendations).
fn moat_route_dropdown(ui: &mut Ui, palette: &FluentPalette, cfg: &mut AppConfig) {
    use tcp_core::config::MoatRouteMode;
    crate::widgets::row_group(ui, Id::new("moat_route_grp"), |ui| {
        crate::widgets::row_label_hint(ui, palette, crate::i18n::tr("settings.moat.route"), crate::i18n::tr("settings.moat.route_hint"));
        let opts = [
            (MoatRouteMode::Auto, crate::i18n::tr("settings.moat.route_auto")),
            (MoatRouteMode::ViaTor, crate::i18n::tr("settings.moat.route_tor")),
            (MoatRouteMode::Meek, crate::i18n::tr("settings.moat.route_meek")),
            (MoatRouteMode::Direct, crate::i18n::tr("settings.moat.route_direct")),
        ];
        fluent_dropdown(ui, palette, Id::new("moat_route_dd"), &mut cfg.network.moat_route, &opts, 180.0);
    });
}

/// Recommended bridges for a country from Moat's circumvention settings and map.
fn render_moat_settings_card(
    ui: &mut Ui,
    palette: &FluentPalette,
    cfg: &mut AppConfig,
    bridges_text: &mut String,
    moat: &mut MoatView,
) -> Option<SettingsAction> {
    let mut action = None;
    fluent_card(ui, palette, |ui| {
        crate::reflow::wrapped(ui, |ui| {
            crate::widgets::title_hint(ui, palette, crate::i18n::tr("settings.moat.reco_title"), 15.0, true, crate::i18n::tr("settings.moat.reco_hint"));
        });
        ui.label(RichText::new(crate::i18n::tr("settings.moat.reco_desc")).size(12.5).color(palette.text_secondary));
        ui.add_space(6.0);
        crate::reflow::wrapped(ui, |ui| {
            crate::widgets::row_group(ui, Id::new("moat_country_grp"), |ui| {
                row_label(ui, palette, crate::i18n::tr("settings.moat.country"));
                let w = 70.0;
                if fluent_text_edit(ui, palette, &mut cfg.network.moat_country, "cn", false, w).changed() {
                    cfg.network.moat_country = cfg
                        .network
                        .moat_country
                        .chars()
                        .filter(|c| c.is_ascii_alphabetic())
                        .take(2)
                        .collect::<String>()
                        .to_ascii_lowercase();
                }
                let cc = cfg.network.moat_country.clone();
                if cc.len() == 2 {
                    ui.label(RichText::new(crate::views::icons::country_name(&cc)).size(12.5));
                } else {
                    ui.label(RichText::new(crate::i18n::tr("settings.moat.country_auto")).size(12.0).color(palette.text_secondary));
                }
            });
            moat_route_dropdown(ui, palette, cfg);
        });
        crate::reflow::wrapped(ui, |ui| {
            crate::widgets::row_group(ui, Id::new("moat_query_grp"), |ui| {
                ui.add_enabled_ui(moat.busy.is_none(), |ui| {
                    let lbl = if moat.busy == Some(MoatJobKind::Settings) {
                        crate::i18n::tr("settings.moat.querying")
                    } else {
                        crate::i18n::tr("settings.moat.get_reco")
                    };
                    if fluent_flat_text_button(ui, palette, Id::new("moat_get_reco"), Some("🔎"), lbl).clicked() {
                        action = Some(SettingsAction::MoatRequestSettings);
                    }
                    let lbl = if moat.busy == Some(MoatJobKind::Map) {
                        crate::i18n::tr("settings.moat.querying")
                    } else {
                        crate::i18n::tr("settings.moat.get_map")
                    };
                    if fluent_flat_text_button(ui, palette, Id::new("moat_get_map"), Some("🗺"), lbl).clicked() {
                        action = Some(SettingsAction::MoatFetchMap);
                    }
                });
            });
            if !moat.status.is_empty() {
                ui.label(
                    RichText::new(&moat.status)
                        .size(12.0)
                        .color(if moat.status_ok { palette.status_ok } else { palette.status_warn }),
                );
            }
        });
        if let Some(cc) = moat.settings_for.clone() {
            let who = if cc.is_empty() {
                crate::i18n::tr("settings.moat.country_auto").to_string()
            } else {
                crate::views::icons::country_name(&cc).to_string()
            };
            if moat.busy == Some(MoatJobKind::Settings) {
                ui.add_space(4.0);
                fluent_card_divider(ui, palette);
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(
                        RichText::new(crate::trf!("settings.moat.reco_loading", who = who))
                            .size(12.5)
                            .color(palette.text_secondary),
                    );
                });
            } else if !moat.settings.is_empty() || moat.status_ok || moat.status.is_empty() {
                ui.add_space(4.0);
                fluent_card_divider(ui, palette);
                ui.add_space(4.0);
                if moat.settings.is_empty() {
                    ui.label(RichText::new(crate::trf!("settings.moat.reco_none", who = who)).size(12.5));
                } else {
                    ui.label(RichText::new(crate::trf!("settings.moat.reco_for", who = who)).size(12.5).strong());
                    let mut add: Option<Vec<String>> = None;
                    let mut use_builtin: Option<String> = None;
                    // Aligned columns: name, what is offered, action.
                    egui::Grid::new("moat_reco_grid").num_columns(3).spacing([16.0, 6.0]).min_col_width(0.0).show(ui, |ui| {
                    for (i, st) in moat.settings.iter().enumerate() {
                        {
                            ui.label(RichText::new(format!("{}. {}", i + 1, st.transport)).size(13.0).strong());
                            if st.bridges.is_empty() {
                                ui.label(RichText::new(crate::i18n::tr("settings.moat.reco_builtin")).size(12.0).color(palette.text_secondary));
                                if let Some(k) = tcp_core::moat::normalize_kind(&st.transport) {
                                    if fluent_flat_text_button(ui, palette, Id::new(("moat_use_builtin", i)), Some("✓"), crate::i18n::tr("settings.moat.use_builtin")).clicked() {
                                        use_builtin = Some(k.to_string());
                                    }
                                }
                            } else {
                                ui.label(
                                    RichText::new(crate::trf!("settings.moat.reco_bridges", n = st.bridges.len()))
                                        .size(12.0)
                                        .color(palette.text_secondary),
                                );
                                if fluent_flat_text_button(ui, palette, Id::new(("moat_add", i)), Some("+"), crate::i18n::tr("settings.moat.add_to_custom")).clicked() {
                                    add = Some(st.bridges.clone());
                                }
                            }
                            ui.end_row();
                        }
                    }
                    });
                    if let Some(lines) = add {
                        let mut n = 0;
                        for l in lines {
                            if !cfg.network.bridges.iter().any(|b| b.trim() == l.trim()) {
                                cfg.network.bridges.push(l);
                                n += 1;
                            }
                        }
                        *bridges_text = cfg.network.bridges.join("\n");
                        cfg.network.use_bridges = true;
                        moat.status = crate::trf!("settings.moat.added", n = n);
                        moat.status_ok = true;
                        action = Some(SettingsAction::SaveConfig);
                    }
                    if let Some(k) = use_builtin {
                        cfg.network.bridge_mode = tcp_core::config::BridgeMode::BuiltIn;
                        cfg.network.builtin_bridge_kind = k;
                        cfg.network.use_bridges = true;
                        action = Some(SettingsAction::SaveConfig);
                    }
                }
            }
        }
        if !moat.map.is_empty() {
            ui.add_space(4.0);
            fluent_card_divider(ui, palette);
            ui.add_space(4.0);
            crate::reflow::wrapped_controls(ui, |ui| {
                crate::widgets::row_texts(ui, crate::widgets::RowSep::None, vec![RichText::new(crate::trf!("settings.moat.map_title", n = moat.map.len())).size(13.0).strong().into()]);
                fluent_text_edit(ui, palette, &mut moat.map_filter, crate::i18n::tr("settings.moat.map_filter"), false, 160.0);
            });
            let f = moat.map_filter.trim().to_lowercase();
            let mut pick: Option<String> = None;
            egui::ScrollArea::vertical().id_salt("moat_map_scroll").max_height(220.0).show(ui, |ui| {
                egui::Grid::new("moat_map_grid").num_columns(2).striped(true).spacing([16.0, 4.0]).show(ui, |ui| {
                    for (cc, types) in &moat.map {
                        let name = crate::views::icons::country_name(cc);
                        if !f.is_empty() && !cc.contains(&f) && !name.to_lowercase().contains(&f) {
                            continue;
                        }
                        let label = format!("{name} ({})", cc.to_ascii_uppercase());
                        if ui.link(RichText::new(label).size(12.5)).on_hover_text(crate::i18n::tr("settings.moat.map_pick")).clicked() {
                            pick = Some(cc.clone());
                        }
                        let t = if types.is_empty() { crate::i18n::tr("settings.moat.map_none").to_string() } else { types.join("、") };
                        ui.label(RichText::new(t).size(12.5).color(palette.text_secondary));
                        ui.end_row();
                    }
                });
            });
            if let Some(cc) = pick {
                cfg.network.moat_country = cc;
                action = Some(SettingsAction::MoatRequestSettings);
            }
        }
    });
    action
}

#[derive(Clone)]
enum BackupStep {
    Export { items: Vec<(Item, bool)>, password: Zeroizing<String>, confirm: Zeroizing<String> },
    Unlock { file: std::path::PathBuf, password: Zeroizing<String>, error: String },
    /// `replace`: how the address book and client keys are restored; `touched`: the user
    /// chose it (otherwise it follows the selection: everything chosen = replace).
    Choose { backup: std::sync::Arc<tcp_core::backup::Backup>, items: Vec<(Item, bool)>, replace: bool, touched: bool },
}

const BACKUP_STATUS: &str = "settings_backup_status";

/// Where a page leaves the reason of a failed save for the app to show.
pub fn save_error_id() -> egui::Id {
    egui::Id::new("page_save_error")
}

fn save_templates(ctx: &egui::Context, store: &mut FilterTemplateStore, path: &std::path::Path) {
    if let Err(e) = store.save_atomic(path) {
        ctx.data_mut(|d| d.insert_temp(save_error_id(), e.to_string()));
    }
}

/// Shows the outcome of a backup or restore on the backup card.
pub fn set_backup_status(ctx: &egui::Context, msg: String, ok: bool) {
    ctx.data_mut(|d| d.insert_temp(Id::new(BACKUP_STATUS), (msg, ok)));
}

/// Name of a backup item in lists and messages.
pub fn backup_item_label(item: &Item) -> String {
    let key = match item {
        Item::OnionService(name) => return crate::trf!("backup.item.onion_service", name = name),
        Item::Settings => "backup.item.settings",
        Item::FilterTemplates => "backup.item.filter_templates",
        Item::Bridges => "backup.item.bridges",
        Item::Proxy => "backup.item.proxy",
        Item::ControlPassword => "backup.item.control_password",
        Item::ClientAuth => "backup.item.client_auth",
        Item::RelayKeys => "backup.item.relay_keys",
        Item::FamilyKeys => "backup.item.family_keys",
        Item::AddressBook => "backup.item.address_book",
        Item::BridgeQueue => "backup.item.bridge_queue",
        Item::BuiltinBridges => "backup.item.builtin_bridges",
        Item::NodeDetails => "backup.item.node_details",
        Item::Consensus => "backup.item.consensus",
    };
    crate::i18n::tr(key).to_string()
}

fn backup_group_label(g: Group) -> &'static str {
    crate::i18n::tr(match g {
        Group::Settings => "backup.group.settings",
        Group::Connection => "backup.group.connection",
        Group::Keys => "backup.group.keys",
        Group::AddressBook => "backup.group.address_book",
        Group::Downloads => "backup.group.downloads",
    })
}

/// Why an item cannot be restored now (`None` = it can).
fn restore_blocked(item: &Item, cfg: &AppConfig, tor_running: bool) -> Option<&'static str> {
    if item.needs_tor_stopped() && tor_running {
        return Some(crate::i18n::tr("backup.need_stopped"));
    }
    match item {
        Item::AddressBook if matches!(cfg.book_lock, tcp_core::vault::BookLock::Locked) => Some(crate::i18n::tr("backup.book_locked")),
        _ => None,
    }
}

/// The items by group, all shown at once: a check box per group (all its items) and one
/// per item, two to a row. Items that cannot be chosen now say why.
fn backup_item_list(ui: &mut Ui, palette: &FluentPalette, id: Id, items: &mut [(Item, bool)], blocked: impl Fn(&Item) -> Option<&'static str>) {
    for (item, on) in items.iter_mut() {
        if blocked(item).is_some() {
            *on = false;
        }
    }
    // Fixed room for the list: a scroll area in a dialog that sizes itself otherwise
    // keeps the height of the first frame.
    let max_h = (ui.ctx().screen_rect().height() - 380.0).clamp(200.0, 460.0);
    egui::ScrollArea::vertical()
        .id_salt(id.with("scroll"))
        .max_height(max_h)
        .min_scrolled_height(max_h)
        .auto_shrink([false, true])
        .show(ui, |ui| {
            let mut first = true;
            for g in Group::ALL {
                let idx: Vec<usize> = (0..items.len()).filter(|&i| items[i].0.group() == g).collect();
                if idx.is_empty() {
                    continue;
                }
                if !first {
                    fluent_subcard_divider(ui, palette);
                }
                first = false;
                let usable: Vec<usize> = idx.iter().copied().filter(|&i| blocked(&items[i].0).is_none()).collect();
                let chosen = idx.iter().filter(|&&i| items[i].1).count();
                ui.horizontal(|ui| {
                    let mut all = !usable.is_empty() && usable.iter().all(|&i| items[i].1);
                    let before = all;
                    ui.add_enabled_ui(!usable.is_empty(), |ui| fluent_checkbox(ui, palette, &mut all, backup_group_label(g)));
                    if all != before {
                        for &i in &usable {
                            items[i].1 = all;
                        }
                    }
                    ui.label(
                        RichText::new(crate::trf!("backup.group_count", chosen = chosen, total = idx.len())).size(12.0).color(palette.text_secondary),
                    );
                });
                let col_w = ((ui.available_width() - 28.0 - 16.0) * 0.5).max(120.0);
                ui.horizontal(|ui| {
                    ui.add_space(28.0);
                    egui::Grid::new(id.with(("grid", g as u8))).num_columns(2).spacing([16.0, 2.0]).min_col_width(col_w).max_col_width(col_w).show(ui, |ui| {
                        for (n, &i) in idx.iter().enumerate() {
                            let why = blocked(&items[i].0);
                            let label = backup_item_label(&items[i].0);
                            ui.vertical(|ui| {
                                ui.add_enabled_ui(why.is_none(), |ui| fluent_checkbox(ui, palette, &mut items[i].1, &label));
                                if let Some(w) = why {
                                    ui.horizontal(|ui| {
                                        ui.add_space(26.0);
                                        ui.add(egui::Label::new(RichText::new(w).size(11.5).color(palette.text_secondary)).wrap());
                                    });
                                }
                            });
                            if n % 2 == 1 {
                                ui.end_row();
                            }
                        }
                    });
                });
                ui.add_space(4.0);
            }
        });
}

/// Encrypted backup and restore of the items the user picks (`tcp_core::backup`).
fn render_backup_card(ui: &mut Ui, palette: &FluentPalette, cfg: &mut AppConfig, tor_data_dir: &Path, tor_running: bool) -> Option<SettingsAction> {
    let mut action = None;
    let dlg_id = Id::new("settings_backup_dialog");
    // The backup covers the whole profile folder, which holds `tor_data`.
    let profile_dir = tor_data_dir.parent().unwrap_or(tor_data_dir);
    let mut status: Option<(String, bool)> = ui.ctx().data(|d| d.get_temp(Id::new(BACKUP_STATUS)));
    fluent_card(ui, palette, |ui| {
        crate::reflow::wrapped(ui, |ui| {
            crate::widgets::title_hint(ui, palette, crate::i18n::tr("settings.secrets.title"), 15.0, true, crate::i18n::tr("settings.secrets.hint"));
        });
        ui.label(RichText::new(crate::i18n::tr("settings.secrets.desc")).size(12.5).color(palette.text_secondary));
        ui.add_space(6.0);
        crate::reflow::wrapped(ui, |ui| {
            if fluent_flat_text_button(ui, palette, Id::new("settings_export_btn"), Some("⬆"), crate::i18n::tr("backup.export")).clicked() {
                let items = tcp_core::backup::available(cfg, profile_dir).into_iter().map(|i| (i, true)).collect();
                let step = BackupStep::Export { items, password: Zeroizing::default(), confirm: Zeroizing::default() };
                ui.ctx().data_mut(|d| d.insert_temp(dlg_id, Some(step)));
            }
            if fluent_flat_text_button(ui, palette, Id::new("settings_import_btn"), Some("⬇"), crate::i18n::tr("backup.import")).clicked() {
                if let Some(file) = rfd::FileDialog::new().add_filter("Tor Control Panel RS", &[tcp_core::backup::EXTENSION]).pick_file() {
                    let step = BackupStep::Unlock { file, password: Zeroizing::default(), error: String::new() };
                    ui.ctx().data_mut(|d| d.insert_temp(dlg_id, Some(step)));
                }
            }
            if let Some((msg, ok)) = &status {
                ui.label(RichText::new(msg).size(12.0).color(if *ok { palette.status_ok } else { palette.status_warn }));
            }
        });
    });
    let Some(mut step) = ui.ctx().data(|d| d.get_temp::<Option<BackupStep>>(dlg_id).flatten()) else {
        return action;
    };
    // The restore mode follows the selection until the user picks one.
    if let BackupStep::Choose { items, replace, touched: false, .. } = &mut step {
        *replace = items.iter().filter(|(i, _)| restore_blocked(i, cfg, tor_running).is_none()).all(|(_, on)| *on);
    }
    let (title, ok_label, ready) = match &step {
        BackupStep::Export { items, password, confirm } => (
            crate::i18n::tr("backup.export_title"),
            crate::i18n::tr("backup.export"),
            // The password is judged by the body (below) and added there.
            items.iter().any(|(_, on)| *on) && !password.is_empty() && !confirm.is_empty(),
        ),
        BackupStep::Unlock { password, .. } => (crate::i18n::tr("backup.import_title"), crate::i18n::tr("backup.open"), !password.is_empty()),
        BackupStep::Choose { backup, items, replace, .. } => {
            // A sealed address book cannot be merged.
            let sealed_merge = !*replace && backup.book_is_sealed() && items.iter().any(|(i, on)| *on && *i == Item::AddressBook);
            (crate::i18n::tr("backup.import_title"), crate::i18n::tr("backup.restore"), items.iter().any(|(_, on)| *on) && !sealed_merge)
        }
    };
    let mut done: Option<bool> = None;
    // Whether the export password may be used; set by the body, read by the footer.
    let pw_ok = std::cell::Cell::new(true);
    crate::widgets::fluent_content_dialog(
        ui.ctx(),
        palette,
        Id::new("settings_backup_dlg_win"),
        title,
        640.0,
        |ui| {
            let w = ui.available_width();
            let note = |ui: &mut Ui, text: &str| {
                ui.add(egui::Label::new(RichText::new(text).size(12.5).color(palette.text_secondary)).wrap());
            };
            match &mut step {
                BackupStep::Export { items, password, confirm } => {
                    note(ui, crate::i18n::tr("backup.export_body"));
                    ui.add_space(8.0);
                    backup_item_list(ui, palette, dlg_id.with("export"), items, |_| None);
                    ui.add_space(10.0);
                    ui.label(RichText::new(crate::i18n::tr("settings.secrets.password")).size(13.0));
                    fluent_text_edit(ui, palette, password, "", true, w);
                    ui.add_space(8.0);
                    ui.label(RichText::new(crate::i18n::tr("settings.secrets.password_again")).size(13.0));
                    fluent_text_edit(ui, palette, confirm, "", true, w);
                    pw_ok.set(crate::widgets::password_strength(ui, palette, dlg_id.with("strength"), password, confirm));
                }
                BackupStep::Unlock { password, error, .. } => {
                    ui.label(RichText::new(crate::i18n::tr("settings.secrets.password")).size(13.0));
                    fluent_text_edit(ui, palette, password, "", true, w);
                    if !error.is_empty() {
                        ui.label(RichText::new(format!("⚠ {error}")).size(12.0).color(palette.status_warn));
                    }
                }
                BackupStep::Choose { backup, items, replace, touched } => {
                    note(ui, crate::i18n::tr("backup.import_body"));
                    ui.add_space(8.0);
                    backup_item_list(ui, palette, dlg_id.with("import"), items, |i| restore_blocked(i, cfg, tor_running));
                    if items.iter().any(|(i, on)| *on && i.can_merge()) {
                        ui.add_space(8.0);
                        crate::reflow::wrapped(ui, |ui| {
                            crate::widgets::title_hint(ui, palette, crate::i18n::tr("backup.mode"), 13.0, false, crate::i18n::tr("backup.mode_hint"));
                        });
                        let mut sel = usize::from(*replace);
                        let labels = [crate::i18n::tr("backup.mode_merge"), crate::i18n::tr("backup.mode_replace")];
                        if crate::widgets::fluent_segmented(ui, palette, dlg_id.with("mode"), &mut sel, &labels) {
                            *replace = sel == 1;
                            *touched = true;
                        }
                        if !*replace && backup.book_is_sealed() && items.iter().any(|(i, on)| *on && *i == Item::AddressBook) {
                            ui.label(RichText::new(crate::i18n::tr("backup.sealed_book")).size(12.0).color(palette.status_warn));
                        }
                    }
                }
            }
        },
        |ui| {
            let id = Id::new("settings_backup_ft");
            let (btn_w, gap) = (136.0, 12.0);
            ui.horizontal(|ui| {
                ui.add_space(((ui.available_width() - (btn_w * 2.0 + gap)) * 0.5).max(0.0));
                ui.add_enabled_ui(ready && pw_ok.get(), |ui| {
                    if crate::widgets::fluent_primary_button(ui, palette, id.with("ok"), ok_label, btn_w).clicked() {
                        done = Some(true);
                    }
                });
                ui.add_space(gap);
                if fluent_button(ui, palette, id.with("cancel"), crate::i18n::tr("app.recommend_cc_prompt.cancel"), btn_w).clicked() {
                    done = Some(false);
                }
            });
        },
    );
    let mut next = Some(step.clone());
    match (done, step) {
        (Some(false), _) => next = None,
        (Some(true), BackupStep::Export { items, password, .. }) => {
            let chosen: Vec<Item> = items.into_iter().filter(|(_, on)| *on).map(|(i, _)| i).collect();
            if let Some(path) = rfd::FileDialog::new()
                .add_filter("Tor Control Panel RS", &[tcp_core::backup::EXTENSION])
                .set_file_name(format!("tor-control-panel.{}", tcp_core::backup::EXTENSION))
                .save_file()
            {
                next = None;
                status = Some(match tcp_core::backup::export(cfg, profile_dir, &chosen, &password) {
                    Ok(text) => match tcp_core::secrets::write_atomic(&path, text.as_bytes()) {
                        Ok(()) => (crate::trf!("settings.secrets.exported", path = path.display()), true),
                        Err(e) => (crate::trf!("settings.secrets.failed", e = e), false),
                    },
                    Err(e) => (crate::trf!("settings.secrets.failed", e = e), false),
                });
            }
        }
        (Some(true), BackupStep::Unlock { file, password, .. }) => {
            let opened = std::fs::metadata(&file)
                .map_err(|e| e.to_string())
                .and_then(|m| if m.len() > tcp_core::backup::MAX_FILE { Err(crate::i18n::tr("backup.not_backup").to_string()) } else { Ok(()) })
                .and_then(|()| std::fs::read_to_string(&file).map_err(|e| e.to_string()))
                .and_then(|text| tcp_core::backup::open(&text, &password));
            next = Some(match opened {
                Ok(b) => {
                    let items = b.items().into_iter().map(|i| { let on = restore_blocked(&i, cfg, tor_running).is_none(); (i, on) }).collect();
                    BackupStep::Choose { backup: std::sync::Arc::new(b), items, replace: true, touched: false }
                }
                Err(e) => BackupStep::Unlock { file, password, error: e },
            });
        }
        (Some(true), BackupStep::Choose { backup, items, replace, .. }) => {
            let chosen: Vec<Item> = items.into_iter().filter(|(_, on)| *on).map(|(i, _)| i).collect();
            let mode = if replace { tcp_core::backup::Mode::Replace } else { tcp_core::backup::Mode::Merge };
            action = Some(SettingsAction::ApplyBackup(backup, chosen, mode));
            next = None;
        }
        (None, _) => {}
    }
    ui.ctx().data_mut(|d| {
        d.insert_temp(dlg_id, next);
        if let Some(st) = &status {
            d.insert_temp(Id::new(BACKUP_STATUS), st.clone());
        }
    });
    action
}

#[cfg(test)]
mod network_preset_tests {
    use super::*;

    #[test]
    fn default_and_max_security_presets_preserve_ports_proxy_and_bridges() {
        let mut cfg = AppConfig::default();
        cfg.network.socks_port = 19050;
        cfg.network.http_tunnel_port = 19080;
        cfg.network.control_port = 19051;
        cfg.network.dns_port = 5353;
        cfg.network.proxy_type = "Socks5Proxy".to_string();
        cfg.network.proxy_address = "127.0.0.1:1080".to_string();
        cfg.network.bridges = vec!["obfs4 1.2.3.4:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into()];

        apply_network_preset_max_security(&mut cfg);
        assert_eq!(cfg.network.connection_padding, AutoBool::Enabled);
        assert!(!cfg.network.reduced_connection_padding);
        assert!(!cfg.network.reduced_circuit_padding);
        assert!(cfg.network.socks_isolate_dest_addr);
        assert!(cfg.network.socks_isolate_dest_port);
        assert!(cfg.network.socks_isolate_client_protocol);
        assert!(cfg.network.safe_socks);
        assert!(!cfg.network.client_use_ipv6);
        assert_eq!(cfg.network.reject_plaintext_ports, "23,109,110,143");
        assert!(cfg.lists.vanguards_lite_enabled);
        assert!(!cfg.scanner.allow_scan_with_bridges);
        // Preserved fields
        assert_eq!(cfg.network.socks_port, 19050);
        assert_eq!(cfg.network.dns_port, 5353);
        assert_eq!(cfg.network.proxy_address, "127.0.0.1:1080");
        assert_eq!(cfg.network.bridges.len(), 1);

        apply_network_preset_default(&mut cfg);
        assert!(cfg.network.hardware_accel);
        assert_eq!(cfg.network.connection_padding, AutoBool::Auto);
        assert!(!cfg.network.socks_isolate_dest_addr);
        assert!(!cfg.network.safe_socks);
        assert!(cfg.network.client_use_ipv6);
        assert!(cfg.network.reject_plaintext_ports.is_empty());
        assert_eq!(cfg.network.socks_port, 19050);
        assert_eq!(cfg.network.bridges.len(), 1);
    }
}

#[cfg(test)]
mod dead_setting_tests {
    use std::path::Path;

    fn sources(dir: &Path, out: &mut Vec<(String, String)>) {
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                sources(&p, out);
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push((p.file_name().unwrap().to_string_lossy().into_owned(), std::fs::read_to_string(&p).unwrap()));
            }
        }
    }

    /// The settings (`cfg.group.name`) some control can change.
    fn edited(src: &str) -> Vec<String> {
        src.split("&mut cfg.")
            .skip(1)
            .filter_map(|r| {
                let path: String = r.chars().take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '.').collect();
                path.split('.').nth(1).map(str::to_string)
            })
            .collect()
    }

    /// A control that only stores its value does nothing for the user.
    #[test]
    fn every_setting_with_a_control_is_read_somewhere() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let mut files = Vec::new();
        for c in ["tcp-core/src", "tcp-gui/src", "tcp-win32/src"] {
            sources(&root.join(c), &mut files);
        }
        files.retain(|(n, _)| !n.starts_with("i18n"));
        for (_, s) in files.iter_mut().filter(|(n, _)| n == "config.rs") {
            // Limiting a value to its range is not a use of it.
            let at = s.find("pub fn sanitize(&mut self)").unwrap();
            let end = at + s[at..].find("\n    }").unwrap();
            s.replace_range(at..end, "");
        }
        let mut names: Vec<String> = files.iter().flat_map(|(_, s)| edited(s)).collect();
        names.sort();
        names.dedup();
        assert!(names.len() > 50, "the scan finds the controls");
        let read = |name: &str| {
            files.iter().any(|(_, s)| {
                s.match_indices(name).any(|(i, _)| {
                    let (before, after) = (&s[..i], &s[i + name.len()..]);
                    let whole = before.ends_with('.') && !after.starts_with(|c: char| c.is_alphanumeric() || c == '_');
                    let line = &before[before.rfind('\n').map_or(0, |n| n + 1)..];
                    let path = line.rfind(|c: char| !(c.is_alphanumeric() || c == '_' || c == '.')).map_or("", |n| &line[..=n]);
                    let set = after.trim_start().starts_with('=') && !after.trim_start().starts_with("==");
                    whole && !path.ends_with("&mut ") && !set
                })
            })
        };
        let dead: Vec<&String> = names.iter().filter(|n| !read(n)).collect();
        assert!(dead.is_empty(), "stored but never read: {dead:?}");
    }
}

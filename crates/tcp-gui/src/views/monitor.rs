use crate::i18n::Texts;
use crate::theme_win11::FluentPalette;
use crate::views::icons::{
    colored_icon_text, country_coords, country_group_contains, country_name,
    draw_country_flag, draw_ellipsis_button, draw_flat_menu_button, draw_flat_tool_button,
    draw_list_assign_chip, draw_router_flag_badges, draw_world_map_background, paint_country_flag,
    paint_favorite_star, paint_wifi_signal, project_lon_lat, signal_bars_label, ToolIcon,
    COL_MIDDLE,
};
use crate::widgets::HelpHint;
use crate::widgets::{
    fluent_button, fluent_card, fluent_card_divider, fluent_checkbox, fluent_combobox_popup_area,
    fluent_confirm_dialog, fluent_content_dialog, fluent_dropdown, fluent_flat_text_button,
    fluent_flat_text_button_sized, fluent_menu_item, fluent_popup_below, fluent_primary_button,
    fluent_setting_edit_row, fluent_setting_expander_row, fluent_setting_toggle_row,
    fluent_slide_down_popup_area, fluent_subcard_divider, fluent_text_edit,
    remaining_viewport_height, row_label_sized,
};
use egui::{Color32, Id, RichText, Stroke, Ui};
use egui_extras::{Column, TableBuilder};
use egui_plot::{GridInput, GridMark, Line, Plot, PlotBounds, PlotPoint, PlotPoints};
use std::collections::{BTreeSet, HashMap};
use tcp_core::config::{
    AutoSelectPriority, ListsConfig, ScannerConfig, ServerMode, TorReleaseChannel,
};
use tcp_core::metrics::{
    aggregate_as_url, aggregate_country_url, exonerator_url, fingerprint_to_hex40,
    relay_details_url, relay_search_as_url, relay_search_country_url, relay_search_family_url,
    relay_search_url, OnionooRelayIntel,
};
use tcp_core::models::{
    CircuitInfo, RouterFlags, RouterInfo, StreamInfo, TorProcessState, TrafficHistory,
};
use tcp_core::tools::{ExitCountryQuality, GuardResetKind, SafeRelayGroups};
use tcp_core::version_check::VersionCheckResult;

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

fn format_uptime(secs: u64) -> String {
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    format!("{h:02}:{m:02}:{s:02}")
}

fn centered_row_widget<R>(ui: &mut Ui, row_h: f32, add: impl FnOnce(&mut Ui) -> R) -> R {
    ui.allocate_ui_with_layout(
        egui::vec2(0.0, row_h),
        egui::Layout::left_to_right(egui::Align::Center),
        add,
    )
    .inner
}

/// The role filter of the Relays table (one choice; the search covers the rest).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RelayRoleFilter {
    #[default]
    All,
    Guard,
    /// Neither guard nor exit.
    Middle,
    Exit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// What a relay scan (alive check / Ping) covers. Only entry relays are ever scanned:
/// they are the only relays this computer connects to directly, so only their reach
/// and latency mean something, and probing others would only show the connections
/// to the network (see the scanner settings).
pub enum ScanMode {
    /// Every relay with the Guard flag, highest bandwidth first.
    Guards,
    /// The entries in use: the entry list, the recommended guards and the first hop
    /// of the current circuits.
    InUse,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitSortBy {
    Id,
    Status,
    Flags,
    DlDesc,
    UlDesc,
    StreamsDesc,
}

/// The selected circuit after the circuit list changed: a locked one stays locked while
/// Tor still has it, even when the view or search hides it; once it is gone the lock is
/// released. Returns whether the selection was dropped.
pub(crate) fn release_lost_selection(
    selected: &mut Option<String>,
    locked: &mut bool,
    exists: impl Fn(&str) -> bool,
    shown: impl Fn(&str) -> bool,
) -> bool {
    let drop = selected.as_deref().is_some_and(|id| !exists(id) || (!*locked && !shown(id)));
    if drop {
        *selected = None;
    }
    if selected.is_none() {
        *locked = false;
    }
    drop
}

/// Which circuits the circuit list shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CircuitView {
    /// Circuits carrying connections now (with the other legs of their Conflux set).
    #[default]
    Active,
    /// General and Conflux circuits, including the ones Tor built ahead of use.
    Browsing,
    /// Onion-service circuits (visiting, serving, vanguards).
    Onion,
    /// Every circuit, with Tor's internal ones (directory, tests, padding…).
    All,
}

impl CircuitView {
    const ALL: [CircuitView; 4] = [Self::Active, Self::Browsing, Self::Onion, Self::All];

    fn label_key(self) -> &'static str {
        match self {
            Self::Active => "monitor.circuits.view_active",
            Self::Browsing => "monitor.circuits.view_browsing",
            Self::Onion => "monitor.circuits.view_onion",
            Self::All => "monitor.circuits.view_all",
        }
    }
}

pub(crate) fn circuit_is_browsing(c: &CircuitInfo) -> bool {
    let p = c.purpose.to_ascii_uppercase();
    p == "GENERAL" || p.starts_with("CONFLUX")
}

fn circuit_is_onion(c: &CircuitInfo) -> bool {
    c.purpose.to_ascii_uppercase().starts_with("HS_")
}

/// Ids of the circuits carrying connections: those with streams, and the other legs of
/// their Conflux set (Conflux circuits ending at the same exit: Tor does not report the
/// set itself).
pub(crate) fn active_circuit_ids<'a>(circuits: &'a [CircuitInfo], streams: &[StreamInfo]) -> std::collections::HashSet<&'a str> {
    let mut ids: std::collections::HashSet<&str> = circuits
        .iter()
        .filter(|c| streams.iter().any(|s| s.circuit_id == c.id))
        .map(|c| c.id.as_str())
        .collect();
    let is_conflux = |c: &CircuitInfo| c.purpose.to_ascii_uppercase().starts_with("CONFLUX");
    let exits: std::collections::HashSet<&str> = circuits
        .iter()
        .filter(|c| ids.contains(c.id.as_str()) && is_conflux(c))
        .filter_map(|c| c.hops.last().map(|h| h.fingerprint.trim_start_matches('$')))
        .filter(|fp| !fp.is_empty())
        .collect();
    for c in circuits {
        if is_conflux(c) && c.hops.last().is_some_and(|h| exits.contains(h.fingerprint.trim_start_matches('$'))) {
            ids.insert(c.id.as_str());
        }
    }
    ids
}

/// The circuits that share one entry, as listed on the Circuits page.
struct CircuitGroup<'a> {
    /// Fingerprint of the entry; empty for one-hop circuits (they have no guard).
    key: String,
    nickname: &'a str,
    circuits: Vec<&'a CircuitInfo>,
    streams: usize,
    collapsed: bool,
}

/// The entry a circuit is grouped under: its first hop, or nothing for one-hop circuits.
fn circuit_entry_key(c: &CircuitInfo) -> String {
    if c.hops.len() < 2 {
        return String::new();
    }
    c.hops[0].fingerprint.trim_start_matches('$').to_ascii_uppercase()
}

/// The exit of a Conflux leg (the legs of one set share it); `None` for other circuits.
fn conflux_exit(c: &CircuitInfo) -> Option<&str> {
    if !c.purpose.to_ascii_uppercase().starts_with("CONFLUX") {
        return None;
    }
    c.hops.last().map(|h| h.fingerprint.trim_start_matches('$')).filter(|fp| !fp.is_empty())
}

/// Heading of a group of circuits: the entry, its country, how many circuits and
/// connections it carries. Returns whether it was clicked (fold / unfold).
fn draw_circuit_group_header(ui: &mut Ui, palette: &FluentPalette, routers: &[RouterInfo], g: &CircuitGroup<'_>) -> bool {
    let router = if g.key.is_empty() { None } else { find_router(routers, &g.key, g.nickname) };
    let inner = egui::Frame::NONE
        .fill(palette.bg_card.gamma_multiply(0.6))
        .corner_radius(egui::CornerRadius::same(6))
        .inner_margin(egui::Margin::symmetric(10, 5))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                let (chev, _) = ui.allocate_exact_size(egui::vec2(16.0, 18.0), egui::Sense::hover());
                let exp_t = crate::motion::spring_bool(
                    ui.ctx(),
                    Id::new(("circ_grp_exp", g.key.as_str(), g.nickname)),
                    !g.collapsed,
                );
                crate::motion::paint_morph_chevron(
                    ui.painter(),
                    chev.center(),
                    4.0,
                    2.0,
                    exp_t,
                    palette.text_secondary,
                );
                let plain = |ui: &mut Ui, rt: RichText| {
                    ui.add(egui::Label::new(rt).selectable(false));
                };
                if g.key.is_empty() {
                    plain(ui, RichText::new(crate::i18n::tr("monitor.circuits.group_other")).strong());
                } else {
                    let role = if router.is_some() { "monitor.circuits.group_entry" } else { "monitor.circuits.group_bridge" };
                    plain(ui, RichText::new(crate::i18n::tr(role)).size(12.0).color(palette.text_secondary));
                    plain(ui, RichText::new(if g.nickname.is_empty() { &g.key[..g.key.len().min(8)] } else { g.nickname }).strong());
                    if let Some(r) = router {
                        if !r.country_code.is_empty() {
                            draw_country_flag(ui, &r.country_code);
                            plain(ui, RichText::new(country_name(&r.country_code)).size(12.0).color(palette.text_secondary));
                        }
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    plain(
                        ui,
                        RichText::new(crate::trf!("monitor.circuits.group_counts", c = g.circuits.len(), s = g.streams))
                            .size(12.0)
                            .color(palette.text_secondary),
                    );
                });
            });
        });
    let resp = ui.interact(inner.response.rect, Id::new(("circ_group_head", &g.key)), egui::Sense::click());
    if resp.hovered() {
        ui.painter().rect_stroke(inner.response.rect, 6.0, Stroke::new(1.0_f32, palette.border_subtle), egui::StrokeKind::Inside);
    }
    ui.add_space(4.0);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked()
}

/// Whether a circuit matches the search text: its number, purpose, or any hop's
/// nickname, fingerprint, address or country (every word must match).
fn circuit_matches(c: &CircuitInfo, routers: &[RouterInfo], q: &str) -> bool {
    let mut hay = format!("#{} {} {}", c.id, c.purpose, circuit_purpose_detail(&c.purpose)).to_lowercase();
    for h in &c.hops {
        hay.push(' ');
        hay.push_str(&h.nickname.to_lowercase());
        hay.push(' ');
        hay.push_str(&h.fingerprint.trim_start_matches('$').to_lowercase());
        if let Some(r) = find_router(routers, &h.fingerprint, &h.nickname) {
            if let Some(ip) = r.ipv4 {
                hay.push(' ');
                hay.push_str(&ip.to_string());
            }
            if let Some(ip) = r.ipv6 {
                hay.push(' ');
                hay.push_str(&ip.to_string());
            }
            hay.push(' ');
            hay.push_str(&r.country_code.to_lowercase());
            hay.push(' ');
            hay.push_str(&country_name(&r.country_code).to_lowercase());
        }
    }
    q.split_whitespace().all(|w| hay.contains(w))
}


fn ip_to_cidr(ip: std::net::IpAddr, prefix: u8) -> String {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            match prefix {
                24 => format!("{}.{}.{}.0/24", o[0], o[1], o[2]),
                16 => format!("{}.{}.0.0/16", o[0], o[1]),
                8 => format!("{}.0.0.0/8", o[0]),
                _ => format!("{v4}/{prefix}"),
            }
        }
        std::net::IpAddr::V6(v6) => format!("{v6}/{prefix}"),
    }
}

fn add_to_node_list_entry(list: &mut Vec<String>, entry: &str) -> bool {
    let norm = entry.trim();
    if norm.is_empty() {
        return false;
    }
    let clean = norm.trim_start_matches('$');
    if !list
        .iter()
        .any(|x| x.trim_start_matches('$').eq_ignore_ascii_case(clean))
    {
        list.push(norm.to_string());
        true
    } else {
        false
    }
}

fn remove_matching_from_list(list: &mut Vec<String>, candidates: &[String]) -> bool {
    let before = list.len();
    list.retain(|item| {
        let ic = item.trim().trim_start_matches('$');
        !candidates
            .iter()
            .any(|c| c.trim().trim_start_matches('$').eq_ignore_ascii_case(ic))
    });
    list.len() != before
}

fn render_change_node_list_submenu(
    ui: &mut Ui,
    r: &RouterInfo,
    lists: &mut ListsConfig,
    lists_mode_active: bool,
    guard_allowed: bool,
    on_lists_changed: &mut bool,
) {
    let fp = r.fingerprint.trim_start_matches('$').to_string();
    let fp_dollar = format!("${fp}");
    let can_guard = r.flags.contains(RouterFlags::GUARD);
    let can_mid = !r.is_bridge && !r.flags.contains(RouterFlags::BRIDGE);
    let can_exit = r.flags.contains(RouterFlags::EXIT);

    let mut candidates = vec![fp_dollar.clone(), fp.clone()];
    if let Some(ip) = r.ipv4 {
        candidates.push(ip.to_string());
        candidates.push(ip_to_cidr(ip, 24));
        candidates.push(ip_to_cidr(ip, 16));
        candidates.push(ip_to_cidr(ip, 8));
    }
    if !r.country_code.is_empty() {
        candidates.push(format!("{{{}}}", r.country_code.to_ascii_lowercase()));
        candidates.push(format!("{{{}}}", r.country_code.to_ascii_uppercase()));
    }

    let list_submenu = |ui: &mut Ui,
                        title: &str,
                        target_list: &mut Vec<String>,
                        allow_fp: bool,
                        on_lists_changed: &mut bool| {
        ui.menu_button(title, |ui| {
            if allow_fp {
                let already = has_list_fp(target_list, &fp);
                let lbl = crate::ident::shortest(&crate::trf!("monitor.change_node_list_submenu.item_fingerprint", fp = fp));
                let lbl = crate::ident::job(
                    &lbl,
                    &egui::TextStyle::Button.resolve(ui.style()),
                    ui.visuals().widgets.inactive.text_color(),
                    ui.visuals().selection.bg_fill,
                );
                if ui
                    .add_enabled(!already, egui::Button::new(lbl))
                    .on_hover_text(&fp)
                    .clicked()
                {
                    if add_to_node_list_entry(target_list, &fp_dollar) {
                        *on_lists_changed = true;
                    }
                    ui.close_menu();
                }
            }
            if let Some(ip) = r.ipv4 {
                let ip_s = ip.to_string();
                let already_ip = target_list.iter().any(|x| x.eq_ignore_ascii_case(&ip_s));
                let lbl = crate::trf!("monitor.change_node_list_submenu.item_ip", ip = ip_s);
                if ui
                    .add_enabled(!already_ip, egui::Button::new(lbl))
                    .clicked()
                {
                    if add_to_node_list_entry(target_list, &ip_s) {
                        *on_lists_changed = true;
                    }
                    ui.close_menu();
                }
                ui.separator();
                for prefix in [24u8, 16, 8] {
                    let cidr = ip_to_cidr(ip, prefix);
                    let already_c = target_list.iter().any(|x| x.eq_ignore_ascii_case(&cidr));
                    let lbl = crate::trf!(
                        "monitor.change_node_list_submenu.item_cidr",
                        class = crate::i18n::tr(match prefix {
                            24 => "monitor.change_node_list_submenu.class_c",
                            16 => "monitor.change_node_list_submenu.class_b",
                            _ => "monitor.change_node_list_submenu.class_a",
                        }),
                        cidr = cidr
                    );
                    if ui.add_enabled(!already_c, egui::Button::new(lbl)).clicked() {
                        if add_to_node_list_entry(target_list, &cidr) {
                            *on_lists_changed = true;
                        }
                        ui.close_menu();
                    }
                }
            }
            if !r.country_code.is_empty() {
                ui.separator();
                let cc_tag = format!("{{{}}}", r.country_code.to_ascii_lowercase());
                let lbl = crate::trf!(
                    "monitor.change_node_list_submenu.item_country",
                    name = country_name(&r.country_code),
                    cc = r.country_code.to_ascii_uppercase()
                );
                let already_cc = target_list.iter().any(|x| x.eq_ignore_ascii_case(&cc_tag));
                if ui
                    .add_enabled(!already_cc, egui::Button::new(lbl))
                    .clicked()
                {
                    if add_to_node_list_entry(target_list, &cc_tag) {
                        *on_lists_changed = true;
                    }
                    ui.close_menu();
                }
            }
        });
    };

    // Most common action first: never use this relay again.
    list_submenu(
        ui,
        crate::i18n::tr("monitor.change_node_list_submenu.exclude_this_relay"),
        &mut lists.exclude_nodes,
        true,
        on_lists_changed,
    );
    let in_lists: Vec<&str> = [
        (
            &lists.entry_nodes,
            "monitor.change_node_list_submenu.entry_guard",
        ),
        (
            &lists.middle_nodes,
            "monitor.change_node_list_submenu.middle",
        ),
        (&lists.exit_nodes, "monitor.change_node_list_submenu.exit"),
        (
            &lists.exclude_nodes,
            "monitor.change_node_list_submenu.excluded",
        ),
    ]
    .iter()
    .filter(|(l, _)| {
        l.iter()
            .any(|x| candidates.iter().any(|c| c.eq_ignore_ascii_case(x)))
    })
    .map(|(_, k)| crate::i18n::tr(k))
    .collect();
    // Only offered when this relay (its fingerprint, IP, subnet or country) is already
    // in some list; names the lists so it is not confused with "Exclude".
    if !in_lists.is_empty()
        && ui
            .button(crate::trf!(
                "monitor.change_node_list_submenu.remove_from_lists_named",
                lists = in_lists.join(crate::i18n::tr("settings.filter.text"))
            ))
            .clicked()
    {
        let mut changed = false;
        changed |= remove_matching_from_list(&mut lists.entry_nodes, &candidates);
        changed |= remove_matching_from_list(&mut lists.middle_nodes, &candidates);
        changed |= remove_matching_from_list(&mut lists.exit_nodes, &candidates);
        changed |= remove_matching_from_list(&mut lists.exclude_nodes, &candidates);
        if changed {
            *on_lists_changed = true;
        }
        ui.close_menu();
    }
    // Pinning specific relays narrows the choice Tor has, so it sits one level deeper.
    // Without the advanced mode the node lists are not edited by hand: not offered.
    if !crate::widgets::node_advanced(ui.ctx()) {
        return;
    }
    if can_guard || can_mid || can_exit {
        ui.menu_button(
            crate::i18n::tr("monitor.change_node_list_submenu.add_to_selection_lists"),
            |ui| {
                if can_guard {
                    ui.add_enabled_ui(guard_allowed, |ui| {
                        list_submenu(
                            ui,
                            crate::i18n::tr("monitor.change_node_list_submenu.entry_guard"),
                            &mut lists.entry_nodes,
                            true,
                            on_lists_changed,
                        );
                    });
                }
                if can_mid {
                    ui.add_enabled_ui(lists_mode_active, |ui| {
                        list_submenu(
                            ui,
                            crate::i18n::tr("monitor.change_node_list_submenu.middle"),
                            &mut lists.middle_nodes,
                            true,
                            on_lists_changed,
                        );
                    });
                }
                if can_exit {
                    ui.add_enabled_ui(lists_mode_active, |ui| {
                        list_submenu(
                            ui,
                            crate::i18n::tr("monitor.change_node_list_submenu.exit"),
                            &mut lists.exit_nodes,
                            true,
                            on_lists_changed,
                        );
                    });
                }
            },
        );
    }
}

#[derive(Debug, Clone)]
pub enum OnionooFetchState {
    Loading,
    Loaded(Box<OnionooRelayIntel>),
    Error(String),
}

fn relay_metrics_url(r: &RouterInfo) -> String {
    if let Some(hex40) = fingerprint_to_hex40(&r.fingerprint) {
        relay_details_url(&hex40)
    } else if let Some(ip) = r.ipv4 {
        relay_search_url(&ip.to_string())
    } else {
        relay_search_url(&r.nickname)
    }
}

fn render_relay_ops_submenu(
    ui: &mut Ui,
    routers: &[&RouterInfo],
    on_scan_fps: &mut Option<(Vec<String>, bool, bool)>,
) {
    let guard_fps: Vec<String> = routers
        .iter()
        .filter(|r| r.flags.contains(RouterFlags::GUARD) && !r.fingerprint.is_empty())
        .map(|r| r.fingerprint.clone())
        .collect();
    let count_suffix = if guard_fps.len() > 1 {
        format!(" ({})", guard_fps.len())
    } else {
        String::new()
    };
    ui.menu_button(
        crate::i18n::tr("monitor.relay_ops_submenu.relay_operations"),
        |ui| {
            if let Some(r) = routers.first() {
                ui.menu_button(
                    crate::i18n::tr("monitor.relay_ops_submenu.tor_metrics_lookup"),
                    |ui| {
                        if ui
                            .button(crate::i18n::tr(
                                "monitor.relay_ops_submenu.relay_details_details",
                            ))
                            .clicked()
                        {
                            crate::widgets::open_link(ui.ctx(), relay_metrics_url(r));
                            ui.close_menu();
                        }
                        if let Some(hex40) = fingerprint_to_hex40(&r.fingerprint) {
                            if ui
                                .button(crate::i18n::tr(
                                    "monitor.relay_ops_submenu.same_family_search_family",
                                ))
                                .clicked()
                            {
                                crate::widgets::open_link(
                                    ui.ctx(),
                                    relay_search_family_url(&hex40),
                                );
                                ui.close_menu();
                            }
                        }
                        if let Some(ip) = r.ipv4 {
                            if ui
                                .button(crate::i18n::tr(
                                    "monitor.relay_ops_submenu.search_by_ip_search_ip",
                                ))
                                .clicked()
                            {
                                crate::widgets::open_link(
                                    ui.ctx(),
                                    relay_search_url(&ip.to_string()),
                                );
                                ui.close_menu();
                            }
                            if ui
                                .button(crate::i18n::tr(
                                    "monitor.relay_ops_submenu.exonerator_exit_history",
                                ))
                                .clicked()
                            {
                                crate::widgets::open_link(
                                    ui.ctx(),
                                    exonerator_url(&ip.to_string(), None),
                                );
                                ui.close_menu();
                            }
                        }
                        if !r.country_code.is_empty()
                            && ui
                                .button(crate::i18n::tr(
                                    "monitor.relay_ops_submenu.all_relays_country_search_country",
                                ))
                                .clicked()
                        {
                            crate::widgets::open_link(
                                ui.ctx(),
                                relay_search_country_url(&r.country_code),
                            );
                            ui.close_menu();
                        }
                    },
                );
            }
            if !guard_fps.is_empty() {
                if !routers.is_empty() {
                    ui.separator();
                }
                if ui
                    .button(crate::trf!(
                        "monitor.relay_ops_submenu.measure_ping",
                        count_suffix = count_suffix
                    ))
                    .clicked()
                {
                    *on_scan_fps = Some((guard_fps.clone(), false, true));
                    ui.close_menu();
                }
                if ui
                    .button(crate::trf!(
                        "monitor.relay_ops_submenu.check_liveness",
                        count_suffix = count_suffix
                    ))
                    .clicked()
                {
                    *on_scan_fps = Some((guard_fps.clone(), true, false));
                    ui.close_menu();
                }
            }
        },
    );
}

fn draw_uptime_sparkline(ui: &mut Ui, palette: &FluentPalette, samples: &[f32]) {
    if samples.is_empty() {
        return;
    }
    let avg = (samples.iter().copied().sum::<f32>() / samples.len() as f32) * 100.0;
    ui.horizontal(|ui| {
        let desired = egui::vec2(220.0, 26.0);
        let (rect, _resp) = ui.allocate_exact_size(desired, egui::Sense::hover());
        if ui.is_rect_visible(rect) {
            let p = ui.painter();
            p.rect_filled(rect, egui::CornerRadius::same(4), palette.bg_window);
            p.rect_stroke(
                rect,
                egui::CornerRadius::same(4),
                Stroke::new(1.0_f32, palette.border_subtle),
                egui::StrokeKind::Middle,
            );
            let inner = rect.shrink2(egui::vec2(4.0, 4.0));
            let n = samples.len();
            if n == 1 {
                let y = inner.bottom() - samples[0].clamp(0.0, 1.0) * inner.height();
                p.line_segment(
                    [egui::pos2(inner.left(), y), egui::pos2(inner.right(), y)],
                    Stroke::new(1.5_f32, palette.status_ok),
                );
            } else {
                let pts: Vec<egui::Pos2> = samples
                    .iter()
                    .enumerate()
                    .map(|(i, v)| {
                        let x = inner.left() + (i as f32 / (n - 1) as f32) * inner.width();
                        let y = inner.bottom() - v.clamp(0.0, 1.0) * inner.height();
                        egui::pos2(x, y)
                    })
                    .collect();
                p.add(egui::Shape::line(
                    pts,
                    Stroke::new(1.5_f32, palette.status_ok),
                ));
            }
        }
        ui.label(
            RichText::new(crate::trf!(
                "monitor.uptime_sparkline.average_samples",
                avg = format!("{:.1}", avg),
                a0 = samples.len()
            ))
            .size(12.0)
            .color(palette.text_secondary),
        );
    });
}

#[allow(clippy::too_many_arguments)]
fn render_inspected_relay_card(
    ui: &mut Ui,
    palette: &FluentPalette,
    routers: &[RouterInfo],
    inspected_relay: &mut Option<String>,
    onionoo_state: Option<&OnionooFetchState>,
    on_retry_onionoo: &mut bool,
    enable_onionoo_api: bool,
    card_salt: &str,
) {
    if !enable_onionoo_api {
        return;
    }

    let exp_id = Id::new(("onionoo_card_expanded", card_salt));
    let mut expanded = crate::widgets::fold_get(ui.ctx(), &crate::widgets::fold_key(exp_id), false);
    let card_hov_id = Id::new(("onionoo_card_hov", card_salt));
    let was_card_hov = ui
        .ctx()
        .data(|d| d.get_temp::<bool>(card_hov_id).unwrap_or(false));
    let row_hover_t = crate::motion::animate_bool_ease_in_out(
        ui.ctx(),
        Id::new(("onionoo_card_row_h", card_salt)),
        was_card_hov,
    );
    let exp_t = crate::motion::spring_bool(
        ui.ctx(),
        Id::new(("onionoo_card_exp_anim", card_salt)),
        expanded,
    );

    let fp_opt = inspected_relay.clone();
    let hex40 = fp_opt.as_deref().and_then(fingerprint_to_hex40);
    let r_opt = fp_opt
        .as_deref()
        .and_then(|fp| find_router(routers, fp, ""));

    fluent_card(ui, palette, |ui| {
        let mut inner_btn_clicked = false;
        let mut inner_btn_hovered = false;
        let bg_slot = ui.painter().add(egui::Shape::Noop);
        let hdr_rect_id = Id::new(("onionoo_hdr_rect", card_salt));
        let prev_hdr_rect = ui
            .ctx()
            .data(|d| d.get_temp::<egui::Rect>(hdr_rect_id))
            .unwrap_or_else(|| {
                egui::Rect::from_min_size(ui.cursor().min, egui::vec2(ui.available_width(), 44.0))
            });
        // Register header click BEFORE child retry button so button sits on top in hit-testing.
        let hdr_click = ui.interact(
            prev_hdr_rect,
            Id::new(("onionoo_card_click", card_salt)),
            egui::Sense::click(),
        );
        crate::widgets::suppress_press_feedback(ui.ctx(), hdr_click.id);

        let hdr_resp = ui.scope(|ui| {
            let mut hdr_btn_clicked = false;
            let mut hdr_btn_hovered = false;

            // Header row (animated chevron matching Win11 expander)
            ui.horizontal(|ui| {
                ui.label(RichText::new(crate::i18n::tr("monitor.inspected_relay_card.onionoo_relay_info")).strong().size(14.5));

                if let Some(ref fp) = fp_opt {
                    ui.separator();
                    if let Some(r) = r_opt {
                        if !r.country_code.is_empty() {
                            draw_country_flag(ui, &r.country_code);
                        }
                    }
                    let nick = r_opt
                        .map(|r| r.nickname.as_str())
                        .or(match onionoo_state {
                            Some(OnionooFetchState::Loaded(intel)) if !intel.nickname.is_empty() => {
                                Some(intel.nickname.as_str())
                            }
                            _ => None,
                        })
                        .unwrap_or(fp.as_str());
                    ui.label(RichText::new(nick).strong().color(palette.accent));
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let (chev_rect, _) = ui.allocate_exact_size(egui::vec2(28.0, 20.0), egui::Sense::hover());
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
                });
            });

            // Fixed single-line height summary row so Loading -> Loaded never changes collapsed height
            ui.add_space(4.0);
            ui.allocate_ui_with_layout(
                egui::vec2(ui.available_width(), 20.0),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    if fp_opt.is_some() {
                        match onionoo_state {
                            None | Some(OnionooFetchState::Loading) => {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(crate::i18n::tr("monitor.inspected_relay_card.loading_as_first_seen_uptime_data"))
                                            .size(12.5)
                                            .color(palette.text_secondary),
                                    )
                                    .truncate(),
                                );
                            }
                            Some(OnionooFetchState::Error(err))
                                if err == crate::i18n::tr("app.onionoo.bridge_not_listed")
                                    || err == crate::i18n::tr("app.onionoo.not_in_list") =>
                            {
                                ui.add(
                                    egui::Label::new(RichText::new(err).size(12.5).color(palette.text_secondary)).truncate(),
                                );
                            }
                            Some(OnionooFetchState::Error(err)) => {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(crate::trf!("monitor.inspected_relay_card.onionoo_lookup_failed", err = err))
                                            .size(12.5)
                                            .color(palette.status_warn),
                                    )
                                    .truncate(),
                                );
                                let r_btn = fluent_flat_text_button_sized(
                                    ui,
                                    palette,
                                    Id::new(("onionoo_retry_btn", card_salt)),
                                    Some("🔄"),
                                    crate::i18n::tr("monitor.inspected_relay_card.retry"),
                                    12.0,
                                );
                                if r_btn.hovered()
                                    || (!crate::widgets::hover_blocked_by_popup(ui)
                                        && ui.rect_contains_pointer(r_btn.rect))
                                {
                                    hdr_btn_hovered = true;
                                }
                                if r_btn.clicked() {
                                    *on_retry_onionoo = true;
                                    hdr_btn_clicked = true;
                                }
                            }
                            Some(OnionooFetchState::Loaded(intel)) => {
                                let as_txt = match (intel.as_number.as_deref(), intel.as_name.as_deref()) {
                                    (Some(a), Some(n)) if !n.is_empty() => format!("{a} · {n}"),
                                    (Some(a), _) => a.to_string(),
                                    (_, Some(n)) if !n.is_empty() => n.to_string(),
                                    _ => "-".to_string(),
                                };
                                let first_seen = intel
                                    .first_seen
                                    .as_deref()
                                    .and_then(|s| s.split_whitespace().next())
                                    .unwrap_or("-");
                                let uptime_txt = if intel.uptime_1_month.is_empty() {
                                    "-".to_string()
                                } else {
                                    let avg = (intel.uptime_1_month.iter().copied().sum::<f32>()
                                        / intel.uptime_1_month.len() as f32)
                                        * 100.0;
                                    format!("{avg:.1}%")
                                };
                                let ver_badge = match intel.recommended_version {
                                    Some(true) => (crate::i18n::tr("monitor.inspected_relay_card.recommended_version"), palette.status_ok),
                                    Some(false) => (crate::i18n::tr("monitor.inspected_relay_card.not_recommended_version"), palette.status_warn),
                                    None => ("-", palette.text_secondary),
                                };
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(crate::trf!("monitor.inspected_relay_card.as_first_seen_1_month_uptime", as_txt = as_txt, first_seen = first_seen, uptime_txt = uptime_txt))
                                        .size(12.5),
                                    )
                                    .truncate(),
                                );
                                ui.label(RichText::new(ver_badge.0).size(12.5).color(ver_badge.1));
                            }
                        }
                    } else {
                        ui.add(
                            egui::Label::new(
                                RichText::new(crate::i18n::tr("monitor.inspected_relay_card.click_any_relay_row_below_see"))
                                    .size(12.5)
                                    .color(palette.text_secondary),
                            )
                            .truncate(),
                        );
                    }
                },
            );
            (hdr_btn_clicked, hdr_btn_hovered)
        });

        let (hdr_btn_clicked, hdr_btn_hovered) = hdr_resp.inner;
        let hdr_rect = hdr_resp.response.rect;
        ui.ctx().data_mut(|d| d.insert_temp(hdr_rect_id, hdr_rect));
        let body_t = crate::widgets::fold_anim_progress(ui.ctx(), exp_id, expanded);
        let visual_open = expanded || body_t > 0.01;
        let div_y = hdr_rect.bottom() + 10.0;
        let full_hdr_rect = egui::Rect::from_min_max(
            egui::pos2(hdr_rect.left() - 14.0, hdr_rect.top() - 14.0),
            egui::pos2(
                hdr_rect.right() + 14.0,
                if visual_open { div_y } else { hdr_rect.bottom() + 14.0 },
            ),
        );
        let hovered_now = hdr_click.hovered() && !hdr_btn_hovered;
        let pressed_now = hdr_click.is_pointer_button_down_on() && !hdr_btn_hovered;
        ui.ctx()
            .data_mut(|d| d.insert_temp(card_hov_id, hovered_now));
        if row_hover_t > 0.01 || pressed_now {
            let bg = if pressed_now {
                if palette.dark {
                    Color32::from_black_alpha(46)
                } else {
                    crate::theme_win11::rgba(255, 255, 255, 80)
                }
            } else if palette.dark {
                crate::theme_win11::rgba(255, 255, 255, (14.0 * row_hover_t) as u8)
            } else {
                crate::theme_win11::rgba(0, 0, 0, (12.0 * row_hover_t) as u8)
            };
            let cr = if visual_open {
                egui::CornerRadius {
                    nw: 8,
                    ne: 8,
                    sw: 0,
                    se: 0,
                }
            } else {
                egui::CornerRadius::same(8)
            };
            ui.painter().set(
                bg_slot,
                egui::Shape::rect_filled(full_hdr_rect, cr, bg),
            );
        }
        if visual_open {
            let cut_col = if palette.dark {
                Color32::from_rgb(20, 20, 20)
            } else {
                Color32::from_rgb(228, 228, 228)
            }
            .gamma_multiply(body_t.clamp(0.0, 1.0));
            ui.painter().line_segment(
                [
                    egui::pos2(full_hdr_rect.left(), div_y + 1.0),
                    egui::pos2(full_hdr_rect.right(), div_y + 1.0),
                ],
                Stroke::new(2.0_f32, cut_col),
            );
        }
        if hovered_now {
            hdr_click
                .clone()
                .on_hover_cursor(egui::CursorIcon::PointingHand)
                .on_hover_text(if expanded {
                    crate::i18n::tr("monitor.inspected_relay_card.click_collapse_details")
                } else {
                    crate::i18n::tr("monitor.inspected_relay_card.click_show_full_details")
                });
        }
        if !hdr_btn_clicked && hdr_click.clicked() {
            expanded = !expanded;
            crate::widgets::fold_set(ui.ctx(), &crate::widgets::fold_key(exp_id), expanded);
        }
        if body_t > 0.01 {
            ui.add_space((12.0 - ui.spacing().item_spacing.y).max(2.0) * body_t);
        }

        crate::widgets::animated_fold_body(ui, exp_id, expanded, |ui| {
            ui.add_space(2.0);
            // Expanded details are shown in full (no inner scroll area); the page scrolls.
            // The body keeps the tallest height it has needed so far, so switching
            // between "loading" and the loaded details does not make the page jump.
            let body_h_id = Id::new(("onionoo_card_body_h", card_salt));
            let min_body_h = ui
                .ctx()
                .data(|d| d.get_temp::<f32>(body_h_id))
                .unwrap_or(240.0);
            let body = ui.allocate_ui_with_layout(
                egui::vec2(ui.available_width(), 0.0),
                egui::Layout::top_down(egui::Align::Min),
                |ui| {
                    ui.set_min_height(min_body_h);
                    egui::Frame::NONE
                        .show(ui, |ui| {
                            if let Some(ref fp) = fp_opt {

                    // Borderless Win11 flat toolbar buttons
                    crate::reflow::wrapped(ui, |ui| {
                        if let Some(r) = r_opt {
                            let b = fluent_flat_text_button_sized(
                                ui,
                                palette,
                                Id::new(("oo_btn_metrics", card_salt)),
                                Some("🌐"),
                                "Tor Metrics",
                                12.5,
                            );
                            if b.hovered() { inner_btn_hovered = true; }
                            if b.clicked() {
                                crate::widgets::open_link(ui.ctx(), relay_metrics_url(r));
                                inner_btn_clicked = true;
                            }
                            if let Some(ip) = r.ipv4 {
                                let b = fluent_flat_text_button_sized(
                                    ui,
                                    palette,
                                    Id::new(("oo_btn_exon", card_salt)),
                                    Some("⚖"),
                                    "ExoneraTor",
                                    12.5,
                                )
                                .on_hover_text(crate::i18n::tr("monitor.inspected_relay_card.check_tor_exonerator_whether_ip_was"));
                                if b.hovered() { inner_btn_hovered = true; }
                                if b.clicked() {
                                    crate::widgets::open_link(ui.ctx(), exonerator_url(
                                        &ip.to_string(),
                                        None,
                                    ));
                                    inner_btn_clicked = true;
                                }
                            }
                        } else if let Some(ref h) = hex40 {
                            let b = fluent_flat_text_button_sized(
                                ui,
                                palette,
                                Id::new(("oo_btn_metrics_h", card_salt)),
                                Some("🌐"),
                                "Tor Metrics",
                                12.5,
                            );
                            if b.hovered() { inner_btn_hovered = true; }
                            if b.clicked() {
                                crate::widgets::open_link(ui.ctx(), relay_details_url(h));
                                inner_btn_clicked = true;
                            }
                        }
                        if let Some(ref h) = hex40 {
                            let b = fluent_flat_text_button_sized(
                                ui,
                                palette,
                                Id::new(("oo_btn_fam", card_salt)),
                                Some("👥"),
                                crate::i18n::tr("monitor.inspected_relay_card.same_family"),
                                12.5,
                            )
                            .on_hover_text(crate::i18n::tr("monitor.inspected_relay_card.show_relay_s_effective_family_tor"));
                            if b.hovered() { inner_btn_hovered = true; }
                            if b.clicked() {
                                crate::widgets::open_link(ui.ctx(), relay_search_family_url(h));
                                inner_btn_clicked = true;
                            }
                        }
                        if let Some(OnionooFetchState::Loaded(intel)) = onionoo_state {
                            if let Some(ref asn) = intel.as_number {
                                let b = fluent_flat_text_button_sized(
                                    ui,
                                    palette,
                                    Id::new(("oo_btn_as", card_salt)),
                                    Some("🔍"),
                                    crate::i18n::tr("monitor.inspected_relay_card.same_as"),
                                    12.5,
                                );
                                if b.hovered() { inner_btn_hovered = true; }
                                if b.clicked() {
                                    crate::widgets::open_link(ui.ctx(), relay_search_as_url(asn));
                                    inner_btn_clicked = true;
                                }
                            }
                        }
                        let b_ref = fluent_flat_text_button_sized(
                            ui,
                            palette,
                            Id::new(("oo_btn_ref", card_salt)),
                            Some("🔄"),
                            crate::i18n::tr("monitor.inspected_relay_card.refresh"),
                            12.5,
                        );
                        if b_ref.hovered() { inner_btn_hovered = true; }
                        if b_ref.clicked() {
                            *on_retry_onionoo = true;
                            inner_btn_clicked = true;
                        }
                        let b_clr = fluent_flat_text_button_sized(
                            ui,
                            palette,
                            Id::new(("oo_btn_clr", card_salt)),
                            Some("✕"),
                            crate::i18n::tr("monitor.inspected_relay_card.clear"),
                            12.5,
                        );
                        if b_clr.hovered() { inner_btn_hovered = true; }
                        if b_clr.clicked() {
                            *inspected_relay = None;
                            inner_btn_clicked = true;
                        }
                    });

                    ui.add_space(6.0);
                    let fp_w = ui.available_width() - 150.0;
                    egui::Grid::new(("relay_detail_grid", card_salt))
                        .num_columns(2)
                        .spacing([16.0, 4.0])
                        .show(ui, |ui| {
                            ui.label(crate::i18n::tr("monitor.inspected_relay_card.fingerprint"));
                            if let Some(ref h) = hex40 {
                                if fp.trim_start_matches('$').eq_ignore_ascii_case(h) {
                                    crate::ident::label_within(ui, palette, h, 12.0, palette.text_primary, fp_w);
                                } else {
                                    crate::ident::label_within(ui, palette, &format!("{h} ({fp})"), 12.0, palette.text_primary, fp_w);
                                }
                            } else {
                                crate::ident::label_within(ui, palette, fp, 12.0, palette.text_primary, fp_w);
                            }
                            ui.end_row();
                            if let Some(r) = r_opt {
                                ui.label("IPv4 / ORPort / DirPort:");
                                ui.label(format!(
                                    "{} : {} (Dir: {})",
                                    r.ipv4.map(|ip| ip.to_string()).unwrap_or_else(|| "-".into()),
                                    r.or_port_v4,
                                    r.dir_port
                                ));
                                ui.end_row();
                                if let Some(v6) = r.ipv6 {
                                    ui.label("IPv6 / ORPort:");
                                    ui.label(format!("{v6} : {}", r.or_port_v6));
                                    ui.end_row();
                                }
                                ui.label(crate::i18n::tr("monitor.inspected_relay_card.country_consensus_weight_version"));
                                ui.label(format!(
                                    "{} ({}) | {:.1} MB/s | {}",
                                    country_name(&r.country_code),
                                    r.country_code,
                                    r.bandwidth_kb as f64 / 1024.0,
                                    r.version
                                ));
                                ui.end_row();
                                if let Some(ref line) = r.bridge_line {
                                    ui.label(crate::i18n::tr("monitor.inspected_relay_card.bridge_line"));
                                    ui.monospace(line);
                                    ui.end_row();
                                }
                            }
                        });

                    if let Some(OnionooFetchState::Loaded(intel)) = onionoo_state {
                        ui.add_space(6.0);
                        fluent_subcard_divider(ui, palette);
                        ui.add_space(4.0);
                        egui::Grid::new(("relay_onionoo_grid", card_salt))
                            .num_columns(2)
                            .spacing([16.0, 4.0])
                            .show(ui, |ui| {
                                ui.label(crate::i18n::tr("monitor.inspected_relay_card.family"));
                                ui.label(crate::trf!("monitor.inspected_relay_card.effective_alleged", a0 = intel.family_effective, a1 = intel.family_alleged));
                                ui.end_row();
                                // Where this relay's AS and country stand in the network.
                                if let Some(rk) =
                                    ui.ctx().data(|d| d.get_temp::<std::sync::Arc<tcp_core::ranking::RelayRanking>>(Id::new(RANKING_DATA_ID)))
                                {
                                    let line = |hit: Option<(usize, &tcp_core::ranking::RankRow)>, total: usize, label: &str| {
                                        hit.map(|(i, r)| {
                                            crate::trf!(
                                                "rank.inspector_line",
                                                what = label,
                                                pct = format!("{:.2}", r.weight * 100.0),
                                                rank = i + 1,
                                                total = total,
                                                n = r.relays
                                            )
                                        })
                                    };
                                    let cc = r_opt
                                        .map(|r| r.country_code.clone())
                                        .filter(|c| !c.is_empty())
                                        .or_else(|| intel.country.clone())
                                        .unwrap_or_default();
                                    let as_l = line(
                                        intel.as_number.as_deref().and_then(|a| rk.as_rank(a)),
                                        rk.by_as.len(),
                                        crate::i18n::tr("rank.as_short"),
                                    );
                                    let cc_l = line(rk.country_rank(&cc), rk.by_country.len(), crate::i18n::tr("rank.country_short"));
                                    if as_l.is_some() || cc_l.is_some() {
                                        ui.label(crate::i18n::tr("rank.inspector_title"));
                                        ui.label([as_l, cc_l].into_iter().flatten().collect::<Vec<_>>().join("  ·  "));
                                        ui.end_row();
                                    }
                                }
                                if intel.observed_bandwidth_bps.is_some()
                                    || intel.advertised_bandwidth_bps.is_some()
                                {
                                    ui.label(crate::i18n::tr("monitor.inspected_relay_card.observed_advertised_bandwidth"));
                                    let obs = intel
                                        .observed_bandwidth_bps
                                        .map(|b| format!("{:.1} MB/s", b as f64 / (1024.0 * 1024.0)))
                                        .unwrap_or_else(|| "-".into());
                                    let adv = intel
                                        .advertised_bandwidth_bps
                                        .map(|b| format!("{:.1} MB/s", b as f64 / (1024.0 * 1024.0)))
                                        .unwrap_or_else(|| "-".into());
                                    let wt = intel
                                        .consensus_weight_fraction
                                        .map(|f| crate::trf!("monitor.inspected_relay_card.network", a0 = format!("{:.3}", f * 100.0)))
                                        .unwrap_or_default();
                                    ui.label(crate::trf!("monitor.inspected_relay_card.observed_advertised", obs = obs, adv = adv, wt = wt));
                                    ui.end_row();
                                }
                                if intel.first_seen.is_some() || intel.last_restarted.is_some() {
                                    ui.label(crate::i18n::tr("monitor.inspected_relay_card.first_seen_last_restarted"));
                                    ui.label(format!(
                                        "{} / {}",
                                        intel.first_seen.as_deref().unwrap_or("-"),
                                        intel.last_restarted.as_deref().unwrap_or("-")
                                    ));
                                    ui.end_row();
                                }
                                if let Some(ref plat) = intel.platform {
                                    ui.label(crate::i18n::tr("monitor.inspected_relay_card.platform"));
                                    ui.add(egui::Label::new(plat).truncate());
                                    ui.end_row();
                                }
                                if let Some(ref contact) = intel.contact {
                                    ui.label(crate::i18n::tr("monitor.inspected_relay_card.contact"));
                                    ui.add(egui::Label::new(contact).truncate());
                                    ui.end_row();
                                }
                                if let Some(ref pol) = intel.exit_policy_summary {
                                    ui.label(crate::i18n::tr("monitor.inspected_relay_card.exit_policy_summary"));
                                    ui.add(egui::Label::new(pol).truncate());
                                    ui.end_row();
                                }
                                if !intel.uptime_1_month.is_empty() {
                                    ui.label(crate::i18n::tr("monitor.inspected_relay_card.1_month_uptime_trend"));
                                    draw_uptime_sparkline(ui, palette, &intel.uptime_1_month);
                                    ui.end_row();
                                }
                            });
                    }
                        } else {
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(crate::i18n::tr("monitor.inspected_relay_card.no_relay_selected_click_relay_list"))
                                    .size(12.5)
                                    .color(palette.text_secondary),
                            );
                        }
                    });
                },
            );
            let used_h = body.response.rect.height();
            if used_h > min_body_h + 0.5 {
                ui.ctx().data_mut(|d| d.insert_temp(body_h_id, used_h));
            }
        });
        let _ = (inner_btn_clicked, inner_btn_hovered);
    });
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuickExitAction {
    SetAuto,
    SelectCountry(String),
}

pub struct StatusViewParams<'a> {
    pub t: &'a Texts,
    /// Onionoo relay data (GeoIP position and city for the circuit map).
    pub onionoo_cache: &'a HashMap<String, OnionooFetchState>,
    pub state: &'a TorProcessState,
    pub traffic: &'a TrafficHistory,
    pub version_check: &'a VersionCheckResult,
    pub release_channel: TorReleaseChannel,
    pub socks_port: u16,
    pub http_port: u16,
    pub control_port: u16,
    pub dns_port: u16,
    pub relay_count: usize,
    pub circuits: &'a std::collections::HashMap<String, CircuitInfo>,
    pub streams: &'a std::collections::HashMap<String, StreamInfo>,
    pub routers: &'a [RouterInfo],
    pub uptime_secs: u64,
    pub all_time_rx: u64,
    pub all_time_tx: u64,
    pub exit_ip: &'a str,
    pub exit_country: &'a str,
    /// Every exit carrying connections now, most connections first.
    pub active_exits: &'a [ActiveExit],
    pub server_mode: ServerMode,
    pub server_nickname: &'a str,
    pub server_address: &'a str,
    pub enabled_hidden_services: &'a [(String, Option<String>, Vec<String>)],
    pub circuit_padding_enabled: bool,
    pub enable_traffic_counter: &'a mut bool,
    pub traffic_counter_start: &'a str,
    pub traffic_period_secs: &'a mut usize,
    pub show_dl_curve: &'a mut bool,
    pub show_ul_curve: &'a mut bool,
    /// Events marked on the traffic chart (bits of `ChartEventKind::filter_bit`).
    pub chart_event_mask: &'a mut u8,
    /// Show the destination with "new circuit" events.
    pub chart_event_targets: &'a mut bool,
    pub on_start: &'a mut bool,
    pub on_stop: &'a mut bool,
    pub on_newnym: &'a mut bool,
    pub on_reset_totals: &'a mut bool,
    pub on_check_update: &'a mut bool,
    pub use_bridges: &'a mut bool,
    pub bridge_type_label: &'a str,
    pub bridge_tile_text: &'a str,
    pub on_toggle_bridges: &'a mut bool,
    /// `SIGNAL DORMANT` (true) / `SIGNAL ACTIVE` (false), from the dormant tile.
    pub on_dormant: &'a mut Option<bool>,
    /// Seconds until "New circuit" can be used again (0: ready).
    pub newnym_wait_secs: u64,
    pub exit_country_qualities: &'a [ExitCountryQuality],
    pub favorite_countries: &'a [String],
    pub active_quick_exit_country: Option<&'a str>,
    pub on_quick_exit: &'a mut Option<QuickExitAction>,
    /// Values tor reports over the ControlPort (GETINFO), refreshed while connected.
    pub health: &'a TorHealth,
    /// No local GeoIP database was found (countries come from tor, if connected).
    pub geoip_missing: bool,
    /// Enabled onion services and MetricsPort totals (intro requests, rend requests).
    pub hs_totals: Option<(u64, u64, u64)>,
    /// Warnings, network liveness and guard changes reported by tor.
    pub live: &'a crate::live_status::TorLiveStatus,
    pub on_clear_alerts: &'a mut bool,
}

/// An exit relay carrying connections now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveExit {
    pub cc: String,
    /// The relay's IPv4 address in the consensus.
    pub ip: String,
    pub nickname: String,
    /// Connections (streams) through it.
    pub streams: usize,
}

/// The exits in use in one country.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitCountryGroup {
    /// Country code (empty when unknown).
    pub cc: String,
    pub exits: Vec<ActiveExit>,
    /// Connections through all of them.
    pub streams: usize,
}

/// The exits in use grouped by country, the country with the most connections first.
pub fn group_exits_by_country(exits: &[ActiveExit]) -> Vec<ExitCountryGroup> {
    let mut out: Vec<ExitCountryGroup> = Vec::new();
    for e in exits {
        let cc = e.cc.to_ascii_lowercase();
        match out.iter_mut().find(|g| g.cc == cc) {
            Some(g) => {
                g.streams += e.streams;
                g.exits.push(e.clone());
            }
            None => out.push(ExitCountryGroup { cc, exits: vec![e.clone()], streams: e.streams }),
        }
    }
    out.sort_by(|a, b| b.streams.cmp(&a.streams).then_with(|| a.cc.cmp(&b.cc)));
    out
}

impl ExitCountryGroup {
    pub fn country(&self) -> String {
        if self.cc.is_empty() {
            crate::i18n::tr("monitor.status.exit_country_unknown").to_string()
        } else {
            country_name(&self.cc)
        }
    }

    /// The line shown after the flag, as (lead, rest): one exit gives its country, IP and its
    /// connections; several give the country, how many exits and connections.
    pub fn summary(&self) -> (String, String) {
        let conns = crate::trf!("monitor.status.exit_group_conns", n = self.streams);
        if let [only] = self.exits.as_slice() {
            let ip = if only.ip.is_empty() { "?".to_string() } else { only.ip.clone() };
            (format!("{} {ip}", self.country()), format!("· {conns}"))
        } else {
            let exits = crate::trf!("monitor.status.exit_group_exits", n = self.exits.len());
            (self.country(), format!("· {exits} · {conns}"))
        }
    }

    /// Bubble text: the country, then each exit (IP, nickname, connections).
    pub fn detail(&self) -> String {
        let mut out = self.country();
        for e in &self.exits {
            out.push('\n');
            out.push_str(&crate::trf!(
                "monitor.status.exit_member",
                ip = if e.ip.is_empty() { "?" } else { e.ip.as_str() },
                nick = e.nickname,
                n = e.streams
            ));
        }
        out
    }
}

fn exit_group_layout_job(palette: &FluentPalette, g: &ExitCountryGroup) -> egui::text::LayoutJob {
    let font = egui::FontId::proportional(14.0);
    let mut job = egui::text::LayoutJob::default();
    let conns = crate::trf!("monitor.status.exit_group_conns", n = g.streams);
    if let [only] = g.exits.as_slice() {
        let ip = if only.ip.is_empty() { "?" } else { only.ip.as_str() };
        job.append(
            &g.country(),
            0.0,
            egui::TextFormat::simple(font.clone(), palette.text_primary),
        );
        job.append(
            &format!(" {ip}"),
            0.0,
            egui::TextFormat::simple(font.clone(), palette.accent),
        );
        job.append(
            &format!(" · {conns}"),
            0.0,
            egui::TextFormat::simple(font, palette.text_secondary),
        );
    } else {
        let exits = crate::trf!("monitor.status.exit_group_exits", n = g.exits.len());
        job.append(
            &g.country(),
            0.0,
            egui::TextFormat::simple(font.clone(), palette.text_primary),
        );
        job.append(
            &format!(" · {exits} · {conns}"),
            0.0,
            egui::TextFormat::simple(font, palette.text_secondary),
        );
    }
    job
}

fn exit_group_width(ui: &Ui, palette: &FluentPalette, g: &ExitCountryGroup) -> f32 {
    24.0 + ui.painter().layout_job(exit_group_layout_job(palette, g)).size().x
}

/// One line of exits: the flag, then the summary (country name right after the flag, then IP in
/// accent colour or exit count, then connection counts); details in the bubble.
fn draw_exit_group(ui: &mut Ui, palette: &FluentPalette, g: &ExitCountryGroup) -> egui::Response {
    let job = exit_group_layout_job(palette, g);
    let galley = ui.painter().layout_job(job);
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(24.0 + galley.size().x, 26.0), egui::Sense::hover());
    if ui.is_rect_visible(rect) {
        if !g.cc.is_empty() {
            let flag = egui::Rect::from_min_size(egui::pos2(rect.left(), rect.center().y - 6.0), egui::vec2(18.0, 12.0));
            paint_country_flag(ui.painter(), flag, &g.cc);
        }
        ui.painter().galley(egui::pos2(rect.left() + 24.0, rect.center().y - galley.size().y * 0.5), galley, palette.text_primary);
    }
    resp.on_hover_text(g.detail())
}

/// Tor's own status, from `GETINFO` (all `None` until the first reply).
#[derive(Debug, Clone, Default)]
pub struct TorHealth {
    pub network_live: Option<bool>,
    pub dormant: Option<bool>,
    pub circuit_established: Option<bool>,
    pub enough_dir_info: Option<bool>,
    pub version_status: Option<String>,
    pub accounting_enabled: bool,
    /// (read, written, read left, written left)
    pub accounting_bytes: Option<(u64, u64, u64, u64)>,
    pub accounting_interval_end: Option<String>,
    pub accounting_hibernating: Option<String>,
    pub updated_at: Option<String>,
}

impl TorHealth {
    pub fn apply(&mut self, pairs: &[(String, String)]) {
        let b = |v: &str| match v.trim() {
            "1" | "up" => Some(true),
            "0" | "down" => Some(false),
            _ => None,
        };
        let two = |v: &str| {
            let mut it = v.split_whitespace().filter_map(|x| x.parse::<u64>().ok());
            Some((it.next()?, it.next()?))
        };
        let mut left: Option<(u64, u64)> = None;
        let mut used: Option<(u64, u64)> = None;
        for (k, v) in pairs {
            match k.as_str() {
                "network-liveness" => self.network_live = b(v),
                "dormant" => self.dormant = b(v),
                "status/circuit-established" => self.circuit_established = b(v),
                "status/enough-dir-info" => self.enough_dir_info = b(v),
                "status/version/current" => self.version_status = Some(v.trim().to_string()),
                "accounting/enabled" => self.accounting_enabled = v.trim() == "1",
                "accounting/bytes" => used = two(v),
                "accounting/bytes-left" => left = two(v),
                "accounting/interval-end" => {
                    self.accounting_interval_end = Some(v.trim().to_string())
                }
                "accounting/hibernating" => {
                    self.accounting_hibernating = Some(v.trim().to_string())
                }
                _ => {}
            }
        }
        if let (Some(u), Some(l)) = (used, left) {
            self.accounting_bytes = Some((u.0, u.1, l.0, l.1));
        }
        self.updated_at = Some(tcp_core::clock::format(tcp_core::clock::now_local(), "%H:%M:%S"));
    }
}

#[allow(clippy::too_many_arguments)]
fn render_quick_exit_country_row(
    ui: &mut Ui,
    palette: &FluentPalette,
    id: Id,
    cc: &str,
    quality: Option<&ExitCountryQuality>,
    is_fav: bool,
    is_active: bool,
    out_action: &mut Option<QuickExitAction>,
) {
    let available = quality.is_some_and(|q| q.exit_count > 0);
    let w = ui.available_width().max(264.0);
    let (rect, resp) = ui.allocate_exact_size(
        egui::vec2(w, 28.0),
        if available {
            egui::Sense::click()
        } else {
            egui::Sense::hover()
        },
    );
    let hov_t = if available {
        crate::motion::animate_bool_ease_in_out(ui.ctx(), id.with("h"), resp.hovered())
    } else {
        0.0
    };
    if ui.is_rect_visible(rect) {
        let p = ui.painter();
        let paint_rect = rect.shrink2(egui::vec2(0.0, 1.0));
        if is_active {
            let fill = crate::theme_win11::rgba(
                palette.accent.r(),
                palette.accent.g(),
                palette.accent.b(),
                40,
            );
            p.rect_filled(paint_rect, egui::CornerRadius::same(5), fill);
            p.rect_filled(
                egui::Rect::from_min_size(
                    egui::pos2(paint_rect.left() + 2.0, paint_rect.top() + 5.0),
                    egui::vec2(3.0, paint_rect.height() - 10.0),
                ),
                egui::CornerRadius::same(2),
                palette.accent,
            );
        } else if hov_t > 0.01 {
            let bg = crate::theme_win11::rgba(
                palette.bg_control_hover.r(),
                palette.bg_control_hover.g(),
                palette.bg_control_hover.b(),
                (255.0 * hov_t) as u8,
            );
            p.rect_filled(paint_rect, egui::CornerRadius::same(5), bg);
        }

        let mut x = paint_rect.left() + 9.0;
        let cy = paint_rect.center().y;
        if is_fav {
            paint_favorite_star(p, egui::pos2(x + 4.5, cy), 4.8, true, hov_t > 0.5, palette);
            x += 13.0;
        }
        let flag_r = egui::Rect::from_min_size(egui::pos2(x, cy - 6.0), egui::vec2(18.0, 12.0));
        paint_country_flag(p, flag_r, cc);
        x += 23.0;

        let cname = country_name(cc);
        let cc_up = cc.to_ascii_uppercase();
        let suffix = match quality {
            Some(q) => crate::trf!(
                "monitor.quick_exit_country_row.exits",
                cc_up = cc_up,
                a0 = q.exit_count
            ),
            None => crate::trf!("monitor.quick_exit_country_row.no_exits", cc_up = cc_up),
        };
        let text_col = if available {
            palette.text_primary
        } else {
            palette.text_secondary
        };
        let mut job = egui::text::LayoutJob::default();
        job.append(
            &cname,
            0.0,
            egui::TextFormat::simple(egui::FontId::proportional(13.0), text_col),
        );
        job.append(
            &suffix,
            0.0,
            egui::TextFormat::simple(egui::FontId::proportional(11.5), palette.text_secondary),
        );
        let right_reserve = if quality.is_some() {
            32.0
        } else {
            10.0
        };
        job.wrap.max_width = (paint_rect.right() - right_reserve - x).max(40.0);
        job.wrap.max_rows = 1;
        let galley = p.layout_job(job);
        p.galley(egui::pos2(x, cy - galley.size().y * 0.5), galley, text_col);

        if let Some(q) = quality {
            let wifi_r = egui::Rect::from_min_size(
                egui::pos2(paint_rect.right() - 24.0, cy - 6.0),
                egui::vec2(16.0, 12.0),
            );
            paint_wifi_signal(p, wifi_r, q.signal_bars, palette.dark);
        }
    }

    let tip = if let Some(q) = quality {
        let fs_pct = (q.fast_stable_count * 100) / q.exit_count.max(1);
        crate::trf!(
            "monitor.quick_exit_country_row.signal_score_100_exit_relays_fast",
            a0 = country_name(cc),
            a1 = cc.to_ascii_uppercase(),
            a2 = signal_bars_label(q.signal_bars),
            a3 = format!("{:.0}", q.score),
            a4 = q.exit_count,
            fs_pct = fs_pct,
            a5 = q.conflux_count,
            a6 = format!("{:.1}", q.total_bw_kb as f64 / 1024.0),
            a7 = format!("{:.1}", q.avg_bw_kb as f64 / 1024.0)
        )
    } else {
        crate::trf!(
            "monitor.quick_exit_country_row.has_no_usable_exit_relays_current",
            a0 = country_name(cc),
            a1 = cc.to_ascii_uppercase()
        )
    };
    let resp = if available {
        resp.on_hover_cursor(egui::CursorIcon::PointingHand)
            .on_hover_text(tip)
    } else {
        resp.on_hover_text(tip)
    };
    if available && resp.clicked() {
        *out_action = Some(QuickExitAction::SelectCountry(cc.to_ascii_lowercase()));
        ui.memory_mut(|m| m.close_popup());
    }
}

/// Room of the look-up button around its text.
const LOOK_UP_PAD: f32 = 30.0;

/// What the status line shows in the room it has.
#[derive(Debug, PartialEq, Eq)]
struct StatusLineFit {
    time: bool,
    look_up_text: bool,
}

/// `room`: what the state and the country leave free. The look-up button always stays on
/// the line: first it loses its text, then the connection time is left out.
fn status_line_fit(room: f32, time_w: f32, look_up_w: f32, look_up_icon_w: f32) -> StatusLineFit {
    let time = time_w + look_up_icon_w <= room;
    StatusLineFit { time, look_up_text: time_w + look_up_w <= room }
}

#[cfg(test)]
mod status_line_tests {
    use super::*;

    #[test]
    fn the_look_up_button_gives_way_before_it_wraps() {
        let fit = |room| status_line_fit(room, 80.0, 90.0, 60.0);
        assert_eq!(fit(170.0), StatusLineFit { time: true, look_up_text: true });
        assert_eq!(fit(169.0), StatusLineFit { time: true, look_up_text: false });
        assert_eq!(fit(140.0), StatusLineFit { time: true, look_up_text: false });
        assert_eq!(fit(139.0), StatusLineFit { time: false, look_up_text: false });
    }
}

/// Signal of the country chosen as exit.
fn quick_exit_quality<'a>(p: &'a StatusViewParams<'_>) -> Option<&'a ExitCountryQuality> {
    let cc = p.active_quick_exit_country?;
    p.exit_country_qualities.iter().find(|q| q.country_code.eq_ignore_ascii_case(cc))
}

/// Text of the exit country button and the button's width.
fn quick_exit_label(ui: &Ui, palette: &FluentPalette, p: &StatusViewParams<'_>) -> (std::sync::Arc<egui::Galley>, f32) {
    let label = match p.active_quick_exit_country {
        Some(cc) => country_name(cc),
        None => crate::i18n::tr("monitor.quick_exit_switcher.automatic").trim().to_string(),
    };
    let galley = ui.painter().layout_no_wrap(label, egui::FontId::proportional(13.0), palette.text_primary);
    let flag_w = if p.active_quick_exit_country.is_some() { 23.0 } else { 0.0 };
    let wifi_w = if quick_exit_quality(p).is_some() { 20.0 } else { 0.0 };
    let w = galley.size().x + flag_w + wifi_w + 30.0;
    (galley, w)
}

fn render_quick_exit_switcher(ui: &mut Ui, palette: &FluentPalette, p: &mut StatusViewParams<'_>) {
    if p.server_mode != ServerMode::None {
        return;
    }
    let btn_id = Id::new("status_quick_exit_btn");
    let popup_id = Id::new("status_quick_exit_popup");
    let open_id = Id::new("status_quick_exit_open");
    let more_id = Id::new("status_quick_exit_more_open");
    let search_id = Id::new("status_quick_exit_search");
    let mut is_open = ui
        .ctx()
        .data(|d| d.get_temp::<bool>(open_id).unwrap_or(false));

    let active_cc = p.active_quick_exit_country;
    // Automatic: no country is shown (several exits are in use at once and they change
    // with the circuits); the exits themselves are listed under "Exit relay IP".
    let display_cc = active_cc;
    let active_q = quick_exit_quality(p);
    let (galley, btn_w) = quick_exit_label(ui, palette, p);
    let (btn_rect, btn_resp) =
        ui.allocate_exact_size(egui::vec2(btn_w, 26.0), egui::Sense::click());
    let hov = crate::motion::animate_bool_ease_in_out(
        ui.ctx(),
        btn_id.with("h"),
        is_open || (!crate::widgets::hover_blocked_by_popup(ui) && ui.rect_contains_pointer(btn_rect)),
    );
    let open_t = crate::motion::spring_bool(ui.ctx(), btn_id.with("open"), is_open);
    if ui.is_rect_visible(btn_rect) {
        let bg = crate::widgets::lerp_color(palette.bg_control, palette.bg_control_hover, hov);
        let border = if is_open || active_cc.is_some() {
            palette.accent
        } else {
            palette.border_subtle
        };
        ui.painter().rect(
            btn_rect,
            egui::CornerRadius::same(5),
            bg,
            Stroke::new(1.0_f32, border),
            egui::StrokeKind::Inside,
        );
        let mut x = btn_rect.left() + 8.0;
        let cy = btn_rect.center().y;
        if let Some(cc) = display_cc {
            let flag_r = egui::Rect::from_min_size(egui::pos2(x, cy - 6.0), egui::vec2(18.0, 12.0));
            paint_country_flag(ui.painter(), flag_r, cc);
            x += 23.0;
        }
        ui.painter().galley(
            egui::pos2(x, cy - galley.size().y * 0.5),
            galley,
            palette.text_primary,
        );
        if let Some(q) = active_q {
            let wifi_r = egui::Rect::from_min_size(
                egui::pos2(btn_rect.right() - 36.0, cy - 6.0),
                egui::vec2(15.0, 12.0),
            );
            paint_wifi_signal(ui.painter(), wifi_r, q.signal_bars, palette.dark);
        }
        crate::motion::paint_morph_chevron(
            ui.painter(),
            egui::pos2(btn_rect.right() - 11.0, cy),
            3.5,
            1.8,
            open_t,
            palette.text_secondary,
        );
    }

    let mode_desc =
        crate::i18n::tr("monitor.quick_exit_switcher.time_only_back_automatic_restores_lists");
    let btn_resp = btn_resp
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(crate::trf!(
            "monitor.quick_exit_switcher.pick_exit_country_switch_best_exit",
            mode_desc = mode_desc
        ));
    if btn_resp.clicked() {
        is_open = !is_open;
        ui.ctx().data_mut(|d| {
            d.insert_temp(open_id, is_open);
            if !is_open {
                d.insert_temp(more_id, false);
            }
        });
    }

    let mut more_open = ui
        .ctx()
        .data(|d| d.get_temp::<bool>(more_id).unwrap_or(false));
    let mut more_hdr_rect = egui::Rect::NOTHING;

    let main_pop = fluent_slide_down_popup_area(
        ui.ctx(),
        palette,
        popup_id,
        btn_rect,
        is_open,
        260.0,
        |ui| {
            ui.set_max_width(272.0);
            ui.spacing_mut().item_spacing.y = 2.0;

                    // Crisp "自動" row with painted vector checkmark (no tofu glyphs or extra hints)
                    let auto_id = popup_id.with("auto");
                    let (auto_rect, auto_resp) = ui.allocate_exact_size(
                        egui::vec2(ui.available_width().max(240.0), 28.0),
                        egui::Sense::click(),
                    );
                    let auto_hov = crate::motion::animate_bool_ease_in_out(
                        ui.ctx(),
                        auto_id.with("h"),
                        auto_resp.hovered(),
                    );
                    if ui.is_rect_visible(auto_rect) {
                        let pr = auto_rect.shrink2(egui::vec2(0.0, 1.0));
                        let painter = ui.painter();
                        if active_cc.is_none() {
                            let active_fill = crate::theme_win11::rgba(
                                palette.accent.r(),
                                palette.accent.g(),
                                palette.accent.b(),
                                40,
                            );
                            painter.rect_filled(pr, egui::CornerRadius::same(5), active_fill);
                        } else if auto_hov > 0.01 {
                            let hbg = crate::theme_win11::rgba(
                                palette.bg_control_hover.r(),
                                palette.bg_control_hover.g(),
                                palette.bg_control_hover.b(),
                                (255.0 * auto_hov) as u8,
                            );
                            painter.rect_filled(pr, egui::CornerRadius::same(5), hbg);
                        }
                        let cy = pr.center().y;
                        let mut tx = pr.left() + 10.0;
                        if active_cc.is_none() {
                            let cx = tx + 5.0;
                            painter.line_segment(
                                [
                                    egui::pos2(cx - 4.0, cy + 0.5),
                                    egui::pos2(cx - 1.0, cy + 3.5),
                                ],
                                Stroke::new(1.8_f32, palette.accent),
                            );
                            painter.line_segment(
                                [
                                    egui::pos2(cx - 1.0, cy + 3.5),
                                    egui::pos2(cx + 4.5, cy - 3.0),
                                ],
                                Stroke::new(1.8_f32, palette.accent),
                            );
                        }
                        tx += 18.0;
                        let auto_galley = painter.layout_no_wrap(
                            crate::i18n::tr("monitor.quick_exit_switcher.automatic").to_string(),
                            egui::FontId::proportional(13.0),
                            palette.text_primary,
                        );
                        painter.galley(
                            egui::pos2(tx, cy - auto_galley.size().y * 0.5),
                            auto_galley,
                            palette.text_primary,
                        );
                    }
                    if auto_resp
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .clicked()
                    {
                        *p.on_quick_exit = Some(QuickExitAction::SetAuto);
                    }
                    ui.separator();

                    let q_map: HashMap<String, &ExitCountryQuality> = p
                        .exit_country_qualities
                        .iter()
                        .map(|q| (q.country_code.to_ascii_lowercase(), q))
                        .collect();

                    let mut shown_first_level: std::collections::HashSet<String> =
                        std::collections::HashSet::new();
                    if !p.favorite_countries.is_empty() {
                        let mut favs: Vec<String> = p
                            .favorite_countries
                            .iter()
                            .map(|c| c.to_ascii_lowercase())
                            .collect();
                        favs.sort();
                        favs.dedup();
                        favs.sort_by(|a, b| {
                            let sa = q_map.get(a).map(|q| q.score).unwrap_or(-1.0);
                            let sb = q_map.get(b).map(|q| q.score).unwrap_or(-1.0);
                            sb.partial_cmp(&sa)
                                .unwrap_or(std::cmp::Ordering::Equal)
                                .then_with(|| a.cmp(b))
                        });
                        for cc in favs {
                            shown_first_level.insert(cc.clone());
                            let is_active = active_cc.is_some_and(|a| a.eq_ignore_ascii_case(&cc));
                            render_quick_exit_country_row(
                                ui,
                                palette,
                                popup_id.with(("fav", cc.as_str())),
                                &cc,
                                q_map.get(&cc).copied(),
                                true,
                                is_active,
                                p.on_quick_exit,
                            );
                        }
                    } else {
                        for q in p.exit_country_qualities.iter().take(6) {
                            let cc = q.country_code.to_ascii_lowercase();
                            shown_first_level.insert(cc.clone());
                            let is_active = active_cc.is_some_and(|a| a.eq_ignore_ascii_case(&cc));
                            render_quick_exit_country_row(
                                ui,
                                palette,
                                popup_id.with(("top", cc.as_str())),
                                &cc,
                                Some(q),
                                false,
                                is_active,
                                p.on_quick_exit,
                            );
                        }
                    }

                    let remaining_count = p
                        .exit_country_qualities
                        .iter()
                        .filter(|q| {
                            !shown_first_level.contains(&q.country_code.to_ascii_lowercase())
                        })
                        .count();
                    if remaining_count > 0 {
                        ui.separator();
                        let mh_id = popup_id.with("more_hdr");
                        let (mh_rect, mh_resp) = ui.allocate_exact_size(
                            egui::vec2(ui.available_width().max(240.0), 28.0),
                            egui::Sense::click(),
                        );
                        more_hdr_rect = mh_rect;
                        let mh_hov = crate::motion::animate_bool_ease_in_out(
                            ui.ctx(),
                            mh_id.with("h"),
                            mh_resp.hovered() || more_open,
                        );
                        if ui.is_rect_visible(mh_rect) {
                            let pr = mh_rect.shrink2(egui::vec2(0.0, 1.0));
                            let painter = ui.painter();
                            if more_open || mh_hov > 0.01 {
                                let t = if more_open { 1.0 } else { mh_hov };
                                let hbg = crate::theme_win11::rgba(
                                    palette.bg_control_hover.r(),
                                    palette.bg_control_hover.g(),
                                    palette.bg_control_hover.b(),
                                    (255.0 * t) as u8,
                                );
                                painter.rect_filled(pr, egui::CornerRadius::same(5), hbg);
                            }
                            let lbl_galley = painter.layout_no_wrap(
                                crate::trf!(
                                    "monitor.quick_exit_switcher.more_exit_countries",
                                    remaining_count = remaining_count
                                ),
                                egui::FontId::proportional(13.0),
                                palette.text_primary,
                            );
                            painter.galley(
                                egui::pos2(
                                    pr.left() + 10.0,
                                    pr.center().y - lbl_galley.size().y * 0.5,
                                ),
                                lbl_galley,
                                palette.text_primary,
                            );
                            let rx = pr.right() - 12.0;
                            let ry = pr.center().y;
                            let cs = Stroke::new(1.5_f32, palette.text_secondary);
                            painter.line_segment(
                                [egui::pos2(rx - 2.5, ry - 4.0), egui::pos2(rx + 2.5, ry)],
                                cs,
                            );
                            painter.line_segment(
                                [egui::pos2(rx + 2.5, ry), egui::pos2(rx - 2.5, ry + 4.0)],
                                cs,
                            );
                        }
                        if mh_resp.hovered() && !more_open {
                            more_open = true;
                            ui.ctx().data_mut(|d| d.insert_temp(more_id, true));
                        } else if mh_resp
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .clicked()
                        {
                            more_open = !more_open;
                            ui.ctx().data_mut(|d| d.insert_temp(more_id, more_open));
                        }
                    }
                },
    );

    let Some(main_pop) = main_pop else {
        let _ = ui.ctx().animate_bool_with_time(popup_id.with("more_anim"), false, 0.0);
        return;
    };
    let main_rect = main_pop.rect;
    let mut flyout_rect: Option<egui::Rect> = None;

    let more_want = is_open && more_open && more_hdr_rect != egui::Rect::NOTHING;
    let more_t = ui.ctx().animate_bool_with_time(
        popup_id.with("more_anim"),
        more_want,
        if more_want { 0.14 } else { 0.0 },
    );
    let more_ease = crate::motion::ease_in_out(more_t);
    if more_t > 0.005 && more_hdr_rect != egui::Rect::NOTHING {
        let mut shown_first_level: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        if !p.favorite_countries.is_empty() {
            for c in p.favorite_countries {
                shown_first_level.insert(c.to_ascii_lowercase());
            }
        } else {
            for q in p.exit_country_qualities.iter().take(6) {
                shown_first_level.insert(q.country_code.to_ascii_lowercase());
            }
        }
        let remaining: Vec<&ExitCountryQuality> = p
            .exit_country_qualities
            .iter()
            .filter(|q| !shown_first_level.contains(&q.country_code.to_ascii_lowercase()))
            .collect();
        if !remaining.is_empty() {
            let screen = ui.ctx().screen_rect();
            let flyout_w = 276.0_f32;
            let right_x = main_rect.right() + 4.0;
            let opens_right = right_x + flyout_w <= screen.right() - 8.0;
            let flyout_x = if opens_right {
                right_x
            } else {
                (main_rect.left() - flyout_w - 4.0).max(screen.left() + 8.0)
            };
            let flyout_y =
                (more_hdr_rect.top() - 4.0).min((screen.bottom() - 290.0).max(screen.top() + 8.0));
            let fly_h_id = popup_id.with("more_fly_h");
            let est_h = ui.ctx().data(|d| d.get_temp::<f32>(fly_h_id)).unwrap_or(280.0);
            let cr = egui::CornerRadius::same(8);
            let shadow = egui::Shadow {
                offset: [0, 6],
                blur: 18,
                spread: 0,
                color: Color32::from_black_alpha(if palette.dark { 100 } else { 42 }),
            };

            let render_flyout_contents = |ui: &mut Ui| {
                ui.set_min_width(flyout_w - 12.0);
                ui.set_max_width(flyout_w - 12.0);
                let mut query = ui
                    .ctx()
                    .data(|d| d.get_temp::<String>(search_id).unwrap_or_default());
                let te_resp = ui.add_sized(
                    egui::vec2(ui.available_width().max(240.0), 26.0),
                    egui::TextEdit::singleline(&mut query)
                        .hint_text(crate::i18n::tr(
                            "monitor.quick_exit_switcher.search_country_code_name",
                        ))
                        .vertical_align(egui::Align::Center)
                        .margin(egui::Margin::symmetric(8, 4)),
                );
                if te_resp.changed() {
                    ui.ctx()
                        .data_mut(|d| d.insert_temp(search_id, query.clone()));
                }
                ui.add_space(4.0);
                let ql = query.trim().to_ascii_lowercase();
                egui::ScrollArea::vertical()
                    .id_salt("status_quick_exit_more_scroll")
                    .max_height(240.0)
                    .show(ui, |ui| {
                        for q in &remaining {
                            let cc = q.country_code.as_str();
                            let cname = country_name(cc);
                            if !ql.is_empty()
                                && !cc.to_ascii_lowercase().contains(&ql)
                                && !cname.to_ascii_lowercase().contains(&ql)
                            {
                                continue;
                            }
                            let is_active =
                                active_cc.is_some_and(|a| a.eq_ignore_ascii_case(cc));
                            render_quick_exit_country_row(
                                ui,
                                palette,
                                popup_id.with(("more", cc)),
                                cc,
                                Some(q),
                                false,
                                is_active,
                                p.on_quick_exit,
                            );
                        }
                    });
            };

            let settled = more_ease >= 0.995;
            let vis_w = if settled { flyout_w } else { (flyout_w * more_ease).max(4.0) };
            let paint_rect = if opens_right {
                egui::Rect::from_min_size(egui::pos2(flyout_x, flyout_y), egui::vec2(vis_w, est_h))
            } else {
                egui::Rect::from_min_max(
                    egui::pos2(flyout_x + flyout_w - vis_w, flyout_y),
                    egui::pos2(flyout_x + flyout_w, flyout_y + est_h),
                )
            };
            let shift_x = if settled {
                0.0
            } else if opens_right {
                -(1.0 - more_ease) * 18.0
            } else {
                (1.0 - more_ease) * 18.0
            };
            let flyout_area = egui::Area::new(popup_id.with("more_flyout"))
                .order(egui::Order::Foreground)
                .interactable(is_open)
                .constrain(false)
                .default_width(flyout_w)
                .fixed_pos(paint_rect.min)
                .show(ui.ctx(), |ui| {
                    ui.style_mut().interaction.selectable_labels = false;
                    let _ = ui.allocate_rect(paint_rect, egui::Sense::hover());
                    let shadow_slot = ui.painter().add(egui::Shape::Noop);
                    let bg_slot = ui.painter().add(egui::Shape::Noop);
                    let child_rect = egui::Rect::from_min_size(
                        egui::pos2(flyout_x + shift_x, flyout_y),
                        egui::vec2(flyout_w, est_h.max(300.0)),
                    );
                    let mut child_ui = ui.new_child(
                        egui::UiBuilder::new()
                            .max_rect(child_rect)
                            .layout(egui::Layout::top_down(egui::Align::Min)),
                    );
                    child_ui.set_clip_rect(paint_rect.shrink(1.0));
                    let inner_resp = egui::Frame::NONE
                        .inner_margin(egui::Margin::same(6))
                        .show(&mut child_ui, render_flyout_contents);
                    ui.ctx().data_mut(|d| {
                        d.insert_temp(fly_h_id, inner_resp.response.rect.height().max(80.0));
                    });
                    ui.painter().set(shadow_slot, shadow.as_shape(paint_rect, cr));
                    ui.painter().set(
                        bg_slot,
                        egui::Shape::rect_filled(paint_rect, cr, palette.bg_card),
                    );
                    ui.painter().rect_stroke(
                        paint_rect,
                        cr,
                        Stroke::new(1.0_f32, palette.border_subtle),
                        egui::StrokeKind::Inside,
                    );
                });
            crate::widgets::suppress_press_feedback(ui.ctx(), flyout_area.response.id);
            crate::widgets::register_popup_sublayer(ui.ctx(), popup_id, flyout_area.response.layer_id);
            if !settled {
                ui.ctx().request_repaint();
            }
            flyout_rect = Some(flyout_area.response.rect);
        }
    }

    let esc_pressed = ui.ctx().input(|i| i.key_pressed(egui::Key::Escape));
    let pointer_in_flyout = flyout_rect.is_some_and(|r| {
        ui.ctx()
            .input(|i| i.pointer.interact_pos().is_some_and(|pos| r.contains(pos)))
    });
    let clicked_elsewhere = is_open
        && !btn_resp.clicked()
        && !pointer_in_flyout
        && (main_pop.clicked_elsewhere
            || ui.ctx().input(|i| {
                i.pointer.any_pressed()
                    && i.pointer.interact_pos().is_some_and(|pos| {
                        !main_rect.contains(pos) && !btn_resp.rect.contains(pos)
                    })
            }));
    if is_open && (esc_pressed || clicked_elsewhere || p.on_quick_exit.is_some()) {
        ui.ctx().data_mut(|d| {
            d.insert_temp(open_id, false);
            d.insert_temp(more_id, false);
        });
    }
}

/// Tor's warnings (newest first, repeats counted), drawn as a section at the bottom
/// of the connection card; guard changes are in the log (their own source).
fn render_live_alerts(
    ui: &mut Ui,
    palette: &FluentPalette,
    live: &crate::live_status::TorLiveStatus,
    on_clear: &mut bool,
) {
    use crate::live_status::AlertLevel;
    {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(crate::i18n::tr("live.card_title"))
                    .strong()
                    .size(14.0),
            );
            if live.network_up == Some(false) {
                ui.label(
                    RichText::new(crate::i18n::tr("live.network_down_title"))
                        .size(12.5)
                        .color(palette.status_err),
                );
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if !live.alerts.is_empty()
                    && fluent_flat_text_button(
                        ui,
                        palette,
                        Id::new("live_clear"),
                        Some("✕"),
                        crate::i18n::tr("live.clear"),
                    )
                    .clicked()
                {
                    *on_clear = true;
                }
            });
        });
        for a in live.alerts.iter().take(8) {
            let col = match a.level {
                AlertLevel::Error => palette.status_err,
                AlertLevel::Warn => palette.status_warn,
                AlertLevel::Info => palette.text_secondary,
            };
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("●").size(11.0).color(col));
                ui.label(RichText::new(&a.title).strong().size(13.0));
                let when = if a.count > 1 {
                    crate::trf!(
                        "live.repeat",
                        t = tcp_core::clock::format(a.last, "%H:%M:%S"),
                        n = a.count
                    )
                } else {
                    tcp_core::clock::format(a.last, "%H:%M:%S")
                };
                ui.label(RichText::new(when).size(11.5).color(palette.text_secondary));
            });
            if !a.body.is_empty() {
                ui.add(
                    egui::Label::new(
                        RichText::new(&a.body)
                            .size(12.0)
                            .color(palette.text_secondary),
                    )
                    .wrap(),
                );
            }
        }
        if live.alerts.len() > 8 {
            ui.label(
                RichText::new(crate::trf!("live.more", n = live.alerts.len() - 8))
                    .size(11.5)
                    .color(palette.text_secondary),
            );
        }
    }
}

/// The traffic chart's series (x: seconds before the newest sample, y: bytes/s).
#[derive(Clone, Default)]
struct TrafficChartData {
    rx: Vec<[f64; 2]>,
    tx: Vec<[f64; 2]>,
    app_rx: Vec<[f64; 2]>,
    app_tx: Vec<[f64; 2]>,
    streams: Vec<u32>,
    /// Time of the newest sample (events are placed relative to it).
    last_ts: u64,
}

impl TrafficChartData {
    /// The last `secs` seconds up to `anchor_ts` (or newer sample timestamp), placed by
    /// their own time: seconds without a sample stay empty and curves drop to zero there.
    fn from_history_anchored(
        h: &tcp_core::models::TrafficHistory,
        secs: usize,
        anchor_ts: u64,
    ) -> Self {
        let now = anchor_ts.max(h.samples.back().map_or(0, |s| s.timestamp_sec));
        let from = now.saturating_sub(secs as u64 - 1);
        let mut d = Self { last_ts: now, ..Default::default() };
        let mut prev: Option<u64> = None;
        let push = |d: &mut Self, ts: u64, s: Option<&tcp_core::models::TrafficSample>| {
            let x = ts as f64 - now as f64;
            d.rx.push([x, s.map_or(0.0, |s| s.rx_bytes as f64)]);
            d.tx.push([x, s.map_or(0.0, |s| s.tx_bytes as f64)]);
            d.app_rx.push([x, s.map_or(0.0, |s| s.app_rx as f64)]);
            d.app_tx.push([x, s.map_or(0.0, |s| s.app_tx as f64)]);
            d.streams.push(s.map_or(0, |s| s.streams));
        };
        for s in h.samples.iter().filter(|s| s.timestamp_sec >= from && s.timestamp_sec <= now) {
            // A gap: down to zero right after the last sample and right before this one.
            if let Some(p) = prev {
                if s.timestamp_sec > p + 2 {
                    push(&mut d, p + 1, None);
                    push(&mut d, s.timestamp_sec - 1, None);
                }
            }
            push(&mut d, s.timestamp_sec, Some(s));
            prev = Some(s.timestamp_sec);
        }
        d
    }

    #[cfg(test)]
    fn from_history(h: &tcp_core::models::TrafficHistory, secs: usize) -> Self {
        Self::from_history_anchored(h, secs, tcp_core::clock::unix_now_u64())
    }

    /// Index of the point at `x` (seconds relative to `last_ts`), if there is one.
    fn index_at(&self, x: f64) -> Option<usize> {
        self.rx.iter().position(|p| (p[0] - x).abs() < 0.5)
    }

    /// Clock time of `x`.
    fn clock(&self, x: f64) -> String {
        let ts = self.last_ts as i64 + x.round() as i64;
        tcp_core::clock::format_local_unix(ts, "%H:%M:%S").unwrap_or_default()
    }
}

/// Fixed-position X-axis tick generator so timestamps stay stationary on screen while
/// live traffic waveforms glide beneath them (no duplicate `%H:%M` labels).
fn traffic_x_minute_marks(
    last_ts: i64,
    local_offset_secs: i64,
    input: GridInput,
) -> Vec<GridMark> {
    if !input.bounds.0.is_finite()
        || !input.bounds.1.is_finite()
        || input.bounds.1 <= input.bounds.0
    {
        return Vec::new();
    }
    let lo = input.bounds.0;
    let hi = input.bounds.1;
    let span = hi - lo;
    let fracs: &[f64] = if span < 55.0 {
        &[0.5]
    } else {
        &[0.10, 0.30, 0.50, 0.70, 0.90]
    };
    let step_size = span / (fracs.len().max(1) as f64);
    let mut marks = Vec::with_capacity(fracs.len());
    let mut prev_bucket: Option<i64> = None;
    for &frac in fracs {
        let val = lo + frac * span;
        let local_min = (last_ts + val.round() as i64 + local_offset_secs).div_euclid(60);
        if prev_bucket == Some(local_min) && fracs.len() > 1 {
            continue;
        }
        prev_bucket = Some(local_min);
        marks.push(GridMark {
            value: val,
            step_size,
        });
    }
    marks
}

#[derive(Clone, Default)]
struct TrafficAnimCache {
    key: (u64, usize, u64, u64, u64, u64, usize, bool),
    data: std::sync::Arc<TrafficChartData>,
    rx_line: std::sync::Arc<Vec<[f64; 2]>>,
    rx_app: std::sync::Arc<Vec<[f64; 2]>>,
    tx_line: std::sync::Arc<Vec<[f64; 2]>>,
    tx_app: std::sync::Arc<Vec<[f64; 2]>>,
    tick_arrived_at: f64,
    display_y_top: f64,
    last_frame_time: f64,
    /// Time window, plot bounds `(x_min, x_max, y_top)` of the last frame.
    shown_take_n: usize,
    shown_view: (f64, f64, f64),
    /// After switching the time window: the four lines as they were on screen (see
    /// [`line_on_screen`]) and when the switch happened.
    morph_from: Option<std::sync::Arc<[Vec<[f64; 2]>; 4]>>,
    morph_start: f64,
}

impl TrafficAnimCache {
    fn lines(&self) -> [&Vec<[f64; 2]>; 4] {
        [&self.rx_line, &self.rx_app, &self.tx_line, &self.tx_app]
    }

    /// Progress of the running rearrangement (`1.0` when there is none).
    fn morph_progress(&self, now: f64) -> f64 {
        if self.morph_from.is_none() {
            return 1.0;
        }
        let t = ((now - self.morph_start) / TRAFFIC_MORPH_SECS).clamp(0.0, 1.0);
        f64::from(crate::motion::ease_in_out(t as f32))
    }

    /// The four lines as drawn in `view` at `now`, in on-screen fractions.
    fn on_screen(&self, view: (f64, f64, f64), now: f64) -> [Vec<[f64; 2]>; 4] {
        let e = self.morph_progress(now);
        let mut out = self.lines().map(|l| line_on_screen(l, view));
        if let Some(from) = self.morph_from.as_ref().filter(|_| e < 1.0) {
            for (line, from) in out.iter_mut().zip(from.iter()) {
                *line = morph_line(from, line, e);
            }
        }
        out
    }
}

/// How long the curves take to rearrange after the time window changed.
const TRAFFIC_MORPH_SECS: f64 = 0.45;

/// The part of `line` inside `view` `(x_min, x_max, y_top)` (and one point on each side),
/// as fractions of the plot's width and height.
fn line_on_screen(line: &[[f64; 2]], view: (f64, f64, f64)) -> Vec<[f64; 2]> {
    let (x0, x1, top) = view;
    if x1 <= x0 || top <= 0.0 {
        return Vec::new();
    }
    let lo = line.partition_point(|p| p[0] < x0).saturating_sub(1);
    let hi = (line.partition_point(|p| p[0] <= x1) + 1).min(line.len());
    line[lo.min(hi)..hi].iter().map(|p| [(p[0] - x0) / (x1 - x0), p[1] / top]).collect()
}

/// `from` on its way to `to` (`e`: 0 to 1): each point moves to the one at the same share
/// of the other line's length. The line with more points sets the vertices, so both
/// shapes are kept. Without two lines to connect, `to` is returned.
fn morph_line(from: &[[f64; 2]], to: &[[f64; 2]], e: f64) -> Vec<[f64; 2]> {
    let extent = |l: &[[f64; 2]]| match (l.first(), l.last()) {
        (Some(a), Some(b)) if b[0] > a[0] => Some((a[0], b[0] - a[0])),
        _ => None,
    };
    let (Some((from_x, from_w)), Some((to_x, to_w))) = (extent(from), extent(to)) else {
        return to.to_vec();
    };
    let (dense, dense_x, dense_w) = if from.len() > to.len() { (from, from_x, from_w) } else { (to, to_x, to_w) };
    // Height of `l` at `x`; `i` only moves forward, so a whole line takes linear time.
    let height = |l: &[[f64; 2]], i: &mut usize, x: f64| {
        while *i + 2 < l.len() && l[*i + 1][0] < x {
            *i += 1;
        }
        let (a, b) = (l[*i], l[*i + 1]);
        let w = b[0] - a[0];
        if w <= 0.0 { b[1] } else { a[1] + (b[1] - a[1]) * ((x - a[0]) / w).clamp(0.0, 1.0) }
    };
    let (mut i, mut j) = (0, 0);
    dense
        .iter()
        .map(|p| {
            let share = (p[0] - dense_x) / dense_w;
            let (xa, xb) = (from_x + share * from_w, to_x + share * to_w);
            let (ya, yb) = (height(from, &mut i, xa), height(to, &mut j, xb));
            [xa + (xb - xa) * e, ya + (yb - ya) * e]
        })
        .collect()
}

/// Computes `(x_min, x_max)` plot bounds relative to `last_ts` so sub-second ticks glide
/// continuously `-1.0 -> 0.0` across each 1s sample interval on `< 1h` windows.
fn live_traffic_window_bounds(take_n: usize, sample_count: usize, sub_sec: f64) -> (f64, f64) {
    let span = (take_n.max(2) as f64) - 1.0;
    let x_max = if sample_count >= 2 && take_n < 3600 {
        -1.0 + sub_sec.clamp(0.0, 1.0)
    } else {
        0.0
    };
    (x_max - span, x_max)
}

/// Smoothly damps displayed Y-axis ceiling toward `target`, returning `(next_y, animating)`.
fn damp_y_top(cur: f64, target: f64, dt: f64) -> (f64, bool) {
    if cur <= 0.0 || !cur.is_finite() {
        return (target, false);
    }
    let rel = ((target - cur) / target.max(cur).max(1.0)).abs();
    if rel < 0.002 {
        (target, false)
    } else {
        let alpha = 1.0 - (-dt.clamp(0.0, 0.1) * 8.0).exp();
        (cur + (target - cur) * alpha, true)
    }
}

/// Diagonal hatching between a curve (screen points, left to right) and the
/// horizontal line `axis_y`, on whichever side of it the curve is. The lines lie on one
/// grid (`x + y` a multiple of `spacing`), so adjacent pieces join up.
fn hatch_under_curve(p: &egui::Painter, pts: &[egui::Pos2], axis_y: f32, spacing: f32, stroke: Stroke) {
    for seg in hatch_segments(pts, axis_y, spacing) {
        p.line_segment(seg, stroke);
    }
}

fn hatch_segments(pts: &[egui::Pos2], axis_y: f32, spacing: f32) -> Vec<[egui::Pos2; 2]> {
    let mut out = Vec::new();
    for w in pts.windows(2) {
        let (a, b) = (w[0], w[1]);
        let width = b.x - a.x;
        if width <= 0.01 || ((a.y - axis_y).abs() < 0.5 && (b.y - axis_y).abs() < 0.5) {
            continue;
        }
        let k = (b.y - a.y) / width;
        let above = (a.y + b.y) * 0.5 < axis_y;
        // y must be within [top(x), bottom(x)]: the curve and the axis.
        let (t0, kt, b0, kb) = if above { (a.y, k, axis_y, 0.0) } else { (axis_y, 0.0, a.y, k) };
        let cs = [a.x + a.y, b.x + b.y, a.x + axis_y, b.x + axis_y];
        let cmin = cs.iter().cloned().fold(f32::MAX, f32::min);
        let cmax = cs.iter().cloned().fold(f32::MIN, f32::max);
        let mut c = (cmin / spacing).ceil() * spacing;
        while c <= cmax {
            // On the line y = c - x: y >= top(x) and y <= bottom(x), both linear in x.
            let (mut lo, mut hi) = (a.x, b.x);
            let mut ok = true;
            for (y0, ky, ge) in [(t0, kt, true), (b0, kb, false)] {
                // ge: c - x >= y0 + ky (x - a.x); else c - x <= y0 + ky (x - a.x).
                let coef = 1.0 + ky;
                let rhs = c - y0 + ky * a.x;
                if coef.abs() < 1e-6 {
                    if (ge && rhs < 0.0) || (!ge && rhs > 0.0) {
                        ok = false;
                    }
                } else {
                    let x = rhs / coef;
                    if (ge && coef > 0.0) || (!ge && coef < 0.0) {
                        hi = hi.min(x);
                    } else {
                        lo = lo.max(x);
                    }
                }
            }
            if ok && hi > lo {
                out.push([egui::pos2(lo, c - lo), egui::pos2(hi, c - hi)]);
            }
            c += spacing;
        }
    }
    out
}

fn chart_event_label(kind: tcp_core::models::ChartEventKind) -> &'static str {
    use tcp_core::models::ChartEventKind as K;
    crate::i18n::tr(match kind {
        K::NewCircuit => "chart.ev.new_circuit",
        K::ExitChanged => "chart.ev.exit_changed",
        K::NewNym => "chart.ev.newnym",
        K::Dormant => "chart.ev.dormant",
        K::Wake => "chart.ev.wake",
        K::NetworkDown => "chart.ev.network_down",
        K::NetworkUp => "chart.ev.network_up",
        K::Guard => "chart.ev.guard",
    })
}

fn chart_event_color(kind: tcp_core::models::ChartEventKind, palette: &FluentPalette) -> Color32 {
    use tcp_core::models::ChartEventKind as K;
    // The colours of the icons these markers come from.
    match kind {
        K::NewCircuit => palette.accent,
        K::ExitChanged => palette.status_ok,
        K::NewNym => palette.accent,
        K::Dormant | K::Wake => crate::theme_win11::dormant_color(palette.dark),
        K::NetworkDown => palette.status_err,
        K::NetworkUp => palette.status_ok,
        K::Guard => palette.accent,
    }
}

/// System events (dormant / awake, network down / up) sit at the edge of the chart;
/// the others on the traffic they relate to.
fn chart_event_is_system(kind: tcp_core::models::ChartEventKind) -> bool {
    use tcp_core::models::ChartEventKind as K;
    matches!(kind, K::Dormant | K::Wake | K::NetworkDown | K::NetworkUp)
}

/// Marker of an event: small versions of the icons used elsewhere — the circuit icon,
/// the exit and guard
/// role badges, the "New circuit" arrow, the dormant moon (filled: dormant, outline:
/// awake), the red stop square and green start triangle (network down / up).
fn paint_chart_event_marker(
    p: &egui::Painter,
    palette: &FluentPalette,
    c: egui::Pos2,
    kind: tcp_core::models::ChartEventKind,
    col: Color32,
    alpha: f32,
) {
    use tcp_core::models::ChartEventKind as K;
    let a = alpha.clamp(0.0, 1.0);
    let base_col = match kind {
        K::NetworkDown => palette.status_err,
        K::NetworkUp => palette.status_ok,
        _ => col,
    };
    let badge_col = crate::theme_win11::rgba(
        base_col.r(),
        base_col.g(),
        base_col.b(),
        (f32::from(base_col.a()) * a) as u8,
    );
    let fg = Color32::from_white_alpha((255.0 * a) as u8);
    let rect = egui::Rect::from_center_size(c, egui::vec2(16.0, 16.0));
    p.rect(rect, egui::CornerRadius::same(4), badge_col, Stroke::NONE, egui::StrokeKind::Inside);
    match kind {
        K::NewCircuit => crate::views::icons::paint_circuit_icon(p, c, 10.5, fg, false),
        K::ExitChanged => crate::views::icons::paint_role_glyph(p, c, 3, Stroke::new(1.4_f32, fg)),
        K::Guard => crate::views::icons::paint_role_glyph(p, c, 1, Stroke::new(1.4_f32, fg)),
        K::NewNym => {
            // White circular refresh arrow inside the badge.
            let st = Stroke::new(1.5_f32, fg);
            let r = 4.0_f32;
            let (start, end) = (-0.35_f32, 4.35_f32);
            let pts: Vec<egui::Pos2> = (0..=14)
                .map(|i| {
                    let a = start + (end - start) * (i as f32 / 14.0);
                    egui::pos2(c.x + r * a.cos(), c.y + r * a.sin())
                })
                .collect();
            p.add(egui::Shape::line(pts, st));
            let tip = egui::pos2(c.x + r * start.cos(), c.y + r * start.sin());
            p.line_segment([tip, egui::pos2(tip.x - 2.3, tip.y - 0.8)], st);
            p.line_segment([tip, egui::pos2(tip.x + 0.5, tip.y - 2.4)], st);
        }
        K::Dormant | K::Wake => paint_moon(p, c, 4.2, fg, kind == K::Dormant),
        K::NetworkDown => {
            p.rect_filled(egui::Rect::from_center_size(c, egui::vec2(6.5, 6.5)), 1.5, fg);
        }
        K::NetworkUp => {
            let pts = vec![
                egui::pos2(c.x - 2.6, c.y - 3.6),
                egui::pos2(c.x + 4.0, c.y),
                egui::pos2(c.x - 2.6, c.y + 3.6),
            ];
            p.add(egui::Shape::convex_polygon(pts, fg, Stroke::NONE));
        }
    }
}

/// A crescent moon (the dormant icon): filled, or as an outline. Drawn as the strip
/// between its outer and inner arcs, so it needs no background colour for the "bite".
fn paint_moon(p: &egui::Painter, c: egui::Pos2, r: f32, col: Color32, filled: bool) {
    let pts = moon_outline(c, r);
    if filled {
        let n = pts.len() / 2;
        let mut mesh = egui::Mesh::default();
        // Outer arc 0..n, inner arc n..2n in reverse order: pair point i with 2n-1-i.
        for i in 0..n {
            mesh.colored_vertex(pts[i], col);
            mesh.colored_vertex(pts[2 * n - 1 - i], col);
        }
        for i in 0..(n as u32 - 1) {
            let k = i * 2;
            mesh.add_triangle(k, k + 1, k + 2);
            mesh.add_triangle(k + 1, k + 3, k + 2);
        }
        p.add(egui::Shape::mesh(mesh));
    } else {
        p.add(egui::Shape::closed_line(pts, Stroke::new(1.4_f32, col)));
    }
}

/// Outline of the crescent: the outer arc from one tip to the other, then the inner arc
/// back (the same number of points each).
fn moon_outline(c: egui::Pos2, r: f32) -> Vec<egui::Pos2> {
    use std::f32::consts::{PI, TAU};
    // The bite: a circle of radius r2 whose centre lies at distance d towards the
    // upper right.
    let (r2, dir, d) = (r * 0.85, -PI / 4.0, r * 0.62);
    let c2 = egui::pos2(c.x + d * dir.cos(), c.y + d * dir.sin());
    // Half angles of the meeting points, seen from each centre.
    let alpha = ((d * d + r * r - r2 * r2) / (2.0 * d * r)).clamp(-1.0, 1.0).acos();
    let beta = ((d * d + r2 * r2 - r * r) / (2.0 * d * r2)).clamp(-1.0, 1.0).acos();
    const N: usize = 16;
    let mut outer = Vec::with_capacity(N + 1);
    let mut inner = Vec::with_capacity(N + 1);
    for i in 0..=N {
        let t = i as f32 / N as f32;
        // Outer arc: the side away from the bite.
        let a = dir + alpha + (TAU - 2.0 * alpha) * t;
        outer.push(egui::pos2(c.x + r * a.cos(), c.y + r * a.sin()));
        // Inner arc: the side of the bite facing the centre.
        let b = dir + PI - beta + 2.0 * beta * t;
        inner.push(egui::pos2(c2.x + r2 * b.cos(), c2.y + r2 * b.sin()));
    }
    // Both arcs run from the tip at dir+alpha to the one at dir-alpha; the inner one is
    // reversed so the outline continues from where the outer arc ends.
    inner.reverse();
    outer.extend(inner);
    outer
}

/// Labels the four status tiles can show; the tiles are as wide as the widest needs, so
/// they keep their width when a switch changes.
const STATUS_TILE_LABELS: [&str; 7] = [
    "monitor.status.new_circuit",
    "monitor.status.start_tor",
    "monitor.status.stop_tor",
    "monitor.status.bridges_on",
    "monitor.status.bridges_off",
    "monitor.status.dormant_on",
    "monitor.status.dormant_off",
];

/// Width of a status tile whose widest label is `label_w` wide: 8 px beside the label,
/// and an upper limit so that four tiles fit the narrowest card.
fn status_tile_width(label_w: f32) -> f32 {
    (label_w + 16.0).ceil().clamp(66.0, 100.0)
}

pub fn render_status(ui: &mut Ui, palette: &FluentPalette, mut p: StatusViewParams<'_>) {
    ui.heading(RichText::new(p.t.status).size(22.0).strong());
    ui.add_space(10.0);

    // Control & Connection Summary Card
    fluent_card(ui, palette, |ui| {
        // Square tile button. `on`: for the two switches (bridges, dormant), whether the
        // function is on; `enabled`: false while Tor is stopped for what needs it running;
        // `top_text`: shown in place of the icon when not empty (the bridge type).
        let tile_w = status_tile_width(
            STATUS_TILE_LABELS
                .iter()
                .map(|k| {
                    let font = egui::FontId::proportional(12.0);
                    ui.painter().layout_no_wrap(crate::i18n::tr(k).to_string(), font, palette.text_primary).size().x
                })
                .fold(0.0, f32::max),
        );
        let draw_square_tile = |ui: &mut Ui, id: Id, kind: u8, label: &str, on: Option<bool>, enabled: bool, top_text: &str| -> egui::Response {
            let sense = if enabled { egui::Sense::click() } else { egui::Sense::hover() };
            let (rect, resp) = ui.allocate_exact_size(egui::vec2(tile_w, 52.0), sense);
            let hover_t = crate::motion::animate_bool_ease_in_out(ui.ctx(), id.with("h"), enabled && resp.hovered());
            if ui.is_rect_visible(rect) {
                let p = ui.painter();
                let is_on = on == Some(true);
                let dim = |c: Color32| if enabled { c } else { c.gamma_multiply(0.4) };
                let base_bg = if is_on {
                    crate::theme_win11::rgba(palette.accent.r(), palette.accent.g(), palette.accent.b(), 46)
                } else {
                    palette.bg_control
                };
                // The pressed look is drawn for every control by paint_press_feedback.
                let bg = if hover_t > 0.01 && !is_on {
                    crate::theme_win11::rgba(
                        palette.bg_control_hover.r(),
                        palette.bg_control_hover.g(),
                        palette.bg_control_hover.b(),
                        (200.0 + 55.0 * hover_t) as u8,
                    )
                } else if hover_t > 0.01 {
                    crate::theme_win11::rgba(palette.accent.r(), palette.accent.g(), palette.accent.b(), 46 + (24.0 * hover_t) as u8)
                } else {
                    base_bg
                };
                p.rect_filled(rect, egui::CornerRadius::same(8), bg);
                if is_on {
                    p.rect_stroke(rect, egui::CornerRadius::same(8), Stroke::new(1.0_f32, dim(palette.accent)), egui::StrokeKind::Inside);
                }
                let ic = egui::pos2(rect.center().x, rect.top() + 18.0);
                let switch_col = dim(if is_on { palette.accent } else { palette.text_secondary });
                if !top_text.is_empty() {
                    let max_w = (rect.width() - 6.0).max(16.0);
                    let mut font_sz = 12.0_f32;
                    let mut galley = p.layout_no_wrap(
                        top_text.to_string(),
                        egui::FontId::proportional(font_sz),
                        switch_col,
                    );
                    while galley.size().x > max_w && font_sz > 8.0 {
                        font_sz = (font_sz - 0.5).max(8.0);
                        galley = p.layout_no_wrap(
                            top_text.to_string(),
                            egui::FontId::proportional(font_sz),
                            switch_col,
                        );
                    }
                    p.galley(egui::pos2(ic.x - galley.size().x * 0.5, ic.y - galley.size().y * 0.5), galley, switch_col);
                }
                match kind {
                    _ if !top_text.is_empty() => {}
                    0 => {
                        let pts = vec![
                            egui::pos2(ic.x - 5.0, ic.y - 7.0),
                            egui::pos2(ic.x + 7.0, ic.y),
                            egui::pos2(ic.x - 5.0, ic.y + 7.0),
                        ];
                        p.add(egui::Shape::convex_polygon(
                            pts,
                            palette.status_ok,
                            Stroke::NONE,
                        ));
                    }
                    1 => {
                        p.rect_filled(
                            egui::Rect::from_center_size(ic, egui::vec2(12.0, 12.0)),
                            egui::CornerRadius::same(2),
                            palette.status_err,
                        );
                    }
                    4 => {
                        // Crescent moon: a disc with a bite of the tile's colour.
                        p.circle_filled(ic, 7.0, switch_col);
                        let bite = Color32::from_rgb(bg.r(), bg.g(), bg.b());
                        let bite = if bg.a() < 255 { palette.bg_card.lerp_to_gamma(bite, bg.a() as f32 / 255.0) } else { bite };
                        p.circle_filled(egui::pos2(ic.x + 3.5, ic.y - 2.5), 6.0, bite);
                    }
                    _ => {
                        let st = Stroke::new(1.8_f32, dim(palette.accent));
                        let r = 6.5_f32;
                        let mut pts = Vec::with_capacity(18);
                        let start = -0.35_f32;
                        let end = 4.35_f32;
                        for i in 0..=16 {
                            let a = start + (end - start) * (i as f32 / 16.0);
                            pts.push(egui::pos2(ic.x + r * a.cos(), ic.y + r * a.sin()));
                        }
                        p.add(egui::Shape::line(pts, st));
                        let tip = egui::pos2(ic.x + r * start.cos(), ic.y + r * start.sin());
                        p.line_segment([tip, egui::pos2(tip.x - 3.5, tip.y - 1.2)], st);
                        p.line_segment([tip, egui::pos2(tip.x + 0.6, tip.y - 3.6)], st);
                    }
                }
                p.text(
                    egui::pos2(rect.center().x, rect.bottom() - 12.0),
                    egui::Align2::CENTER_CENTER,
                    label,
                    egui::FontId::proportional(12.0),
                    dim(palette.text_primary),
                );
            }
            if enabled { resp.on_hover_cursor(egui::CursorIcon::PointingHand) } else { resp }
        };

        // Never wider than the visible page: something wider elsewhere on the page must
        // not push the Stop / New circuit buttons off screen.
        let total_w = ui
            .available_width()
            .min((ui.clip_rect().right() - ui.cursor().left()).max(200.0));
        let tiles_w = 2.0 * tile_w + 6.0;
        let right_col_w = tiles_w + 18.0;
        let is_stopped = matches!(
            p.state,
            TorProcessState::Stopped | TorProcessState::Error(_)
        );

        let render_left_summary = |ui: &mut Ui, p: &mut StatusViewParams<'_>| {
            // Room under the exit row (beside the two rows of tiles) for up to three more
            // countries; with alerts to show, they fold into "+N" instead.
            // One line per country (see ExitCountryGroup::summary).
            let groups = group_exits_by_country(p.active_exits);
            let urgent = !p.live.alerts.is_empty() || p.live.network_up == Some(false);
            let exit_rows_shown = if urgent || !matches!(p.state, TorProcessState::Running) {
                0
            } else {
                groups.len().saturating_sub(1).min(3)
            };
            // Where the first country starts, so the lines below line up with it.
            let mut exits_x: Option<f32> = None;
            crate::reflow::wrapped(ui, |ui| {
                ui.spacing_mut().interact_size.y = 26.0;
                let draw_top_sep = |ui: &mut Ui| {
                    let (r, _) =
                        ui.allocate_exact_size(egui::vec2(6.0, 26.0), egui::Sense::hover());
                    if ui.is_rect_visible(r) {
                        ui.painter().line_segment(
                            [
                                egui::pos2(r.center().x, r.center().y - 8.0),
                                egui::pos2(r.center().x, r.center().y + 8.0),
                            ],
                            Stroke::new(1.0_f32, palette.border_subtle),
                        );
                    }
                };
                let (badge_col, status_txt) = match p.state {
                    TorProcessState::Stopped => (
                        palette.text_secondary,
                        crate::i18n::tr("monitor.status.stopped").to_string(),
                    ),
                    TorProcessState::Starting => (
                        palette.status_warn,
                        crate::i18n::tr("monitor.status.starting").to_string(),
                    ),
                    TorProcessState::Bootstrapping { percent, summary } => (
                        palette.status_warn,
                        crate::trf!(
                            "monitor.status.bootstrapping",
                            percent = percent,
                            summary = summary
                        ),
                    ),
                    // Dormant: connected, but no circuits are built until something connects.
                    TorProcessState::Running if p.health.dormant == Some(true) => (
                        crate::theme_win11::dormant_color(palette.dark),
                        crate::i18n::tr("monitor.status.connected_dormant").to_string(),
                    ),
                    TorProcessState::Running => (
                        palette.status_ok,
                        crate::i18n::tr("monitor.status.connected_tor_network").to_string(),
                    ),
                    TorProcessState::Error(e) => (
                        palette.status_err,
                        crate::trf!("monitor.status.error", e = e),
                    ),
                };
                // What the first line has room for (it does not wrap for the look-up button).
                let text_w = |s: String, size: f32| {
                    ui.painter().layout_no_wrap(s, egui::FontId::proportional(size), palette.text_primary).size().x
                };
                let gap = 6.0 + 2.0 * ui.spacing().item_spacing.x;
                let up_time = format_uptime(p.uptime_secs);
                let look_up = crate::i18n::tr("monitor.status.look_up");
                let look_up_icon = look_up.split(' ').next().unwrap_or(look_up);
                let time_size = egui::TextStyle::Body.resolve(ui.style()).size;
                let second_w = if p.server_mode == ServerMode::None {
                    quick_exit_label(ui, palette, p).1
                } else if p.exit_country.is_empty() {
                    text_w(crate::i18n::tr("monitor.status.country_detecting").to_string(), time_size)
                } else {
                    26.0 + text_w(country_name(p.exit_country), time_size)
                };
                let icon_w = gap + LOOK_UP_PAD + text_w(look_up_icon.to_string(), 13.0);
                // The state is cut with "…" when even the button's icon would not fit.
                let state_room = ui.available_width() - gap - second_w - 4.0; // 4: rounding of each item
                let mut state_job = egui::text::LayoutJob::simple_singleline(
                    format!("●  {status_txt}"),
                    egui::FontId::proportional(15.0),
                    badge_col,
                );
                if matches!(p.state, TorProcessState::Running) {
                    state_job.wrap = egui::text::TextWrapping::truncate_at_width((state_room - icon_w).max(60.0));
                }
                let state_galley = ui.fonts(|f| f.layout_job(state_job));
                let fit = status_line_fit(
                    state_room - state_galley.size().x,
                    gap + text_w(up_time.clone(), time_size),
                    gap + LOOK_UP_PAD + text_w(look_up.to_string(), 13.0),
                    icon_w,
                );
                centered_row_widget(ui, 26.0, |ui| {
                    let cut = state_galley.elided;
                    let resp = ui.label(state_galley);
                    if cut {
                        resp.on_hover_text(&status_txt);
                    }
                });

                if p.server_mode == ServerMode::None {
                    draw_top_sep(ui);
                    render_quick_exit_switcher(ui, palette, p);
                } else if matches!(p.state, TorProcessState::Running) {
                    draw_top_sep(ui);
                    centered_row_widget(ui, 26.0, |ui| {
                        if !p.exit_country.is_empty() {
                            draw_country_flag(ui, p.exit_country);
                            ui.label(RichText::new(country_name(p.exit_country)).strong());
                        } else {
                            ui.label(
                                RichText::new(crate::i18n::tr("monitor.status.country_detecting"))
                                    .color(palette.text_secondary),
                            );
                        }
                    });
                }
                if matches!(p.state, TorProcessState::Running) && fit.time {
                    draw_top_sep(ui);
                    centered_row_widget(ui, 26.0, |ui| {
                        ui.label(RichText::new(&up_time).strong())
                            .on_hover_text(crate::trf!("monitor.status.connected", a0 = up_time));
                    });
                }
                let q_popup_id = Id::new("status_exit_ip_query_popup");
                if matches!(p.state, TorProcessState::Running) {
                    draw_top_sep(ui);
                    let q_btn_id = Id::new("status_exit_ip_query_btn");
                    let is_q_open = ui.memory(|m| m.is_popup_open(q_popup_id));
                    let q_galley = ui.painter().layout_no_wrap(
                        if fit.look_up_text { look_up } else { look_up_icon }.to_string(),
                        egui::FontId::proportional(13.0),
                        palette.text_primary,
                    );
                    let q_w = q_galley.size().x + LOOK_UP_PAD;
                    let (q_rect, q_resp) =
                        ui.allocate_exact_size(egui::vec2(q_w, 26.0), egui::Sense::click());
                    let q_hov = crate::motion::animate_bool_ease_in_out(
                        ui.ctx(),
                        q_btn_id.with("h"),
                        is_q_open
                            || (!crate::widgets::hover_blocked_by_popup(ui)
                                && ui.rect_contains_pointer(q_rect)),
                    );
                    let q_open_t =
                        crate::motion::spring_bool(ui.ctx(), q_btn_id.with("open"), is_q_open);
                    if ui.is_rect_visible(q_rect) {
                        let bg = crate::widgets::lerp_color(
                            palette.bg_control,
                            palette.bg_control_hover,
                            q_hov,
                        );
                        let border = if is_q_open {
                            palette.accent
                        } else {
                            palette.border_subtle
                        };
                        ui.painter().rect(
                            q_rect,
                            egui::CornerRadius::same(5),
                            bg,
                            Stroke::new(1.0_f32, border),
                            egui::StrokeKind::Inside,
                        );
                        ui.painter().galley(
                            egui::pos2(
                                q_rect.left() + 8.0,
                                q_rect.center().y - q_galley.size().y * 0.5,
                            ),
                            q_galley,
                            palette.text_primary,
                        );
                        crate::motion::paint_morph_chevron(
                            ui.painter(),
                            egui::pos2(q_rect.right() - 11.0, q_rect.center().y),
                            3.5,
                            1.8,
                            q_open_t,
                            palette.text_secondary,
                        );
                    }
                    let mut q_resp = q_resp.on_hover_cursor(egui::CursorIcon::PointingHand);
                    if !fit.look_up_text && !is_q_open {
                        q_resp = q_resp.on_hover_text(look_up);
                    }
                    if q_resp.clicked() {
                        ui.memory_mut(|m| m.toggle_popup(q_popup_id));
                    }
                    fluent_popup_below(ui, palette, q_popup_id, &q_resp, 300.0, |ui| {
                        let tc = palette.text_primary;
                        if !p.exit_ip.is_empty() {
                            ui.horizontal(|ui| {
                                ui.add_space(8.0);
                                if !p.exit_country.is_empty() {
                                    draw_country_flag(ui, p.exit_country);
                                    ui.label(
                                        RichText::new(country_name(p.exit_country))
                                            .size(12.5)
                                            .color(palette.text_primary),
                                    );
                                }
                                ui.label(
                                    RichText::new(crate::trf!("monitor.status.query_target", ip = p.exit_ip))
                                        .size(12.5)
                                        .color(palette.text_secondary),
                                );
                            });
                            ui.separator();
                            if fluent_menu_item(
                                ui,
                                palette,
                                q_popup_id.with("copy"),
                                colored_icon_text(
                                    "📋",
                                    palette.text_secondary,
                                    crate::i18n::tr("monitor.status.copy_exit_ip"),
                                    tc,
                                ),
                            )
                            .clicked()
                            {
                                ui.ctx().copy_text(p.exit_ip.to_string());
                                ui.memory_mut(|m| m.close_popup());
                            }
                            if fluent_menu_item(
                                ui,
                                palette,
                                q_popup_id.with("rs_ip"),
                                colored_icon_text(
                                    "🔍",
                                    palette.accent,
                                    crate::i18n::tr("monitor.status.look_up_exit_ip_tor_metrics"),
                                    tc,
                                ),
                            )
                            .clicked()
                            {
                                crate::widgets::open_link(ui.ctx(), relay_search_url(p.exit_ip));
                                ui.memory_mut(|m| m.close_popup());
                            }
                            if fluent_menu_item(
                                ui,
                                palette,
                                q_popup_id.with("exonerator"),
                                colored_icon_text(
                                    "⚖",
                                    palette.status_ok,
                                    crate::i18n::tr("monitor.status.verify_exit_ip_exonerator"),
                                    tc,
                                ),
                            )
                            .clicked()
                            {
                                crate::widgets::open_link(ui.ctx(), exonerator_url(p.exit_ip, None));
                                ui.memory_mut(|m| m.close_popup());
                            }
                        }
                        if fluent_menu_item(
                            ui,
                            palette,
                            q_popup_id.with("tor_check"),
                            colored_icon_text(
                                "✔",
                                palette.status_ok,
                                crate::i18n::tr("monitor.status.tor_check"),
                                tc,
                            ),
                        )
                        .on_hover_text(crate::i18n::tr("monitor.status.tor_check_tip"))
                        .clicked()
                        {
                            crate::widgets::open_link(ui.ctx(), "https://check.torproject.org/");
                            ui.memory_mut(|m| m.close_popup());
                        }
                        ui.separator();
                        if fluent_menu_item(
                            ui,
                            palette,
                            q_popup_id.with("agg_cc"),
                            colored_icon_text(
                                "🏆",
                                palette.status_warn,
                                crate::i18n::tr(
                                    "monitor.status.global_country_consensus_weight_ranking",
                                ),
                                tc,
                            ),
                        )
                        .clicked()
                        {
                            crate::widgets::open_link(ui.ctx(), aggregate_country_url());
                            ui.memory_mut(|m| m.close_popup());
                        }
                        if fluent_menu_item(
                            ui,
                            palette,
                            q_popup_id.with("agg_as"),
                            colored_icon_text(
                                "🏢",
                                COL_MIDDLE,
                                crate::i18n::tr("monitor.status.global_asn_concentration_ranking"),
                                tc,
                            ),
                        )
                        .clicked()
                        {
                            crate::widgets::open_link(ui.ctx(), aggregate_as_url());
                            ui.memory_mut(|m| m.close_popup());
                        }
                    });
                } else {
                    let _ = ui.ctx().animate_bool_with_time(q_popup_id.with("slide_anim"), false, 0.0);
                }
                if p.server_mode != ServerMode::None {
                    let mode_lbl = match p.server_mode {
                        ServerMode::Relay => crate::i18n::tr("monitor.status.relays"),
                        ServerMode::Exit => crate::i18n::tr("monitor.status.exit_relays"),
                        ServerMode::Bridge => crate::i18n::tr("monitor.status.bridge_server"),
                        ServerMode::None => "",
                    };
                    let nick = if p.server_nickname.is_empty() {
                        "-"
                    } else {
                        p.server_nickname
                    };
                    let addr = if p.server_address.is_empty() {
                        crate::i18n::tr("monitor.status.auto_detect")
                    } else {
                        p.server_address
                    };
                    draw_top_sep(ui);
                    centered_row_widget(ui, 26.0, |ui| {
                        ui.label(
                            RichText::new(crate::trf!(
                                "monitor.status.server",
                                mode_lbl = mode_lbl,
                                nick = nick,
                                addr = addr
                            ))
                            .strong()
                            .color(palette.accent),
                        );
                    });
                }
            });
            ui.add_space(6.0);
            ui.separator();
            ui.add_space(6.0);
            // Two-part bottom area of left summary:
            // (1) Exit relay IP(s) + folded/extra country rows
            // (2) Local ports (SOCKS5 / HTTP / Control) wrapping cleanly beside it (hidden if too narrow)
            let font_p = egui::FontId::proportional(13.5);
            let mut port_items: Vec<(String, f32)> = [
                format!("SOCKS5: 127.0.0.1:{}", p.socks_port),
                format!("HTTP: 127.0.0.1:{}", p.http_port),
                format!("Control: 127.0.0.1:{}", p.control_port),
            ]
            .into_iter()
            .map(|txt| {
                let w = ui.painter().layout_no_wrap(txt.clone(), font_p.clone(), palette.text_primary).size().x;
                (txt, w)
            })
            .collect();
            if p.dns_port > 0 {
                let d_txt = format!("{}: 127.0.0.1:{}", crate::i18n::tr("settings.ports.dns"), p.dns_port);
                let w_d = ui.painter().layout_no_wrap(d_txt.clone(), font_p.clone(), palette.text_primary).size().x;
                port_items.push((d_txt, w_d));
            }
            let three_line_w = port_items.iter().map(|(_, w)| *w).fold(0.0_f32, f32::max) + 4.0;

            let folded = groups.len().saturating_sub(1 + exit_rows_shown);
            let title_str = crate::i18n::tr("monitor.status.exit_ip");
            let title_w = ui
                .painter()
                .layout_no_wrap(title_str.to_string(), egui::FontId::proportional(16.0), palette.text_primary)
                .size()
                .x
                + 24.0;
            let exit_empty_label = if !matches!(p.state, TorProcessState::Running) {
                "—"
            } else {
                let has_onion_stream = p.streams.values().any(|s| {
                    s.status != "CLOSED"
                        && s.status != "FAILED"
                        && (s.target.to_ascii_lowercase().contains(".onion")
                            || p.circuits.get(&s.circuit_id).is_some_and(circuit_is_onion))
                });
                if has_onion_stream {
                    crate::i18n::tr("monitor.status.onion_only_active")
                } else {
                    crate::i18n::tr("monitor.status.standby_no_exit")
                }
            };
            let group0_w = if groups.is_empty() {
                ui.painter()
                    .layout_no_wrap(
                        exit_empty_label.to_string(),
                        egui::FontId::proportional(14.0),
                        palette.text_secondary,
                    )
                    .size()
                    .x
                    + 8.0
            } else {
                exit_group_width(ui, palette, &groups[0])
                    + if folded > 0 { 38.0 } else { 0.0 }
            };
            let extra_groups_w = groups
                .iter()
                .skip(1)
                .take(exit_rows_shown)
                .map(|g| exit_group_width(ui, palette, g))
                .fold(0.0_f32, f32::max);
            let first_line_exit_w = title_w + 6.0 + group0_w + 10.0;
            let extra_line_exit_w = if extra_groups_w > 0.0 {
                title_w + 6.0 + extra_groups_w + 8.0
            } else {
                0.0
            };
            let total_avail = ui.available_width();
            let exit_col_w = first_line_exit_w.max(extra_line_exit_w).min(total_avail);
            // The gap after the column and the divider (see below).
            let ports_side_avail = total_avail - exit_col_w - ui.spacing().item_spacing.x - 10.0;
            let side_by_side = ports_side_avail >= three_line_w;

            let mut render_exit_ip_block = |ui: &mut Ui| {
                crate::reflow::wrapped(ui, |ui| {
                    ui.spacing_mut().interact_size.y = 26.0;
                    // Title with a "?" mark: the explanation is in their bubble (a click on
                    // the mark keeps it open).
                    centered_row_widget(ui, 26.0, |ui| {
                        ui.spacing_mut().item_spacing.x = 2.0;
                        let tip = crate::i18n::tr("monitor.status.exit_ip_tip");
                        ui.label(
                            RichText::new(crate::i18n::tr("monitor.status.exit_ip"))
                                .size(16.0)
                                .strong(),
                        )
                        .on_hover_text(tip);
                        let (mark, mark_resp) = ui.allocate_exact_size(egui::vec2(18.0, 26.0), egui::Sense::click());
                        crate::widgets::paint_help_mark(ui.painter(), mark.center(), mark_resp.hovered());
                        crate::widgets::pinned_hint(ui.ctx(), Id::new("status_exit_ip_help"), mark, tip);
                        mark_resp.outer_tip(tip);
                    });
                    if groups.is_empty() {
                        centered_row_widget(ui, 26.0, |ui| {
                            ui.label(
                                RichText::new(exit_empty_label)
                                    .size(14.0)
                                    .color(palette.text_secondary),
                            );
                        });
                    } else {
                        exits_x = Some(ui.cursor().min.x);
                        draw_exit_group(ui, palette, &groups[0]);
                        if folded > 0 {
                            let rest: String = groups[1 + exit_rows_shown..]
                                .iter()
                                .map(ExitCountryGroup::detail)
                                .collect::<Vec<_>>()
                                .join("\n\n");
                            let g = ui.painter().layout_no_wrap(format!("+{folded}"), egui::FontId::proportional(13.0), palette.text_secondary);
                            let (r, resp) = ui.allocate_exact_size(egui::vec2(g.size().x + 8.0, 22.0), egui::Sense::click());
                            if resp.hovered() {
                                ui.painter().rect_filled(r, 4.0, palette.bg_control_hover);
                            }
                            ui.painter().galley(r.center() - g.size() * 0.5, g, palette.text_secondary);
                            crate::widgets::pinned_hint(ui.ctx(), Id::new("status_exit_more"), r, &rest);
                            resp.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text(&rest);
                        }
                    }
                });
                // The next countries, one per line, starting where the first one starts.
                for g in groups.iter().skip(1).take(exit_rows_shown) {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 0.0;
                        if let Some(x) = exits_x {
                            ui.add_space((x - ui.cursor().min.x).max(0.0));
                        }
                        draw_exit_group(ui, palette, g);
                    });
                }
            };

            let render_ports_block = |ui: &mut Ui, avail_w: f32| {
                let sep_w = 14.0_f32;
                let row_h = 26.0_f32;
                let all_w: f32 = port_items.iter().map(|(_, w)| *w).sum::<f32>()
                    + sep_w * port_items.len().saturating_sub(1) as f32;
                let row1_pair = port_items[0].1 + sep_w + port_items[1].1;
                let row2_pair = if port_items.len() >= 4 {
                    port_items[2].1 + sep_w + port_items[3].1
                } else {
                    port_items[2].1
                };
                if all_w <= avail_w {
                    ui.allocate_ui_with_layout(
                        egui::vec2(avail_w, row_h),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            for (i, (txt, _)) in port_items.iter().enumerate() {
                                if i > 0 {
                                    ui.separator();
                                }
                                ui.label(txt);
                            }
                        },
                    );
                } else if row1_pair <= avail_w && row2_pair <= avail_w {
                    ui.allocate_ui_with_layout(
                        egui::vec2(avail_w, row_h),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            ui.label(&port_items[0].0);
                            ui.separator();
                            ui.label(&port_items[1].0);
                        },
                    );
                    ui.allocate_ui_with_layout(
                        egui::vec2(avail_w, row_h),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            for (i, (txt, _)) in port_items[2..].iter().enumerate() {
                                if i > 0 {
                                    ui.separator();
                                }
                                ui.label(txt);
                            }
                        },
                    );
                } else {
                    for (txt, _) in &port_items {
                        ui.allocate_ui_with_layout(
                            egui::vec2(avail_w, row_h),
                            egui::Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                ui.label(txt);
                            },
                        );
                    }
                }
            };

            if side_by_side {
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Min), |ui| {
                    ui.vertical(|ui| {
                        ui.set_width(exit_col_w);
                        ui.set_max_width(exit_col_w);
                        render_exit_ip_block(ui);
                    });
                    let div_x = ui.cursor().min.x + 2.0;
                    let div_top = ui.cursor().min.y + 4.0;
                    ui.painter().line_segment(
                        [egui::pos2(div_x, div_top), egui::pos2(div_x, div_top + 18.0)],
                        Stroke::new(1.0_f32, palette.border_subtle),
                    );
                    ui.add_space(10.0);
                    let ports_w = ports_side_avail.max(three_line_w);
                    ui.vertical(|ui| {
                        ui.set_width(ports_w);
                        ui.set_max_width(ports_w);
                        render_ports_block(ui, ports_w);
                    });
                });
            } else {
                render_exit_ip_block(ui);
            }
            if !p.enabled_hidden_services.is_empty() {
                ui.add_space(4.0);
                crate::reflow::wrapped(ui, |ui| {
                    ui.spacing_mut().interact_size.y = 26.0;
                    centered_row_widget(ui, 26.0, |ui| {
                        let (dot_r, _) =
                            ui.allocate_exact_size(egui::vec2(10.0, 14.0), egui::Sense::hover());
                        if ui.is_rect_visible(dot_r) {
                            ui.painter().circle_filled(
                                dot_r.center(),
                                4.0,
                                Color32::from_rgb(192, 132, 252),
                            );
                        }
                        ui.label(
                            RichText::new(crate::i18n::tr("monitor.status.hidden_services"))
                                .strong()
                                .size(12.5)
                                .color(palette.text_primary),
                        );
                    });
                    for (i, (hs_name, onion_opt, ports)) in
                        p.enabled_hidden_services.iter().enumerate()
                    {
                        let ports_txt = if ports.is_empty() {
                            crate::i18n::tr("monitor.status.no_forwarded_ports").to_string()
                        } else {
                            ports.join(", ")
                        };
                        if let Some(addr) = onion_opt {
                            let btn_lbl = crate::ident::shortest(&format!("{hs_name} ({addr})"));
                            let hs_btn_id = Id::new(("status_hs_copy", i));
                            let hs_galley = ui.painter().layout_job(crate::ident::job(
                                &btn_lbl,
                                &egui::FontId::proportional(12.0),
                                palette.text_primary,
                                palette.accent,
                            ));
                            let hs_w = (hs_galley.size().x + 20.0).max(60.0);
                            let (hs_rect, hs_resp) = ui
                                .allocate_exact_size(egui::vec2(hs_w, 26.0), egui::Sense::click());
                            let hs_hov = crate::motion::animate_bool_ease_in_out(
                                ui.ctx(),
                                hs_btn_id.with("h"),
                                !crate::widgets::hover_blocked_by_popup(ui)
                                    && ui.rect_contains_pointer(hs_rect),
                            );
                            if ui.is_rect_visible(hs_rect) {
                                let bg = if hs_hov > 0.01 {
                                    palette.bg_control_hover
                                } else {
                                    palette.bg_control
                                };
                                ui.painter().rect(
                                    hs_rect,
                                    egui::CornerRadius::same(5),
                                    bg,
                                    Stroke::new(1.0_f32, palette.border_subtle),
                                    egui::StrokeKind::Inside,
                                );
                                ui.painter().galley(
                                    egui::pos2(
                                        hs_rect.center().x - hs_galley.size().x * 0.5,
                                        hs_rect.center().y - hs_galley.size().y * 0.5,
                                    ),
                                    hs_galley,
                                    palette.text_primary,
                                );
                            }
                            if hs_resp
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .on_hover_text(crate::trf!(
                                    "monitor.status.click_copy_public_address_forwarding",
                                    addr = addr,
                                    ports_txt = ports_txt
                                ))
                                .clicked()
                            {
                                ui.ctx().copy_text(addr.clone());
                            }
                        } else {
                            centered_row_widget(ui, 26.0, |ui| {
                                ui.label(
                                    RichText::new(crate::trf!(
                                        "monitor.status.address_not_generated_yet",
                                        hs_name = hs_name
                                    ))
                                    .size(12.0)
                                    .color(palette.text_secondary),
                                )
                                .on_hover_text(crate::trf!(
                                    "monitor.status.forwarding",
                                    ports_txt = ports_txt
                                ));
                            });
                        }
                    }
                });
            }
        };

        // The four tiles: new circuit, start / stop, bridges on / off, dormant on / off.
        let render_right_controls = |ui: &mut Ui, p: &mut StatusViewParams<'_>, stacked: bool| {
            let running = !is_stopped;
            let tile_newnym = |ui: &mut Ui, p: &mut StatusViewParams<'_>| {
                // Off for 15 s after a request (Tor acts on them about every 10 s); the
                // tile counts down meanwhile.
                let wait = p.newnym_wait_secs;
                let lbl = if wait > 0 && running {
                    ui.ctx().request_repaint_after(std::time::Duration::from_millis(500));
                    crate::trf!("monitor.status.new_circuit_wait", n = wait)
                } else {
                    crate::i18n::tr("monitor.status.new_circuit").to_string()
                };
                if draw_square_tile(ui, Id::new("st_tile_newnym"), 2, &lbl, None, running && wait == 0, "")
                    .on_hover_text(crate::i18n::tr("monitor.status.new_circuit_tip"))
                    .clicked()
                {
                    *p.on_newnym = true;
                }
            };
            let tile_power = |ui: &mut Ui, p: &mut StatusViewParams<'_>| {
                if is_stopped {
                    let lbl = crate::i18n::tr("monitor.status.start_tor");
                    if draw_square_tile(ui, Id::new("st_tile_start"), 0, lbl, None, true, "").clicked() {
                        *p.on_start = true;
                    }
                } else {
                    let lbl = crate::i18n::tr("monitor.status.stop_tor");
                    if draw_square_tile(ui, Id::new("st_tile_stop"), 1, lbl, None, true, "").clicked() {
                        *p.on_stop = true;
                    }
                }
            };
            let tile_bridges = |ui: &mut Ui, p: &mut StatusViewParams<'_>| {
                let on = *p.use_bridges;
                let lbl = crate::i18n::tr(if on { "monitor.status.bridges_on" } else { "monitor.status.bridges_off" });
                let tip = format!(
                    "{}\n{}: {}",
                    crate::views::settings::bridges_hint(),
                    crate::i18n::tr("monitor.status.type"),
                    p.bridge_type_label
                );
                let kind_text = p.bridge_tile_text.trim();
                if draw_square_tile(ui, Id::new("st_tile_bridges"), 3, lbl, Some(on), true, kind_text).on_hover_text(tip).clicked() {
                    *p.use_bridges = !on;
                    *p.on_toggle_bridges = true;
                }
            };
            let tile_dormant = |ui: &mut Ui, p: &mut StatusViewParams<'_>| {
                let on = running && p.health.dormant == Some(true);
                let lbl = crate::i18n::tr(if on { "monitor.status.dormant_on" } else { "monitor.status.dormant_off" });
                let tip = crate::i18n::tr(if on { "maint.active_tip" } else { "maint.dormant_tip" });
                if draw_square_tile(ui, Id::new("st_tile_dormant"), 4, lbl, Some(on), running, "").on_hover_text(tip).clicked() {
                    *p.on_dormant = Some(!on);
                }
            };
            if stacked {
                // Spread over the width: the same space beside and between the tiles.
                let gap = ((ui.available_width() - 4.0 * tile_w) / 5.0).max(0.0);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = gap;
                    ui.add_space(gap);
                    tile_newnym(ui, p);
                    tile_power(ui, p);
                    tile_bridges(ui, p);
                    tile_dormant(ui, p);
                });
            } else {
                ui.allocate_ui(egui::vec2(tiles_w, 110.0), |ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(6.0, 6.0);
                    ui.horizontal(|ui| {
                        tile_newnym(ui, p);
                        tile_power(ui, p);
                    });
                    ui.horizontal(|ui| {
                        tile_bridges(ui, p);
                        tile_dormant(ui, p);
                    });
                });
            }
        };

        if crate::shell_layout::two_columns(ui.ctx().screen_rect().width(), total_w, 560.0) {
            // Fixed rects: the right controls are pinned to the right edge of the visible
            // card, and the left summary is wrapped and clipped to the space left of them.
            let left_col_w = (total_w - right_col_w - 12.0).max(220.0);
            let origin = ui.cursor().min;
            let left_rect = egui::Rect::from_min_size(origin, egui::vec2(left_col_w, 4000.0));
            let right_rect = egui::Rect::from_min_size(
                egui::pos2(origin.x + total_w - right_col_w, origin.y),
                egui::vec2(right_col_w, 4000.0),
            );
            let mut left_ui = ui.new_child(
                egui::UiBuilder::new()
                    .id_salt("status_left_col")
                    .max_rect(left_rect)
                    .layout(egui::Layout::top_down(egui::Align::Min)),
            );
            left_ui.set_clip_rect(left_rect.intersect(ui.clip_rect()));
            left_ui.set_max_width(left_col_w);
            render_left_summary(&mut left_ui, &mut p);
            let mut right_ui = ui.new_child(
                egui::UiBuilder::new()
                    .id_salt("status_right_col")
                    .max_rect(right_rect)
                    .layout(egui::Layout::top_down(egui::Align::Center)),
            );
            render_right_controls(&mut right_ui, &mut p, false);
            let used = egui::Rect::from_min_max(
                origin,
                egui::pos2(
                    origin.x + total_w,
                    left_ui
                        .min_rect()
                        .bottom()
                        .max(right_ui.min_rect().bottom()),
                ),
            );
            ui.allocate_rect(used, egui::Sense::hover());
        } else {
            ui.vertical(|ui| {
                ui.set_max_width(total_w);
                render_left_summary(ui, &mut p);
            });
            ui.add_space(8.0);
            fluent_card_divider(ui, palette);
            ui.add_space(6.0);
            render_right_controls(ui, &mut p, true);
        }
        // Tor's live alerts close the connection card, only when there are any.
        if !p.live.alerts.is_empty() || p.live.network_up == Some(false) {
            ui.add_space(8.0);
            fluent_card_divider(ui, palette);
            ui.add_space(6.0);
            render_live_alerts(ui, palette, p.live, p.on_clear_alerts);
        }
    });

    ui.add_space(10.0);
    render_health_card(ui, palette, &mut p);

    ui.add_space(10.0);

    // GlassWire-inspired Traffic Monitor Card
    fluent_card(ui, palette, |ui| {
        let dl_color = Color32::from_rgb(56, 189, 248); // GlassWire sky-blue
        let ul_color = Color32::from_rgb(217, 70, 239); // GlassWire magenta-purple

        let pause_id = Id::new("traffic_plot_paused");
        let frozen_id = Id::new("traffic_plot_frozen");
        let zoom_id = Id::new("traffic_plot_zoom_bounds");
        let drag_id = Id::new("traffic_plot_drag_start");
        // The curves can be folded away (numbers and top lists stay).
        let chart_open_id = Id::new("traffic_chart_open");
        let window_w = ui.ctx().screen_rect().width();
        let one_row = crate::shell_layout::two_columns(window_w, ui.available_width(), TRAFFIC_ROW_MIN_W);
        let mut chart_open = crate::widgets::fold_get(ui.ctx(), &crate::widgets::fold_key(chart_open_id), true);
        let mut is_paused = ui
            .ctx()
            .data(|d| d.get_temp::<bool>(pause_id))
            .unwrap_or(false);
        let mut zoom_bounds = ui
            .ctx()
            .data(|d| d.get_temp::<Option<([f64; 2], [f64; 2])>>(zoom_id))
            .flatten();
        let mut drag_start = ui
            .ctx()
            .data(|d| d.get_temp::<Option<egui::Pos2>>(drag_id))
            .flatten();

        // 1. Top Toolbar (Left: Title + Peak badge | Right: Filter dropdown + Time Range dropdown)
        // Register full header click BEFORE child dropdowns so child controls sit on top in hit-testing,
        // while keeping hover & press highlights strictly inside the right-side 28x28 chevron button.
        let head_rect_id = chart_open_id.with("head_rect");
        let prev_head_rect = ui
            .ctx()
            .data(|d| d.get_temp::<egui::Rect>(head_rect_id))
            .unwrap_or_else(|| {
                egui::Rect::from_min_size(ui.cursor().min, egui::vec2(ui.available_width(), 28.0))
            });
        let head_click = ui.interact(
            prev_head_rect,
            chart_open_id.with("head_click"),
            egui::Sense::click(),
        );
        crate::widgets::suppress_press_feedback(ui.ctx(), head_click.id);
        let head_hov = crate::motion::animate_bool_ease_in_out(ui.ctx(), chart_open_id.with("hov"), head_click.hovered());
        let head_pressed = head_click.is_pointer_button_down_on();
        let toolbar_resp = crate::reflow::wrapped(ui, |ui| {
            ui.label(
                RichText::new(crate::i18n::tr("monitor.status.live_traffic"))
                    .strong()
                    .size(15.0),
            );

            let take_n = (*p.traffic_period_secs).max(15);
            let window_samples: Vec<_> = p
                .traffic
                .samples
                .iter()
                .rev()
                .take(take_n)
                .cloned()
                .collect();
            let window_peak_bytes = window_samples
                .iter()
                .map(|s| s.rx_bytes.max(s.tx_bytes))
                .max()
                .unwrap_or(0);
            // The texts end before the controls: chevron, time range and filter.
            let controls_w = if chart_open { 270.0 } else { 40.0 };
            let text_w = (ui.available_size_before_wrap().x - controls_w).max(0.0);
            ui.allocate_ui_with_layout(
                egui::vec2(text_w, 18.0),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    if is_paused {
                        ui.add(
                            egui::Label::new(
                                RichText::new(crate::i18n::tr("monitor.status.paused_zoomed_view_right_click_resume"))
                                    .size(12.0)
                                    .strong()
                                    .color(palette.status_warn),
                            )
                            .truncate(),
                        );
                    }
                    ui.add(
                        egui::Label::new(
                            RichText::new(crate::trf!("monitor.status.peak_range_s", a0 = format_bytes(window_peak_bytes)))
                                .size(12.0)
                                .color(palette.text_secondary),
                        )
                        .truncate(),
                    );
                },
            );

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                {
                    let (r, _) = ui.allocate_exact_size(egui::vec2(28.0, 28.0), egui::Sense::hover());
                    let t = crate::motion::spring_bool(ui.ctx(), chart_open_id.with("anim"), chart_open);
                    if head_hov > 0.01 {
                        ui.painter().rect_filled(
                            r,
                            egui::CornerRadius::same(6),
                            crate::theme_win11::rgba(
                                palette.bg_control_hover.r(),
                                palette.bg_control_hover.g(),
                                palette.bg_control_hover.b(),
                                (220.0 * head_hov) as u8,
                            ),
                        );
                    }
                    if head_pressed {
                        let veil = if palette.dark {
                            Color32::from_black_alpha(46)
                        } else {
                            crate::theme_win11::rgba(255, 255, 255, 80)
                        };
                        ui.painter().rect_filled(r, egui::CornerRadius::same(6), veil);
                    }
                    crate::motion::paint_morph_chevron(
                        ui.painter(),
                        r.center(),
                        4.0,
                        2.0,
                        t,
                        palette.text_secondary,
                    );
                }
                // The filter and the time range only apply to the curves.
                if !chart_open {
                    return;
                }
                let periods = [
                    (60usize, crate::i18n::tr("monitor.status.1_minute")),
                    (300, crate::i18n::tr("monitor.status.5_minutes")),
                    (900, crate::i18n::tr("monitor.status.15_minutes")),
                    (3600, crate::i18n::tr("monitor.status.1_hour")),
                    (21600, crate::i18n::tr("monitor.status.6_hours")),
                    (86400, crate::i18n::tr("monitor.status.24_hours")),
                ];
                fluent_dropdown(
                    ui,
                    palette,
                    Id::new("gw_period_cb"),
                    p.traffic_period_secs,
                    &periods,
                    108.0,
                );

                // Win11 dropdown-styled Filter button on the right (painted filter icon + animated chevron, no tofu)
                let filter_btn_id = Id::new("gw_filter_btn");
                let filter_popup_id = filter_btn_id.with("popup");
                let is_open = ui.memory(|m| m.is_popup_open(filter_popup_id));
                let (f_rect, f_resp) =
                    ui.allocate_exact_size(egui::vec2(86.0, 28.0), egui::Sense::click());
                if f_resp.clicked() {
                    ui.memory_mut(|m| m.toggle_popup(filter_popup_id));
                }
                let open_t = crate::motion::spring_bool(
                    ui.ctx(),
                    filter_btn_id.with("open"),
                    is_open,
                );
                let hov_t = crate::motion::animate_bool_ease_in_out(
                    ui.ctx(),
                    filter_btn_id.with("hov"),
                    f_resp.hovered() || is_open,
                );
                if ui.is_rect_visible(f_rect) {
                    let painter = ui.painter();
                    let bg = crate::widgets::lerp_color(
                        palette.bg_control,
                        palette.bg_control_hover,
                        hov_t,
                    );
                    let sc = crate::widgets::lerp_color(
                        palette.border_subtle,
                        palette.accent,
                        hov_t,
                    );
                    painter.rect(
                        f_rect,
                        egui::CornerRadius::same(6),
                        bg,
                        Stroke::new(1.0_f32, sc),
                        egui::StrokeKind::Inside,
                    );
                    // Painted funnel/filter icon
                    let ic = egui::pos2(f_rect.left() + 14.0, f_rect.center().y);
                    let fs = Stroke::new(1.4_f32, palette.text_secondary);
                    painter.line_segment(
                        [
                            egui::pos2(ic.x - 5.0, ic.y - 3.5),
                            egui::pos2(ic.x + 5.0, ic.y - 3.5),
                        ],
                        fs,
                    );
                    painter.line_segment(
                        [
                            egui::pos2(ic.x - 5.0, ic.y - 3.5),
                            egui::pos2(ic.x - 1.5, ic.y + 0.5),
                        ],
                        fs,
                    );
                    painter.line_segment(
                        [
                            egui::pos2(ic.x + 5.0, ic.y - 3.5),
                            egui::pos2(ic.x + 1.5, ic.y + 0.5),
                        ],
                        fs,
                    );
                    painter.line_segment(
                        [
                            egui::pos2(ic.x - 1.5, ic.y + 0.5),
                            egui::pos2(ic.x - 1.5, ic.y + 4.5),
                        ],
                        fs,
                    );
                    painter.line_segment(
                        [
                            egui::pos2(ic.x + 1.5, ic.y + 0.5),
                            egui::pos2(ic.x + 1.5, ic.y + 4.5),
                        ],
                        fs,
                    );

                    painter.text(
                        egui::pos2(f_rect.left() + 26.0, f_rect.center().y),
                        egui::Align2::LEFT_CENTER,
                        crate::i18n::tr("monitor.status.filter"),
                        egui::FontId::proportional(13.5),
                        palette.text_primary,
                    );

                    // Morphing chevron centered vertically (aligned with period ComboBox)
                    crate::motion::paint_morph_chevron(
                        painter,
                        egui::pos2(f_rect.right() - 13.0, f_rect.center().y),
                        3.5,
                        1.8,
                        open_t,
                        palette.text_secondary,
                    );
                }
                let f_resp = f_resp.on_hover_cursor(egui::CursorIcon::PointingHand);
                fluent_popup_below(ui, palette, filter_popup_id, &f_resp, 260.0, |ui| {
                    fluent_checkbox(
                        ui,
                        palette,
                        p.show_dl_curve,
                        crate::i18n::tr("monitor.status.show_download"),
                    );
                    fluent_checkbox(
                        ui,
                        palette,
                        p.show_ul_curve,
                        crate::i18n::tr("monitor.status.show_upload"),
                    );
                    ui.separator();
                    fluent_checkbox(
                        ui,
                        palette,
                        p.enable_traffic_counter,
                        crate::i18n::tr("monitor.status.enable_traffic_counter"),
                    );
                    ui.separator();
                    // Events marked on the chart.
                    ui.label(RichText::new(crate::i18n::tr("chart.filter.events")).size(12.5).color(palette.text_secondary));
                    for (bit, key) in [
                        (1u8, "chart.filter.new_circuit"),
                        (2, "chart.filter.exit_changed"),
                        (4, "chart.filter.newnym"),
                        (8, "chart.filter.dormant"),
                        (16, "chart.filter.network"),
                        (32, "chart.filter.guard"),
                    ] {
                        let mut on = *p.chart_event_mask & bit != 0;
                        if fluent_checkbox(ui, palette, &mut on, crate::i18n::tr(key)).changed() {
                            *p.chart_event_mask ^= bit;
                        }
                    }
                    fluent_checkbox(ui, palette, p.chart_event_targets, crate::i18n::tr("chart.filter.targets"))
                        .on_hover_text(crate::i18n::tr("chart.filter.targets_tip"));
                    ui.separator();
                    if fluent_menu_item(
                        ui,
                        palette,
                        filter_popup_id.with("reset_totals"),
                        colored_icon_text(
                            "🗑",
                            palette.status_err,
                            crate::i18n::tr("monitor.status.reset_total_traffic"),
                            palette.text_primary,
                        ),
                    )
                    .clicked()
                    {
                        *p.on_reset_totals = true;
                        ui.memory_mut(|m| m.close_popup());
                    }
                });
            });
        });
        ui.ctx()
            .data_mut(|d| d.insert_temp(head_rect_id, toolbar_resp.response.rect));
        let tip = if chart_open {
            crate::i18n::tr("monitor.status.chart_fold")
        } else {
            crate::i18n::tr("monitor.status.chart_unfold")
        };
        if head_click
            .on_hover_cursor(egui::CursorIcon::PointingHand)
            .on_hover_text(tip)
            .clicked()
        {
            chart_open = !chart_open;
            crate::widgets::fold_set(ui.ctx(), &crate::widgets::fold_key(chart_open_id), chart_open);
        }

        ui.add_space(6.0);

        crate::widgets::animated_fold_body(ui, chart_open_id.with("main"), chart_open, |ui| {
        // 2. Traffic chart: download and upload on the same side of the axis, each with
        // its total (line, light fill) and the application data within it (hatched, in
        // opposite directions). Splines are rebuilt once per sample change; bounds glide
        // smoothly sub-second with exponential Y damping.
        let take_n = (*p.traffic_period_secs).max(15);
        let ui_now = ui.ctx().input(|i| i.time);
        let anim_cache_id = Id::new("traffic_chart_anim_cache");
        let mut cache = ui
            .ctx()
            .data(|d| d.get_temp::<TrafficAnimCache>(anim_cache_id))
            .unwrap_or_default();
        // Another time window: keep the lines as they are on screen now (also in the middle
        // of a previous switch), to rearrange them into the new ones.
        let window_switched = cache.shown_take_n != 0 && cache.shown_take_n != take_n && zoom_bounds.is_none();
        if window_switched {
            let shown = cache.on_screen(cache.shown_view, ui_now);
            cache.morph_from = Some(std::sync::Arc::new(shown));
            cache.morph_start = ui_now;
        }

        let smooth_series = |pts: &[[f64; 2]]| -> Vec<[f64; 2]> {
            if pts.len() < 3 || pts.len() > 360 {
                return pts.to_vec();
            }
            let mut out = Vec::with_capacity(pts.len() * 3);
            for w in 0..pts.len() - 1 {
                let p0 = pts[w.saturating_sub(1)];
                let p1 = pts[w];
                let p2 = pts[w + 1];
                let p3 = pts[(w + 2).min(pts.len() - 1)];
                out.push(p1);
                for step in 1..=2 {
                    let t = step as f64 / 3.0;
                    let t2 = t * t;
                    let t3 = t2 * t;
                    let x = p1[0] + (p2[0] - p1[0]) * t;
                    let y = 0.5
                        * ((2.0 * p1[1])
                            + (-p0[1] + p2[1]) * t
                            + (2.0 * p0[1] - 5.0 * p1[1] + 4.0 * p2[1] - p3[1]) * t2
                            + (-p0[1] + 3.0 * p1[1] - 3.0 * p2[1] + p3[1]) * t3);
                    out.push([x, y.max(0.0)]);
                }
            }
            if let Some(last) = pts.last() {
                out.push(*last);
            }
            out
        };
        let layers = |total: &[[f64; 2]], app: &[[f64; 2]]| -> (Vec<[f64; 2]>, Vec<[f64; 2]>) {
            let t = smooth_series(total);
            let a = smooth_series(app);
            let a: Vec<[f64; 2]> = a.iter().zip(&t).map(|(a, t)| [a[0], a[1].min(t[1])]).collect();
            (t, a)
        };

        let unix_now = tcp_core::clock::unix_now_u64();
        let (back_ts, last_rx, last_tx, last_app_rx, last_app_tx) = p
            .traffic
            .samples
            .back()
            .map_or((0, 0, 0, 0, 0), |s| (s.timestamp_sec, s.rx_bytes, s.tx_bytes, s.app_rx, s.app_tx));
        let anchor_ts = if back_ts > 0 && unix_now <= back_ts.saturating_add(3) {
            back_ts
        } else {
            unix_now
        };

        if is_paused {
            let frozen = ui
                .ctx()
                .data(|d| d.get_temp::<TrafficChartData>(frozen_id))
                .unwrap_or_default();
            let fkey = (frozen.last_ts, frozen.rx.len(), 0, 0, 0, 0, take_n, true);
            if cache.key != fkey {
                let (rxl, rxa) = layers(&frozen.rx, &frozen.app_rx);
                let (txl, txa) = layers(&frozen.tx, &frozen.app_tx);
                cache.data = std::sync::Arc::new(frozen);
                cache.rx_line = std::sync::Arc::new(rxl);
                cache.rx_app = std::sync::Arc::new(rxa);
                cache.tx_line = std::sync::Arc::new(txl);
                cache.tx_app = std::sync::Arc::new(txa);
                cache.key = fkey;
            }
        } else {
            let lkey = (
                anchor_ts,
                p.traffic.samples.len(),
                last_rx,
                last_tx,
                last_app_rx,
                last_app_tx,
                take_n,
                false,
            );
            if cache.key != lkey {
                if anchor_ts != cache.data.last_ts {
                    cache.tick_arrived_at = ui_now;
                }
                let built = TrafficChartData::from_history_anchored(p.traffic, take_n + 2, anchor_ts);
                let (rxl, rxa) = layers(&built.rx, &built.app_rx);
                let (txl, txa) = layers(&built.tx, &built.app_tx);
                cache.data = std::sync::Arc::new(built);
                cache.rx_line = std::sync::Arc::new(rxl);
                cache.rx_app = std::sync::Arc::new(rxa);
                cache.tx_line = std::sync::Arc::new(txl);
                cache.tx_app = std::sync::Arc::new(txa);
                cache.key = lkey;
            }
        }

        let show_dl = *p.show_dl_curve;
        let show_ul = *p.show_ul_curve;
        let peak_of = |pts: &[[f64; 2]], lo: f64, hi: f64| {
            pts.iter().filter(|pt| pt[0] >= lo && pt[0] <= hi).fold(0.0_f64, |m, pt| m.max(pt[1]))
        };
        let live_active =
            !is_paused && zoom_bounds.is_none() && back_ts > 0 && unix_now <= back_ts.saturating_add(3);
        let sub_sec = if live_active {
            (ui_now - cache.tick_arrived_at).clamp(0.0, 1.0)
        } else {
            1.0
        };
        let (x_min, x_max) = live_traffic_window_bounds(take_n, cache.data.rx.len(), sub_sec);
        let (vis_lo, vis_hi) = if let Some((min_b, max_b)) = zoom_bounds {
            (min_b[0] - 1.0, max_b[0] + 1.0)
        } else {
            (x_min - 1.0, x_max + 1.0)
        };
        let rx_peak = if show_dl { peak_of(&cache.data.rx, vis_lo, vis_hi) } else { 0.0 };
        let tx_peak = if show_ul { peak_of(&cache.data.tx, vis_lo, vis_hi) } else { 0.0 };
        let target_y_top = (rx_peak.max(tx_peak) * 1.15).max(100.0);
        let dt = if cache.last_frame_time > 0.0 {
            (ui_now - cache.last_frame_time).max(0.0)
        } else {
            0.0
        };
        cache.last_frame_time = ui_now;
        let morph_t = if zoom_bounds.is_some() { 1.0 } else { cache.morph_progress(ui_now) };
        if morph_t >= 1.0 {
            cache.morph_from = None;
        }
        // While the lines rearrange, the rate axis is already the new one.
        let (y_top, y_animating) = if is_paused || zoom_bounds.is_some() || morph_t < 1.0 {
            (target_y_top, false)
        } else {
            damp_y_top(cache.display_y_top, target_y_top, dt)
        };
        cache.display_y_top = y_top;
        cache.shown_take_n = take_n;
        cache.shown_view = zoom_bounds.map_or((x_min, x_max, y_top), |(lo, hi)| (lo[0], hi[0], hi[1]));
        ui.ctx().data_mut(|d| d.insert_temp(anim_cache_id, cache.clone()));
        if morph_t < 1.0 {
            let to_plot = |l: Vec<[f64; 2]>| -> std::sync::Arc<Vec<[f64; 2]>> {
                std::sync::Arc::new(l.into_iter().map(|[u, v]| [x_min + u * (x_max - x_min), v * y_top]).collect())
            };
            let [rx, rx_a, tx, tx_a] = cache.on_screen(cache.shown_view, ui_now).map(to_plot);
            (cache.rx_line, cache.rx_app, cache.tx_line, cache.tx_app) = (rx, rx_a, tx, tx_a);
            ui.ctx().request_repaint();
        }

        let data = cache.data;
        let rx_line = cache.rx_line;
        let rx_app = cache.rx_app;
        let tx_line = cache.tx_line;
        let tx_app = cache.tx_app;

        let format_speed_unit = |bps: f64| -> String {
            let v = bps.abs();
            const KB: f64 = 1024.0;
            const MB: f64 = KB * 1024.0;
            const GB: f64 = MB * 1024.0;
            if v >= GB {
                format!("{:.2} GB/s", v / GB)
            } else if v >= MB {
                format!("{:.2} MB/s", v / MB)
            } else if v >= KB {
                format!("{:.1} KB/s", v / KB)
            } else {
                format!("{:.0} B/s", v)
            }
        };

        // Fixed height: inside the page scroll area the available height changes with the
        // scroll position, which made the chart grow / shrink while scrolling.
        let plot_h = 220.0;

        let reset_id = Id::new("traffic_plot_reset_req");
        let reset_req = ui
            .ctx()
            .data(|d| d.get_temp::<bool>(reset_id).unwrap_or(false));
        if reset_req {
            ui.ctx().data_mut(|d| d.insert_temp(reset_id, false));
        }

        let local_off = time::UtcOffset::current_local_offset()
            .map(|o| i64::from(o.whole_seconds()))
            .unwrap_or(0);
        let plot_resp = Plot::new("traffic_plot")
            .height(plot_h)
            .allow_drag(false)
            .allow_zoom(false)
            .allow_scroll(false)
            .allow_boxed_zoom(false)
            .allow_double_click_reset(false)
            .set_margin_fraction(egui::Vec2::ZERO)
            .show_x(false)
            .show_y(false)
            .show_axes([true, true])
            .show_grid([false, true])
            .y_axis_min_width(68.0)
            .include_y(0.0)
            .include_y(y_top)
            .x_grid_spacer({
                let last_ts = data.last_ts as i64;
                move |input| traffic_x_minute_marks(last_ts, local_off, input)
            })
            .x_axis_formatter({
                let last_ts = data.last_ts as i64;
                move |mark, _range| {
                    if last_ts <= 0 {
                        String::new()
                    } else {
                        tcp_core::clock::format_local_unix(
                            last_ts + mark.value.round() as i64,
                            "%H:%M",
                        )
                        .unwrap_or_default()
                    }
                }
            })
            .y_axis_formatter(move |mark, _range| format!("{}  ", format_speed_unit(mark.value)))
            .show(ui, |plot_ui| {
                // Explicit continuous bounds eliminate 1-second snapping on live charts.
                let _ = reset_req;
                if let Some((min_b, max_b)) = zoom_bounds {
                    plot_ui.set_plot_bounds(PlotBounds::from_min_max(min_b, max_b));
                } else {
                    plot_ui.set_plot_bounds(PlotBounds::from_min_max([x_min, 0.0], [x_max, y_top]));
                }
                for (show, line, app, color, name) in [
                    (show_dl, &rx_line, &rx_app, dl_color, crate::i18n::tr("monitor.status.download")),
                    (show_ul, &tx_line, &tx_app, ul_color, crate::i18n::tr("monitor.status.upload")),
                ] {
                    if !show {
                        continue;
                    }
                    plot_ui.line(
                        Line::new(PlotPoints::from(line.as_ref().clone()))
                            .name(name)
                            .color(color)
                            .width(1.8_f32)
                            .fill(0.0_f32)
                            .fill_alpha(0.08_f32),
                    );
                    // Application data: outlined here, hatched below (after the plot).
                    plot_ui.line(Line::new(PlotPoints::from(app.as_ref().clone())).color(color).width(1.0_f32));
                }
            });

        let plot_rect = plot_resp.response.rect;
        if live_active
            && ui.is_rect_visible(plot_rect)
            && ((sub_sec < 1.0 && take_n < 3600 && data.rx.len() >= 2) || y_animating)
        {
            ui.ctx().request_repaint_after(std::time::Duration::from_millis(33));
        }
        let tf = plot_resp.transform;
        let frame = *tf.frame();
        // The mouse wheel is left to the page scroll (the time window is set from the menu).

        // Left-drag selects a time range (start to end, full height); releasing pauses
        // live updates and shows that range, the rate axis fitted to it.
        let (ptr_pos, prim_pressed, prim_down, prim_released) = ui.ctx().input(|i| {
            (
                i.pointer.interact_pos(),
                i.pointer.primary_pressed(),
                i.pointer.primary_down(),
                i.pointer.primary_released(),
            )
        });
        if prim_pressed {
            if let Some(pos) = ptr_pos.filter(|pos| plot_rect.contains(*pos)) {
                drag_start = Some(pos);
            }
        }
        if prim_down {
            if let (Some(start), Some(cur)) = (drag_start, ptr_pos) {
                let end = plot_rect.clamp(cur);
                let sel_rect = egui::Rect::from_x_y_ranges(
                    start.x.min(end.x)..=start.x.max(end.x),
                    plot_rect.y_range(),
                );
                ui.painter().rect(
                    sel_rect,
                    egui::CornerRadius::ZERO,
                    crate::theme_win11::rgba(
                        palette.accent.r(),
                        palette.accent.g(),
                        palette.accent.b(),
                        36,
                    ),
                    Stroke::new(1.5_f32, palette.accent),
                    egui::StrokeKind::Inside,
                );
            }
        }
        if prim_released {
            if let Some(start) = drag_start.take() {
                if let Some(cur) = ptr_pos {
                    let end = plot_rect.clamp(cur);
                    if (end.x - start.x).abs() > 8.0 {
                        let x1 = tf.value_from_position(start).x;
                        let x2 = tf.value_from_position(end).x;
                        let (lo, hi) = (x1.min(x2), x1.max(x2));
                        let rx_p = if show_dl { peak_of(&data.rx, lo - 1.0, hi + 1.0) } else { 0.0 };
                        let tx_p = if show_ul { peak_of(&data.tx, lo - 1.0, hi + 1.0) } else { 0.0 };
                        zoom_bounds = Some(([lo, 0.0], [hi, (rx_p.max(tx_p) * 1.15).max(100.0)]));
                        if !is_paused {
                            let snap = (*data).clone();
                            ui.ctx().data_mut(|d| d.insert_temp(frozen_id, snap));
                        }
                        is_paused = true;
                    }
                }
            }
        }

        // Diagonal hatching under the application data curves.
        {
            let painter = ui.painter_at(frame);
            let axis_y = tf.position_from_point_y(0.0);
            for (show, app, color, backslash) in [(show_dl, &rx_app, dl_color, false), (show_ul, &tx_app, ul_color, true)] {
                if !show {
                    continue;
                }
                let pts: Vec<egui::Pos2> = app
                    .iter()
                    .filter(|pt| pt[0] >= tf.bounds().min()[0] - 1.0 && pt[0] <= tf.bounds().max()[0] + 1.0)
                    .map(|pt| tf.position_from_point(&PlotPoint::new(pt[0], pt[1])))
                    .collect();
                let stroke = Stroke::new(1.0_f32, crate::theme_win11::rgba(color.r(), color.g(), color.b(), 200));
                if backslash {
                    // Upload: hatched the other way, so the two stay apart where they overlap.
                    let mirrored: Vec<egui::Pos2> = pts.iter().rev().map(|p| egui::pos2(-p.x, p.y)).collect();
                    for [a, b] in hatch_segments(&mirrored, axis_y, 6.0) {
                        painter.line_segment([egui::pos2(-a.x, a.y), egui::pos2(-b.x, b.y)], stroke);
                    }
                } else {
                    hatch_under_curve(&painter, &pts, axis_y, 6.0, stroke);
                }
            }
        }

        // Nothing here reacts while the pointer is over something else (an open menu,
        // a list or a bubble drawn above the chart).
        let hover = ui.ctx().pointer_hover_pos().filter(|pos| {
            frame.contains(*pos)
                && !ui.memory(|m| m.any_popup_open())
                && ui.ctx().layer_id_at(*pos).is_none_or(|l| l == ui.layer_id())
        });
        // One bubble for the values and the event markers; it resizes smoothly as its
        // text changes under the moving pointer.
        let tip_id = Id::new("traffic_hover_tip");

        // Events: each marker sits on the curve it belongs to, at the highest point of
        // the few seconds after it (on the upload side when upload dominated then);
        // markers that would overlap merge. Toggling Filter categories smoothly fades
        // icons in/out and draws/retracts vertical guide lines above and below each icon.
        let mask = *p.chart_event_mask;
        let bit_vis = |bit: u8| -> f32 {
            crate::motion::animate_bool_ease_in_out_time(
                ui.ctx(),
                Id::new(("traffic_ev_bit_vis", bit)),
                mask & bit != 0,
                0.28,
            )
        };
        let vis_by_bit: [(u8, f32); 6] = [1, 2, 4, 8, 16, 32].map(|b| (b, bit_vis(b)));
        let lookup_vis = |bit: u8| -> f32 {
            vis_by_bit.iter().find(|(b, _)| *b == bit).map_or(0.0, |(_, v)| *v)
        };

        let ev_kind_tag = |k: tcp_core::models::ChartEventKind| -> u8 {
            use tcp_core::models::ChartEventKind as K;
            match k {
                K::NewCircuit => 0,
                K::ExitChanged => 1,
                K::NewNym => 2,
                K::Dormant => 3,
                K::Wake => 4,
                K::NetworkDown => 5,
                K::NetworkUp => 6,
                K::Guard => 7,
            }
        };
        let now_sec = ui.ctx().input(|i| i.time);
        let seen_init_id = Id::new("traffic_ev_seen_init");
        let seen_map_id = Id::new("traffic_ev_seen_times");
        let seen_inited = ui.ctx().data(|d| d.get_temp::<bool>(seen_init_id).unwrap_or(false));
        let mut seen_times: std::collections::HashMap<(u64, u8), f64> = ui
            .ctx()
            .data(|d| d.get_temp::<std::collections::HashMap<(u64, u8), f64>>(seen_map_id))
            .unwrap_or_default();
        if !seen_inited {
            for ev in &p.traffic.events {
                seen_times.insert((ev.timestamp_sec, ev_kind_tag(ev.kind)), now_sec - 1.0);
            }
            ui.ctx().data_mut(|d| {
                d.insert_temp(seen_init_id, true);
                d.insert_temp(seen_map_id, seen_times.clone());
            });
        } else {
            let mut active_keys = std::collections::HashSet::with_capacity(p.traffic.events.len());
            for ev in &p.traffic.events {
                let key = (ev.timestamp_sec, ev_kind_tag(ev.kind));
                active_keys.insert(key);
                seen_times.entry(key).or_insert(now_sec);
            }
            seen_times.retain(|k, _| active_keys.contains(k));
            ui.ctx().data_mut(|d| d.insert_temp(seen_map_id, seen_times.clone()));
        }

        let (x_lo, x_hi) = (tf.bounds().min()[0], tf.bounds().max()[0]);
        let mut marks: Vec<(egui::Pos2, Vec<(&tcp_core::models::ChartEvent, f32)>)> = Vec::new();
        let mut any_ev_animating = false;
        for ev in &p.traffic.events {
            let x = ev.timestamp_sec as f64 - data.last_ts as f64;
            if data.last_ts == 0 || x < x_lo || x > x_hi {
                continue;
            }
            let cat_vis = lookup_vis(ev.kind.filter_bit());
            let appeared_at = seen_times
                .get(&(ev.timestamp_sec, ev_kind_tag(ev.kind)))
                .copied()
                .unwrap_or(now_sec - 1.0);
            let live_raw = ((now_sec - appeared_at) / 0.28).clamp(0.0, 1.0) as f32;
            let live_vis = crate::motion::ease_in_out(live_raw);
            if live_raw < 1.0 && cat_vis > 0.005 {
                any_ev_animating = true;
            }
            // The markers sit on the curve: they fade in as it settles.
            let ev_vis = cat_vis * live_vis * morph_t as f32;
            if ev_vis <= 0.005 {
                continue;
            }
            // On the download curve (the upload one when download is hidden), above
            // the highest point of the few seconds after it; system events at the top.
            let sx = tf.position_from_point_x(x);
            let y = if chart_event_is_system(ev.kind) {
                frame.top() + 10.0
            } else {
                let series = if show_dl { &data.rx } else { &data.tx };
                tf.position_from_point_y(peak_of(series, x - 1.0, x + 3.0)) - 11.0
            };
            let pos = egui::pos2(sx, y.clamp(frame.top() + 9.0, frame.bottom() - 9.0));
            match marks.iter_mut().find(|(m, _)| m.distance(pos) < 12.0) {
                Some((_, list)) => list.push((ev, ev_vis)),
                None => marks.push((pos, vec![(ev, ev_vis)])),
            }
        }
        if any_ev_animating {
            ui.ctx().request_repaint();
        }
        let event_line = |ev: &tcp_core::models::ChartEvent| -> String {
            let when = tcp_core::clock::format_local_unix(ev.timestamp_sec as i64, "%H:%M:%S").unwrap_or_default();
            let name = chart_event_label(ev.kind);
            if ev.detail.is_empty() { format!("{when}  {name}") } else { format!("{when}  {name}：{}", ev.detail) }
        };
        let mut marker_hovered = false;
        let painter = ui.painter_at(frame);
        for (center, list) in &marks {
            let &(rep_ev, cluster_vis) = list
                .iter()
                .max_by(|a, b| a.1.total_cmp(&b.1))
                .expect("cluster non-empty");
            let kind = rep_ev.kind;
            let col = chart_event_color(kind, palette);
            // Vertical guide lines draw outward upward & downward from the icon badge.
            let line_col = crate::theme_win11::rgba(
                col.r(),
                col.g(),
                col.b(),
                (70.0 * cluster_vis) as u8,
            );
            let top_edge = (center.y - 8.0).max(frame.top());
            if top_edge > frame.top() {
                let y_up = egui::lerp(top_edge..=frame.top(), cluster_vis);
                painter.line_segment(
                    [egui::pos2(center.x, top_edge), egui::pos2(center.x, y_up)],
                    Stroke::new(1.0_f32, line_col),
                );
            }
            let bot_edge = (center.y + 8.0).min(frame.bottom());
            if bot_edge < frame.bottom() {
                let y_dn = egui::lerp(bot_edge..=frame.bottom(), cluster_vis);
                painter.line_segment(
                    [egui::pos2(center.x, bot_edge), egui::pos2(center.x, y_dn)],
                    Stroke::new(1.0_f32, line_col),
                );
            }
            paint_chart_event_marker(&painter, palette, *center, kind, col, cluster_vis);
            let vis_cnt = list.iter().filter(|(_, v)| *v > 0.05).count();
            if vis_cnt > 1 {
                let cnt_col = crate::theme_win11::rgba(
                    palette.text_secondary.r(),
                    palette.text_secondary.g(),
                    palette.text_secondary.b(),
                    (f32::from(palette.text_secondary.a()) * cluster_vis) as u8,
                );
                painter.text(
                    egui::pos2(center.x + 9.5, center.y - 4.0),
                    egui::Align2::LEFT_CENTER,
                    vis_cnt.to_string(),
                    egui::FontId::proportional(10.0),
                    cnt_col,
                );
            }
            if cluster_vis > 0.5 && hover.is_some_and(|pos| pos.distance(*center) < 10.0) {
                marker_hovered = true;
                let text = list
                    .iter()
                    .filter(|(_, v)| *v > 0.5)
                    .map(|(e, _)| event_line(e))
                    .collect::<Vec<_>>()
                    .join("\n");
                if !text.is_empty() {
                    crate::widgets::morphing_tooltip_at_pointer(ui.ctx(), tip_id, text);
                }
            }
        }

        // Hover: a vertical line and the values of that second.
        if let (Some(pos), false, None) = (hover.filter(|_| morph_t >= 1.0), marker_hovered, drag_start) {
            let x = tf.value_from_position(pos).x.round();
            if let Some(i) = data.index_at(x) {
                let sx = tf.position_from_point_x(x);
                painter.line_segment(
                    [egui::pos2(sx, frame.top()), egui::pos2(sx, frame.bottom())],
                    Stroke::new(1.0_f32, palette.text_secondary),
                );
                let mut text = data.clock(x);
                for (show, total, app, upload) in [
                    (show_dl, data.rx[i][1], data.app_rx[i][1], false),
                    (show_ul, data.tx[i][1], data.app_tx[i][1], true),
                ] {
                    if show {
                        let (t, a, o) = (format_speed_unit(total), format_speed_unit(app), format_speed_unit((total - app).max(0.0)));
                        text.push('\n');
                        text.push_str(&if upload {
                            crate::trf!("chart.hover.upload", total = t, app = a, other = o)
                        } else {
                            crate::trf!("chart.hover.download", total = t, app = a, other = o)
                        });
                    }
                }
                text.push('\n');
                text.push_str(&crate::trf!("chart.hover.streams", n = data.streams[i]));
                for ev in p.traffic.events.iter().filter(|e| {
                    e.kind.filter_bit() & mask != 0 && (e.timestamp_sec as f64 - data.last_ts as f64 - x).abs() < 0.5
                }) {
                    text.push_str("\n• ");
                    text.push_str(&event_line(ev));
                }
                crate::widgets::morphing_tooltip_at_pointer(ui.ctx(), tip_id, text);
            }
        }

        // Right-click restores live updates and full time range
        if plot_resp.response.secondary_clicked() {
            is_paused = false;
            zoom_bounds = None;
            drag_start = None;
            ui.ctx().data_mut(|d| d.insert_temp(reset_id, true));
            ui.ctx().request_repaint();
        }
        ui.ctx().data_mut(|d| {
            d.insert_temp(pause_id, is_paused);
            d.insert_temp(zoom_id, zoom_bounds);
            d.insert_temp(drag_id, drag_start);
        });

        // Legend of the two layers.
        let legend = |ui: &mut Ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            let swatch = |ui: &mut Ui, hatched: bool| {
                let (r, _) = ui.allocate_exact_size(egui::vec2(12.0, 10.0), egui::Sense::hover());
                let c = dl_color;
                if hatched {
                    let pts = [egui::pos2(r.left(), r.top()), egui::pos2(r.right(), r.top())];
                    hatch_under_curve(&ui.painter_at(r), &pts, r.bottom(), 4.0, Stroke::new(1.0_f32, c));
                    ui.painter().rect_stroke(r, 1.0, Stroke::new(1.0_f32, c), egui::StrokeKind::Inside);
                } else {
                    ui.painter().rect_filled(r, 1.0, crate::theme_win11::rgba(c.r(), c.g(), c.b(), 60));
                }
            };
            swatch(ui, true);
            ui.label(RichText::new(crate::i18n::tr("chart.legend.app")).size(12.0).color(palette.text_secondary));
            ui.add_space(6.0);
            swatch(ui, false);
            ui.label(RichText::new(crate::i18n::tr("chart.legend.other")).size(12.0).color(palette.text_secondary));
            let (mark, mark_resp) = ui.allocate_exact_size(egui::vec2(18.0, 18.0), egui::Sense::click());
            crate::widgets::paint_help_mark(ui.painter(), mark.center(), mark_resp.hovered());
            let tip = crate::i18n::tr("chart.legend.tip");
            crate::widgets::pinned_hint(ui.ctx(), Id::new("traffic_legend_help"), mark, tip);
            mark_resp.outer_tip(tip);
        };
        if one_row {
            ui.horizontal(legend);
        } else {
            crate::widgets::centered_row(ui, Id::new("traffic_legend_row"), legend);
        }

        ui.add_space(10.0);
        });

        // 3. GlassWire Arc Gauge + Split Ratio Bar + Detailed Metrics Row (responsive width)
        // `side_w`: equal columns beside the gauge with centred texts, so that the gauge
        // stays in the middle whatever the numbers are; None: as wide as the texts.
        let render_arc_block = |ui: &mut Ui, side_w: Option<f32>| {
            let side = |ui: &mut Ui, add: &dyn Fn(&mut Ui)| match side_w {
                Some(w) => {
                    ui.allocate_ui_with_layout(egui::vec2(w, 74.0), egui::Layout::top_down(egui::Align::Center), |ui| {
                        ui.set_width(w);
                        add(ui);
                    });
                }
                None => {
                    ui.vertical(|ui| add(ui));
                }
            };
            ui.horizontal(|ui| {
                side(ui, &|ui: &mut Ui| {
                    ui.label(
                        RichText::new(format_bytes(p.traffic.session_rx))
                            .strong()
                            .size(16.0)
                            .color(dl_color),
                    );
                    ui.label(
                        RichText::new(format!("↓ {}/s", format_bytes(p.traffic.current_rx_speed)))
                            .size(12.0)
                            .color(palette.text_secondary),
                    );
                    ui.label(
                        RichText::new(crate::trf!(
                            "monitor.status.peak_s",
                            a0 = format_bytes(p.traffic.max_rx_speed)
                        ))
                        .size(11.0)
                        .color(palette.text_secondary),
                    );
                });

                ui.add_space(8.0);

                let gauge_size = egui::vec2(124.0, 74.0);
                let (rect, _) = ui.allocate_exact_size(gauge_size, egui::Sense::hover());
                let painter = ui.painter_at(rect);
                let radius = 44.0_f32;
                let center = egui::pos2(rect.center().x, rect.center().y + 20.0);
                let total_sess = p.traffic.session_rx.saturating_add(p.traffic.session_tx);
                let dl_ratio = if total_sess == 0 {
                    0.5_f32
                } else {
                    (p.traffic.session_rx as f32) / (total_sess as f32)
                };

                let paint_arc = |start_frac: f32, end_frac: f32, color: Color32, stroke_w: f32| {
                    let steps = 28usize;
                    let mut points = Vec::with_capacity(steps + 1);
                    for i in 0..=steps {
                        let f = start_frac + (end_frac - start_frac) * (i as f32 / steps as f32);
                        let angle = std::f32::consts::PI * (1.0 - f);
                        points.push(egui::pos2(
                            center.x + radius * angle.cos(),
                            center.y - radius * angle.sin(),
                        ));
                    }
                    painter.add(egui::Shape::line(points, Stroke::new(stroke_w, color)));
                };

                paint_arc(0.0, 1.0, palette.border_subtle, 7.0);
                if total_sess > 0 {
                    if dl_ratio > 0.01 {
                        paint_arc(0.0, dl_ratio, dl_color, 7.0);
                    }
                    if dl_ratio < 0.99 {
                        paint_arc(dl_ratio, 1.0, ul_color, 7.0);
                    }
                }
                painter.text(
                    egui::pos2(center.x, center.y - 16.0),
                    egui::Align2::CENTER_CENTER,
                    format_bytes(total_sess),
                    egui::FontId::proportional(14.5),
                    palette.text_primary,
                );
                painter.text(
                    egui::pos2(center.x, center.y - 2.0),
                    egui::Align2::CENTER_CENTER,
                    crate::i18n::tr("monitor.status.session"),
                    egui::FontId::proportional(10.5),
                    palette.text_secondary,
                );

                ui.add_space(8.0);

                side(ui, &|ui: &mut Ui| {
                    ui.label(
                        RichText::new(format_bytes(p.traffic.session_tx))
                            .strong()
                            .size(16.0)
                            .color(ul_color),
                    );
                    ui.label(
                        RichText::new(format!("↑ {}/s", format_bytes(p.traffic.current_tx_speed)))
                            .size(12.0)
                            .color(palette.text_secondary),
                    );
                    ui.label(
                        RichText::new(crate::trf!(
                            "monitor.status.peak_s",
                            a0 = format_bytes(p.traffic.max_tx_speed)
                        ))
                        .size(11.0)
                        .color(palette.text_secondary),
                    );
                });
            });
        };

        let render_split_block = |ui: &mut Ui, right_w: f32| {
            ui.allocate_ui_with_layout(
                egui::vec2(right_w, 74.0),
                egui::Layout::centered_and_justified(egui::Direction::TopDown),
                |ui| {
                    ui.set_max_width(right_w);
                    ui.vertical(|ui| {
                        let total_sess = p.traffic.session_rx.saturating_add(p.traffic.session_tx);
                        let dl_frac = if total_sess == 0 {
                            0.5_f32
                        } else {
                            (p.traffic.session_rx as f32) / (total_sess as f32)
                        };
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(crate::i18n::tr("monitor.status.download_share"))
                                    .size(12.0)
                                    .color(dl_color),
                            );
                            ui.label(
                                RichText::new(format!("{:.0}%", dl_frac * 100.0))
                                    .strong()
                                    .size(12.0),
                            );
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    ui.label(
                                        RichText::new(format!("{:.0}%", (1.0 - dl_frac) * 100.0))
                                            .strong()
                                            .size(12.0),
                                    );
                                    ui.label(
                                        RichText::new(crate::i18n::tr(
                                            "monitor.status.upload_share",
                                        ))
                                        .size(12.0)
                                        .color(ul_color),
                                    );
                                },
                            );
                        });
                        let bar_w = ui.available_width().max(120.0);
                        let (bar_rect, _) =
                            ui.allocate_exact_size(egui::vec2(bar_w, 8.0), egui::Sense::hover());
                        let p_bar = ui.painter_at(bar_rect);
                        p_bar.rect_filled(bar_rect, 4.0, palette.border_subtle);
                        let split_x = bar_rect.left() + bar_rect.width() * dl_frac;
                        p_bar.rect_filled(
                            egui::Rect::from_min_max(
                                bar_rect.min,
                                egui::pos2(split_x, bar_rect.max.y),
                            ),
                            4.0,
                            dl_color,
                        );
                        p_bar.rect_filled(
                            egui::Rect::from_min_max(
                                egui::pos2(split_x, bar_rect.min.y),
                                bar_rect.max,
                            ),
                            4.0,
                            ul_color,
                        );

                        ui.add_space(6.0);
                        let all_rx = p.all_time_rx.saturating_add(p.traffic.session_rx);
                        let all_tx = p.all_time_tx.saturating_add(p.traffic.session_tx);
                        // Shown only while the all-time total is kept.
                        if *p.enable_traffic_counter {
                        crate::reflow::wrapped(ui, |ui| {
                            crate::widgets::row_texts(ui, crate::widgets::RowSep::None, vec![RichText::new(crate::i18n::tr("monitor.status.all_time_total"))
                                    .size(12.0)
                                    .color(palette.text_secondary).into(), RichText::new(format!("⬇ {}", format_bytes(all_rx)))
                                    .strong()
                                    .size(12.5)
                                    .color(dl_color).into()]);
                            crate::widgets::row_texts(ui, crate::widgets::RowSep::None, vec![RichText::new(format!("⬆ {}", format_bytes(all_tx)))
                                    .strong()
                                    .size(12.5)
                                    .color(ul_color).into()]);
                            if !p.traffic_counter_start.is_empty() {
                                crate::widgets::row_texts(ui, crate::widgets::RowSep::None, vec![RichText::new(crate::trf!(
                                        "monitor.status.since",
                                        a0 = p.traffic_counter_start
                                    ))
                                    .size(11.0)
                                    .color(palette.text_secondary).into()]);
                            }
                        });
                        }
                    });
                },
            );
        };

        if one_row {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 12.0;
                render_arc_block(ui, None);
                ui.add_space(12.0);
                let right_w = ui.available_width().max(180.0);
                render_split_block(ui, right_w);
            });
        } else {
            let gaps = 16.0 + 4.0 * ui.spacing().item_spacing.x;
            let side_w = ((ui.available_width() - 124.0 - gaps) * 0.5).clamp(60.0, 120.0);
            crate::widgets::centered_row(ui, Id::new("traffic_gauge_row"), |ui| render_arc_block(ui, Some(side_w)));
            ui.add_space(8.0);
            let right_w = ui.available_width().max(180.0);
            render_split_block(ui, right_w);
        }

        ui.add_space(6.0);
        fluent_card_divider(ui, palette);
        ui.add_space(6.0);

        // 5. Top 3 Active Circuits & Domains/Targets (CIRC_BW / STREAM_BW)
        let mut top_circs: Vec<(&CircuitInfo, u64, u64, u64)> = p
            .circuits
            .values()
            .filter_map(|c| {
                let rx = c.circ_bw_read.max(c.bytes_read);
                let tx = c.circ_bw_written.max(c.bytes_written);
                let tot = rx.saturating_add(tx);
                (tot > 0).then_some((c, rx, tx, tot))
            })
            .collect();
        top_circs.sort_by(|a, b| b.3.cmp(&a.3).then_with(|| a.0.id.cmp(&b.0.id)));
        let grand_circ_tot: u64 = top_circs.iter().map(|x| x.3).sum();

        let mut domain_map: HashMap<String, (u64, u64)> = HashMap::new();
        for s in p.streams.values() {
            let host = s.target.split(':').next().unwrap_or(&s.target).trim();
            let key = if host.is_empty() {
                s.target.clone()
            } else {
                host.to_string()
            };
            let ent = domain_map.entry(key).or_insert((0, 0));
            ent.0 = ent.0.saturating_add(s.bytes_read);
            ent.1 = ent.1.saturating_add(s.bytes_written);
        }
        let mut top_domains: Vec<(String, u64, u64, u64)> = domain_map
            .into_iter()
            .filter_map(|(host, (rx, tx))| {
                let tot = rx.saturating_add(tx);
                (tot > 0).then_some((host, rx, tx, tot))
            })
            .collect();
        top_domains.sort_by(|a, b| b.3.cmp(&a.3).then_with(|| a.0.cmp(&b.0)));
        let grand_dom_tot: u64 = top_domains.iter().map(|x| x.3).sum();

        let render_top_circs = |ui: &mut Ui| {
            ui.vertical(|ui| {
                ui.label(
                    RichText::new(crate::i18n::tr(
                        "monitor.status.top_3_active_circuits_circ_bw",
                    ))
                    .strong()
                    .size(13.0)
                    .color(palette.text_primary),
                );
                ui.add_space(4.0);
                if top_circs.is_empty() {
                    ui.label(
                        RichText::new(crate::i18n::tr("monitor.status.no_circuit_traffic_yet"))
                            .size(12.0)
                            .color(palette.text_secondary),
                    );
                } else {
                    for (rank, (c, rx, tx, tot)) in top_circs.iter().take(3).enumerate() {
                        let frac = if grand_circ_tot > 0 {
                            (*tot as f32 / grand_circ_tot as f32).clamp(0.0, 1.0)
                        } else {
                            0.0
                        };
                        let exit_cc = c
                            .hops
                            .last()
                            .and_then(|h| find_router(p.routers, &h.fingerprint, &h.nickname))
                            .map(|r| r.country_code.as_str())
                            .unwrap_or("");
                        let purpose_u = c.purpose.to_ascii_uppercase();
                        let is_cf = purpose_u.contains("CONFLUX")
                            || c.build_flags.iter().any(|f| f.contains("CONFLUX"));
                        let tag = if is_cf {
                            "CF"
                        } else if purpose_u.starts_with("HS_") {
                            "HS"
                        } else if purpose_u == "GENERAL" {
                            crate::i18n::tr("monitor.status.exit")
                        } else if c.purpose.is_empty() {
                            "-"
                        } else {
                            c.purpose.as_str()
                        };
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(format!("#{}", rank + 1))
                                    .strong()
                                    .color(palette.accent)
                                    .size(12.0),
                            );
                            ui.label(RichText::new(format!("#{}", c.id)).strong().size(12.0));
                            if !exit_cc.is_empty() {
                                draw_country_flag(ui, exit_cc);
                                ui.label(
                                    RichText::new(country_name(exit_cc))
                                        .size(11.5)
                                        .color(palette.text_primary),
                                );
                            }
                            ui.label(
                                RichText::new(format!("[{tag}]"))
                                    .size(11.5)
                                    .color(palette.text_secondary),
                            );
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    ui.label(
                                        RichText::new(format!("{:.0}%", frac * 100.0))
                                            .strong()
                                            .size(11.5)
                                            .color(palette.accent),
                                    );
                                    ui.label(
                                        RichText::new(format!(
                                            "↓{} / ↑{}",
                                            format_bytes(*rx),
                                            format_bytes(*tx)
                                        ))
                                        .size(11.5)
                                        .color(palette.text_secondary),
                                    );
                                },
                            );
                        });
                        let bw = ui.available_width().max(60.0);
                        let (bar_r, _) =
                            ui.allocate_exact_size(egui::vec2(bw, 4.0), egui::Sense::hover());
                        if ui.is_rect_visible(bar_r) {
                            let bp = ui.painter_at(bar_r);
                            bp.rect_filled(bar_r, 2.0, palette.border_subtle);
                            let fill_w =
                                (bar_r.width() * frac).max(if frac > 0.0 { 3.0 } else { 0.0 });
                            bp.rect_filled(
                                egui::Rect::from_min_size(
                                    bar_r.min,
                                    egui::vec2(fill_w, bar_r.height()),
                                ),
                                2.0,
                                dl_color,
                            );
                        }
                        ui.add_space(4.0);
                    }
                }
            });
        };

        let render_top_domains = |ui: &mut Ui| {
            ui.vertical(|ui| {
                ui.label(
                    RichText::new(crate::i18n::tr(
                        "monitor.status.top_3_active_destinations_stream_bw",
                    ))
                    .strong()
                    .size(13.0)
                    .color(palette.text_primary),
                );
                ui.add_space(4.0);
                if top_domains.is_empty() {
                    ui.label(
                        RichText::new(crate::i18n::tr("monitor.status.no_stream_traffic_yet"))
                            .size(12.0)
                            .color(palette.text_secondary),
                    );
                } else {
                    for (rank, (host, rx, tx, tot)) in top_domains.iter().take(3).enumerate() {
                        let frac = if grand_dom_tot > 0 {
                            (*tot as f32 / grand_dom_tot as f32).clamp(0.0, 1.0)
                        } else {
                            0.0
                        };
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(format!("#{}", rank + 1))
                                    .strong()
                                    .color(ul_color)
                                    .size(12.0),
                            );
                            let stats_txt =
                                format!("↓{} / ↑{}", format_bytes(*rx), format_bytes(*tx));
                            let pct_txt = format!("{:.0}%", frac * 100.0);
                            let host_max_w = (ui.available_width() - 140.0).max(60.0);
                            ui.allocate_ui_with_layout(
                                egui::vec2(host_max_w, 18.0),
                                egui::Layout::left_to_right(egui::Align::Center),
                                |ui| {
                                    ui.add(
                                        egui::Label::new(RichText::new(host).size(12.0)).truncate(),
                                    );
                                },
                            );
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    ui.label(
                                        RichText::new(pct_txt).strong().size(11.5).color(ul_color),
                                    );
                                    ui.label(
                                        RichText::new(stats_txt)
                                            .size(11.5)
                                            .color(palette.text_secondary),
                                    );
                                },
                            );
                        });
                        let bw = ui.available_width().max(60.0);
                        let (bar_r, _) =
                            ui.allocate_exact_size(egui::vec2(bw, 4.0), egui::Sense::hover());
                        if ui.is_rect_visible(bar_r) {
                            let bp = ui.painter_at(bar_r);
                            bp.rect_filled(bar_r, 2.0, palette.border_subtle);
                            let fill_w =
                                (bar_r.width() * frac).max(if frac > 0.0 { 3.0 } else { 0.0 });
                            bp.rect_filled(
                                egui::Rect::from_min_size(
                                    bar_r.min,
                                    egui::vec2(fill_w, bar_r.height()),
                                ),
                                2.0,
                                ul_color,
                            );
                        }
                        ui.add_space(4.0);
                    }
                }
            });
        };

        if crate::shell_layout::two_columns(ui.ctx().screen_rect().width(), ui.available_width(), 620.0) {
            ui.columns(2, |cols| {
                let w0 = cols[0].available_width();
                cols[0].set_max_width(w0);
                render_top_circs(&mut cols[0]);
                let w1 = cols[1].available_width();
                cols[1].set_max_width(w1);
                render_top_domains(&mut cols[1]);
            });
        } else {
            // No room for both: one at a time, as for the streams and sites.
            let view_id = Id::new("st_top_view");
            let mut view: usize = ui.data(|d| d.get_temp(view_id)).unwrap_or(0);
            crate::widgets::centered_row(ui, Id::new("st_top_view_row"), |ui| {
                let labels = [crate::i18n::tr("monitor.status.top_circuits_tab"), crate::i18n::tr("monitor.status.top_targets_tab")];
                crate::widgets::fluent_segmented(ui, palette, Id::new("st_top_view_seg"), &mut view, &labels);
            });
            ui.data_mut(|d| d.insert_temp(view_id, view));
            ui.add_space(4.0);
            let slide = crate::list_anim::SwitchSlide::begin(ui, view_id, view as i32);
            if view == 0 {
                render_top_circs(ui);
            } else {
                render_top_domains(ui);
            }
            slide.end(ui);
        }

        ui.add_space(6.0);
        fluent_card_divider(ui, palette);
        ui.add_space(6.0);

        // 6. CIRC_BW Protocol & Padding Overhead Analysis
        let total_cell = p
            .traffic
            .circ_cell_read
            .saturating_add(p.traffic.circ_cell_written);
        let total_deliv = p
            .traffic
            .circ_delivered_read
            .saturating_add(p.traffic.circ_delivered_written);
        let overhead_bytes = total_cell.saturating_sub(total_deliv);
        let overhead_pct = if total_cell > 0 {
            overhead_bytes as f64 / total_cell as f64 * 100.0
        } else {
            0.0
        };
        let payload_frac = if total_cell > 0 {
            (total_deliv.min(total_cell) as f32 / total_cell as f32).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let conflux_count = p
            .circuits
            .values()
            .filter(|c| {
                c.purpose.contains("CONFLUX") || c.build_flags.iter().any(|f| f.contains("CONFLUX"))
            })
            .count();

        crate::reflow::wrapped(ui, |ui| {
            crate::widgets::row_texts(ui, crate::widgets::RowSep::None, vec![RichText::new(crate::i18n::tr("monitor.status.circ_bw_overhead"))
                    .strong()
                    .size(12.5)
                    .color(palette.text_primary).into()]);
            crate::widgets::row_texts(ui, crate::widgets::RowSep::None, vec![RichText::new(crate::trf!(
                    "monitor.status.payload",
                    a0 = format_bytes(total_deliv)
                ))
                .size(12.0)
                .color(dl_color).into()]);
            crate::widgets::row_texts(ui, crate::widgets::RowSep::Line, vec![RichText::new(crate::trf!(
                    "monitor.status.total_cells",
                    a0 = format_bytes(total_cell)
                ))
                .size(12.0)
                .color(palette.text_primary).into()]);
            crate::widgets::row_texts(ui, crate::widgets::RowSep::Line, vec![RichText::new(crate::trf!(
                    "monitor.status.protocol_padding_overhead",
                    a0 = format_bytes(overhead_bytes),
                    overhead_pct = format!("{:.1}", overhead_pct)
                ))
                .size(12.0)
                .strong()
                .color(palette.status_warn).into()]);
            crate::widgets::row_texts(ui, crate::widgets::RowSep::Line, vec![RichText::new(crate::trf!(
                    "monitor.status.circuit_padding",
                    a0 = if p.circuit_padding_enabled {
                        crate::i18n::tr("monitor.status.on")
                    } else {
                        crate::i18n::tr("monitor.status.off")
                    }
                ))
                .size(12.0)
                .color(palette.text_secondary).into()]);
            crate::widgets::row_texts(ui, crate::widgets::RowSep::Line, vec![RichText::new(crate::trf!(
                    "monitor.status.conflux_circuits",
                    conflux_count = conflux_count
                ))
                .size(12.0)
                .color(palette.text_secondary).into()]);
        });
        ui.add_space(4.0);
        let ov_w = ui.available_width().max(120.0);
        let (ov_rect, _) = ui.allocate_exact_size(egui::vec2(ov_w, 6.0), egui::Sense::hover());
        if ui.is_rect_visible(ov_rect) {
            let op = ui.painter_at(ov_rect);
            op.rect_filled(ov_rect, 3.0, palette.border_subtle);
            if total_cell > 0 {
                let split_x = ov_rect.left() + ov_rect.width() * payload_frac;
                if split_x > ov_rect.left() + 1.0 {
                    op.rect_filled(
                        egui::Rect::from_min_max(ov_rect.min, egui::pos2(split_x, ov_rect.max.y)),
                        3.0,
                        dl_color,
                    );
                }
                if ov_rect.right() > split_x + 1.0 {
                    op.rect_filled(
                        egui::Rect::from_min_max(egui::pos2(split_x, ov_rect.min.y), ov_rect.max),
                        3.0,
                        palette.status_warn,
                    );
                }
            }
        }
    });

    ui.add_space(10.0);

    // World Map: one colored path per built circuit, with a legend listing each circuit.
    render_circuit_map_card(ui, palette, &p);

    ui.add_space(10.0);

    if p.server_mode != ServerMode::None {
        ui.add_space(10.0);
        fluent_card(ui, palette, |ui| {
            ui.label(
                RichText::new(crate::i18n::tr("monitor.status.server_info"))
                    .strong()
                    .size(15.0),
            );
            ui.add_space(4.0);
            crate::reflow::wrapped_controls(ui, |ui| {
                let mode_str = match p.server_mode {
                    ServerMode::Relay => crate::i18n::tr("monitor.status.relays"),
                    ServerMode::Exit => crate::i18n::tr("monitor.status.exit_relay"),
                    ServerMode::Bridge => crate::i18n::tr("monitor.status.bridge"),
                    ServerMode::None => crate::i18n::tr("monitor.status.off_2"),
                };
                crate::widgets::row_texts(ui, crate::widgets::RowSep::None, vec![crate::trf!(
                    "monitor.status.mode_nickname",
                    mode_str = mode_str,
                    a0 = p.server_nickname
                ).into()]);
                let ext = if p.server_address.is_empty() {
                    crate::i18n::tr("monitor.status.auto_detect")
                } else {
                    p.server_address
                };
                crate::widgets::row_texts(ui, crate::widgets::RowSep::None, vec![crate::trf!("monitor.status.external_address", ext = ext).into()]);
                if !p.server_address.is_empty()
                    && fluent_flat_text_button_sized(
                        ui,
                        palette,
                        Id::new("status_srv_copy_addr_btn"),
                        Some("📋"),
                        crate::i18n::tr("monitor.status.copy_address"),
                        12.5,
                    )
                    .clicked()
                {
                    ui.ctx().copy_text(p.server_address.to_string());
                }
            });
        });
    }
}

pub(crate) struct LogRow<'a> {
    date: &'a str,
    time: &'a str,
    /// Level: one of Tor's (err, warn, notice, info, debug), `TCP` for the panel's own
    /// messages, or a category with its own tab (GUARD, HS_DESC, QUERY, stderr).
    pub(crate) level: &'a str,
    /// Kind of message shown before it (Onionoo, ControlPort, a Tor status event…).
    pub(crate) kind: Option<&'a str>,
    pub(crate) message: &'a str,
}

/// Sorts a line's tag into a level: Tor's levels stay; Tor status events take their
/// severity; every tag of the panel's own messages becomes `TCP`, the tag shown as the
/// kind of message.
fn classify_log_tag<'a>(tag: &'a str, msg: &'a str) -> (&'a str, Option<&'a str>, &'a str) {
    const TOR_LEVELS: [&str; 5] = ["err", "warn", "notice", "info", "debug"];
    let lower = tag.to_ascii_lowercase();
    if TOR_LEVELS.contains(&lower.as_str()) {
        return (tag, None, msg);
    }
    if ["GUARD", "HS_DESC", "HS", QUERY_LOG_TAG, "STDERR", "SERVER"].contains(&tag.to_ascii_uppercase().as_str()) {
        return (tag, None, msg);
    }
    if tag.starts_with("STATUS_") {
        // "[STATUS_CLIENT] WARN DANGEROUS_SOCKS …": the severity is the level.
        let (sev, rest) = msg.split_once(' ').unwrap_or((msg, ""));
        let level = match sev.to_ascii_uppercase().as_str() {
            "ERR" => "err",
            "WARN" => "warn",
            _ => "notice",
        };
        return (level, Some(tag), rest.trim_start());
    }
    if tag == "NETWORK_LIVENESS" {
        let level = if msg.trim().eq_ignore_ascii_case("DOWN") { "warn" } else { "notice" };
        return (level, Some(tag), msg);
    }
    if lower == "tcp" || lower == "tcp-rs" {
        return ("TCP", None, msg);
    }
    ("TCP", Some(tag), msg)
}

pub(crate) fn parse_log_line(raw: &str) -> LogRow<'_> {
    let trimmed = raw.trim();
    if let Some(lb) = trimmed.find('[') {
        if let Some(rb_rel) = trimmed[lb + 1..].find(']') {
            let rb = lb + 1 + rb_rel;
            let level = trimmed[lb + 1..rb].trim();
            let prefix = trimmed[..lb].trim();
            let msg = trimmed[rb + 1..].trim_start();
            let mut toks = prefix.split_whitespace();
            if let (Some(_mon), Some(day), Some(time)) = (toks.next(), toks.next(), toks.next()) {
                let date_end = day.as_ptr() as usize - prefix.as_ptr() as usize + day.len();
                // A bracket inside the text of an untagged message is not a tag.
                if toks.next().is_none() {
                    let (level, kind, message) = classify_log_tag(level, msg);
                    return LogRow { date: &prefix[..date_end], time, level, kind, message };
                }
            } else {
                let (level, kind, message) = classify_log_tag(level, msg);
                return LogRow {
                    date: "-",
                    time: if prefix.is_empty() { "-" } else { prefix },
                    level,
                    kind,
                    message,
                };
            }
        }
    }
    // No tag: a message of the panel (with or without its time stamp).
    let mut toks = trimmed.splitn(4, ' ');
    if let (Some(_mon), Some(day), Some(time), Some(rest)) = (toks.next(), toks.next(), toks.next(), toks.next()) {
        if time.len() >= 8 && time.as_bytes()[2] == b':' && day.chars().all(|c| c.is_ascii_digit()) {
            let date_end = day.as_ptr() as usize - trimmed.as_ptr() as usize + day.len();
            return LogRow { date: &trimmed[..date_end], time, level: "TCP", kind: None, message: rest };
        }
    }
    LogRow {
        date: "-",
        time: "-",
        level: "TCP",
        kind: None,
        message: trimmed,
    }
}

pub struct LogViewParams<'a> {
    pub t: &'a Texts,
    pub logs: &'a [String],
    pub auto_scroll: &'a mut bool,
    pub word_wrap: &'a mut bool,
    pub limit_lines: &'a mut bool,
    pub auto_clear_on_start: &'a mut bool,
    pub write_file: bool,
    pub level_filter: &'a mut String,
    /// Tor's own log level (General settings): info / debug lines exist only from it.
    pub tor_log_level: &'a str,
    pub filter_text: &'a mut String,
    pub on_clear: &'a mut bool,
    /// 0 = all, 1 = Tor / panel log, 2 = onion services only, 3 = guard changes,
    /// 4 = the panel's outbound lookups, 5 = relay/bridge server.
    pub source: &'a mut usize,
    /// Server (relay / exit / bridge) mode is on, so the server filter is offered.
    pub server_mode: bool,
    /// An onion service runs or ran during this session (incl. temporary ones), so
    /// the onion services filter is offered.
    pub onion_services: bool,
}

/// Whether a log line is about running a relay / bridge (reachability self-tests,
/// descriptor publishing, bandwidth accounting, server transports).
pub fn is_server_log_line(line: &str) -> bool {
    let u = line.to_ascii_uppercase();
    [
        "ORPORT",
        "DIRPORT",
        "SELF-TEST",
        "REACHAB",
        "SERVER DESCRIPTOR",
        "DESCRIPTOR UPLOAD",
        "UPLOADED OUR",
        "PUBLISHING",
        "YOUR SERVER",
        "OUR RELAY",
        "AS A RELAY",
        "AS A BRIDGE",
        "ACCOUNTING",
        "BANDWIDTH SELF-TEST",
        "SERVERTRANSPORT",
        "SERVER TRANSPORT",
        "EXTORPORT",
        "GUESSED OUR IP",
        "EXIT POLICY",
        "[SERVER]",
    ]
    .iter()
    .any(|k| u.contains(k))
}

/// Whether a log line is a guard-node change (`[GUARD]`, from tor's GUARD events).
/// Level tag of the panel's own outbound lookups and opened links.
pub const QUERY_LOG_TAG: &str = "QUERY";

/// Whether a log line is one of the panel's own outbound lookups.
pub fn is_query_log_line(line: &str) -> bool {
    line.contains("[QUERY]")
}

pub fn is_guard_log_line(line: &str) -> bool {
    line.contains("[GUARD]")
}

/// Whether a log line belongs to the onion-service view.
/// The log sources offered, in order (see [`LogViewParams::source`]): onion services
/// only when one runs or ran during this session, the server only in server mode.
fn log_sources(onion: bool, server: bool) -> Vec<usize> {
    (0..=5).filter(|s| (*s != 2 || onion) && (*s != 5 || server)).collect()
}

#[cfg(test)]
mod log_source_tests {
    use super::log_sources;

    #[test]
    fn onion_and_server_tabs_only_when_used() {
        assert_eq!(log_sources(false, false), vec![0, 1, 3, 4]);
        assert_eq!(log_sources(true, false), vec![0, 1, 2, 3, 4]);
        assert_eq!(log_sources(false, true), vec![0, 1, 3, 4, 5]);
        assert_eq!(log_sources(true, true), vec![0, 1, 2, 3, 4, 5]);
    }
}

pub fn is_onion_service_log_line(line: &str) -> bool {
    let u = line.to_ascii_uppercase();
    u.contains("HS_DESC")
        || u.contains("HIDDENSERVICE")
        || u.contains("ONION SERVICE")
        || u.contains("REND")
        || u.contains("INTRO")
        || u.contains("[HS]")
        || u.contains(" POW")
}

/// How long after an animated scroll the view may lag behind the end and still count
/// as following (the animation is on its way down).
const LOG_FOLLOW_GRACE_SECS: f64 = 0.6;

/// What the log list does with its scroll position this frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogScroll {
    Stay,
    /// Straight to the end (the list was just opened or auto scroll turned on).
    Jump,
    /// Animated scroll to this row (new lines while following the end).
    Animate(usize),
}

/// Follows new log lines with an animated scroll while the view sits at the end; a
/// reader who scrolled up is left alone until back at the end.
#[derive(Debug, Clone, Copy, Default)]
struct LogFollow {
    rows: Option<usize>,
    following: bool,
    requested_at: f64,
}

impl LogFollow {
    fn step(&mut self, auto_scroll: bool, rows: usize, at_bottom: bool, now: f64) -> LogScroll {
        if !auto_scroll {
            self.rows = None;
            return LogScroll::Stay;
        }
        let Some(prev) = self.rows else {
            self.rows = Some(rows);
            self.following = true;
            self.requested_at = now;
            return LogScroll::Jump;
        };
        self.rows = Some(rows);
        if at_bottom {
            self.following = true;
        } else if now - self.requested_at >= LOG_FOLLOW_GRACE_SECS {
            self.following = false;
        }
        if rows > prev && self.following {
            self.requested_at = now;
            return LogScroll::Animate(rows - 1);
        }
        LogScroll::Stay
    }
}

pub fn render_log(ui: &mut Ui, palette: &FluentPalette, mut p: LogViewParams<'_>) {
    ui.heading(RichText::new(p.t.log).size(22.0).strong());
    ui.add_space(8.0);

    fluent_card(ui, palette, |ui| {
        let offered = log_sources(p.onion_services, p.server_mode);
        if !offered.contains(p.source) {
            *p.source = 0;
        }
        let sources: Vec<&str> = offered
            .iter()
            .map(|s| {
                crate::i18n::tr(match s {
                    1 => "monitor.log.tor_log",
                    2 => "monitor.log.onion_services",
                    3 => "monitor.log.guards",
                    4 => "monitor.log.queries",
                    5 => "monitor.log.server",
                    _ => "monitor.log.all",
                })
            })
            .collect();
        // The log tools are on this row when they fit beside the rest, else in the header
        // of the list.
        let level_w = ui.data(|d| d.get_temp::<egui::Vec2>(Id::new("log_level_grp"))).map_or(f32::INFINITY, |s| s.x);
        let row_w = crate::widgets::segmented_width(ui, &sources) + 8.0 + level_w + 3.0 * ui.spacing().item_spacing.x;
        let tools_up = row_w + 16.0 + log_tools_width(ui, p.t) <= ui.available_width();
        crate::reflow::wrapped(ui, |ui| {
            let mut seg = offered.iter().position(|s| s == p.source).unwrap_or(0);
            if crate::widgets::fluent_segmented(ui, palette, Id::new("log_source_seg"), &mut seg, &sources) {
                *p.source = offered[seg];
            }
            ui.add_space(8.0);
            crate::widgets::row_group(ui, Id::new("log_level_grp"), |ui| {
                crate::widgets::row_label_hint(ui, palette,
                    p.t.lbl_log_level,
                    &crate::trf!("monitor.log.level_filter_hint", level = log_level_label(p.t, p.tor_log_level)),
                );
                // "Info" and "Debug" lines exist only when Tor logs at that level.
                let verbose = match p.tor_log_level {
                    "debug" => 2,
                    "info" => 1,
                    _ => 0,
                };
                let mut levels = vec![
                    ("ALL".to_string(), p.t.lvl_all),
                    ("err".to_string(), p.t.lvl_err),
                    ("warn".to_string(), p.t.lvl_warn),
                    ("notice".to_string(), p.t.lvl_notice),
                ];
                if verbose >= 1 {
                    levels.push(("info".to_string(), p.t.lvl_info));
                }
                if verbose >= 2 {
                    levels.push(("debug".to_string(), p.t.lvl_debug));
                }
                levels.push(("tcp".to_string(), crate::i18n::tr("monitor.log.level_panel")));
                if !levels.iter().any(|(v, _)| v.eq_ignore_ascii_case(p.level_filter)) {
                    *p.level_filter = "ALL".to_string();
                }
                fluent_dropdown(ui, palette, Id::new("log_level_filter_dd"),
                    p.level_filter,
                    &levels,
                    100.0,
                );
            });
            // The search field is in the title bar.
            if tools_up {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    log_tools(ui, palette, &mut p, false);
                });
            }
        });
        ui.add_space(6.0);

        let q = p.filter_text.to_ascii_lowercase();
        let lf = p.level_filter.to_ascii_lowercase();
        // Row keys for the filter transition: the line's text buffer, which stays put
        // while the line is kept.
        let mut row_keys: Vec<u64> = Vec::new();
        let parsed: Vec<LogRow<'_>> = p
            .logs
            .iter()
            .filter_map(|line| {
                let query = is_query_log_line(line);
                match *p.source {
                    1 if query
                        || is_onion_service_log_line(line)
                        || is_guard_log_line(line)
                        || (p.server_mode && is_server_log_line(line)) =>
                    {
                        return None
                    }
                    2 if query || !is_onion_service_log_line(line) => return None,
                    3 if !is_guard_log_line(line) => return None,
                    4 if !query => return None,
                    5 if query || !is_server_log_line(line) => return None,
                    _ => {}
                }
                let row = parse_log_line(line);
                if lf != "all" && !row.level.eq_ignore_ascii_case(&lf) {
                    return None;
                }
                if !q.is_empty()
                    && !line.to_ascii_lowercase().contains(&q)
                    && !crate::log_i18n::translate(row.message)
                        .to_lowercase()
                        .contains(&q)
                {
                    return None;
                }
                row_keys.push(line.as_ptr() as u64);
                Some(row)
            })
            .collect();

        // A table like the other lists: column separators that can be dragged, the log
        // tools (copy, clear, options) at the right end of the header.
        let scroll_h = remaining_viewport_height(ui, 38.0, 160.0);
        let shown = parsed.len();
        let wrap = *p.word_wrap;
        let texts: Vec<std::borrow::Cow<'_, str>> = parsed
            .iter()
            .map(|item| {
                let msg = crate::log_i18n::translate(item.message);
                match item.kind {
                    Some(k) => std::borrow::Cow::Owned(format!("〔{}〕{msg}", log_kind_label(k))),
                    None => msg,
                }
            })
            .collect();
        let list_top = ui.cursor().top();
        const HEADER_H: f32 = 28.0;
        let log_avail = ui.available_width().max(320.0);
        let msg_w = (log_avail - LOG_COL_W[0] - LOG_COL_W[1] - LOG_COL_W[2] - 3.0 * ui.spacing().item_spacing.x - 20.0)
            .max(160.0);
        // New lines scroll into view with an animation while the view follows the end.
        let follow_id = Id::new("log_follow");
        let bottom_id = Id::new("log_at_bottom");
        let now = ui.input(|i| i.time);
        let at_bottom = ui.data(|d| d.get_temp::<bool>(bottom_id)).unwrap_or(false);
        let mut follow = ui.data(|d| d.get_temp::<LogFollow>(follow_id)).unwrap_or_default();
        let scroll = follow.step(*p.auto_scroll, shown, at_bottom, now);
        ui.data_mut(|d| d.insert_temp(follow_id, follow));
        let mut last_row_bottom: Option<(f32, f32)> = None;
        let mut header_free = egui::Rect::NOTHING;
        let level_order = ["all", "err", "warn", "notice", "info", "debug", "tcp"].iter().position(|l| *l == lf).unwrap_or(0);
        let mut anim = crate::list_anim::ListAnim::begin(
            ui.ctx(),
            Id::new("live_log_table_v2"),
            crate::list_anim::key(&(*p.source, &lf, &q)),
            (*p.source as i32) * 100 + level_order as i32,
            crate::list_anim::key(&(p.logs.len(), p.logs.last().map(|l| l.as_ptr() as u64))),
            20.0,
            || row_keys.clone(),
        );
        let mut tb = TableBuilder::new(ui)
            .id_salt("live_log_table_v2")
            .striped(true)
            .resizable(true)
            .auto_shrink([false, false]);
        match scroll {
            LogScroll::Jump if shown > 0 => {
                tb = tb.animate_scrolling(false).scroll_to_row(shown - 1, Some(egui::Align::BOTTOM));
            }
            LogScroll::Jump => {}
            LogScroll::Animate(row) => tb = tb.scroll_to_row(row, Some(egui::Align::BOTTOM)),
            LogScroll::Stay => {}
        }
        tb.min_scrolled_height((scroll_h - HEADER_H).max(80.0))
            .max_scroll_height((scroll_h - HEADER_H).max(80.0))
            .cell_layout(egui::Layout::left_to_right(egui::Align::Min))
            .column(Column::initial(LOG_COL_W[0]).at_least(36.0))
            .column(Column::initial(LOG_COL_W[1]).at_least(56.0))
            .column(Column::initial(LOG_COL_W[2]).at_least(40.0).clip(true))
            .column(Column::initial(msg_w).at_least(160.0).clip(true).resizable(false))
            .header(HEADER_H, |mut h| {
                for key in ["monitor.log.date", "monitor.log.time", "monitor.log.level"] {
                    h.col(|ui| {
                        ui.centered_and_justified(|ui| {
                            ui.label(RichText::new(crate::i18n::tr(key)).strong());
                        });
                    });
                }
                h.col(|ui| {
                    ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        ui.label(RichText::new(crate::i18n::tr("monitor.log.message")).strong());
                        let cell = ui.max_rect();
                        let mut free = egui::Rect::from_min_max(egui::pos2(ui.cursor().left(), cell.top()), cell.max);
                        if !tools_up {
                            // A narrow column has room for the icons only.
                            let icons_only = ui.available_width() < log_tools_width(ui, p.t) + 8.0;
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                free.max.x = log_tools(ui, palette, &mut p, icons_only).left();
                            });
                        }
                        header_free = free;
                    });
                });
            })
            .body(|mut body| {
                anim.set_viewport(body.ui_mut());
                // Wrapped lines: each row as tall as its text in the message column.
                let msg_w = (body.widths()[3] - 8.0).max(60.0);
                let heights: Vec<f32> = if wrap {
                    let font = egui::FontId::monospace(12.0);
                    body.ui_mut().fonts(|f| {
                        texts
                            .iter()
                            .map(|t| f.layout(t.to_string(), font.clone(), Color32::WHITE, msg_w).size().y.max(14.0) + 6.0)
                            .collect()
                    })
                } else {
                    vec![20.0; texts.len()]
                };
                body.heterogeneous_rows(heights.into_iter(), |mut row| {
                    let i = row.index();
                    let item = &parsed[i];
                    let lvl_lower = item.level.to_ascii_lowercase();
                    let is_tcp_log = lvl_lower == "tcp"
                        || lvl_lower.contains("tcp-rs")
                        // Level tags written by the panel itself (data, not UI text).
                        || lvl_lower.contains("控制")
                        || lvl_lower.contains("control");
                    let col = if lvl_lower.contains("err") {
                        palette.status_err
                    } else if lvl_lower.contains("warn") {
                        palette.status_warn
                    } else if is_tcp_log {
                        // Sky blue; a deeper shade stays readable on the light theme.
                        if palette.dark { Color32::from_rgb(56, 189, 248) } else { Color32::from_rgb(2, 132, 199) }
                    } else if lvl_lower.contains("notice") {
                        palette.accent
                    } else {
                        palette.text_secondary
                    };
                    let tcp_bg = if is_tcp_log { crate::theme_win11::rgba(14, 165, 233, 30) } else { Color32::TRANSPARENT };
                    let k = row_keys[i];
                    row.col(|ui| {
                        anim.paint(ui, i, k, |ui| ui.centered_and_justified(|ui| {
                            ui.label(RichText::new(item.date).size(12.0).color(palette.text_secondary));
                        }));
                    });
                    row.col(|ui| {
                        anim.paint(ui, i, k, |ui| ui.centered_and_justified(|ui| {
                            ui.label(RichText::new(item.time).monospace().size(12.0));
                        }));
                    });
                    row.col(|ui| {
                        anim.paint(ui, i, k, |ui| ui.centered_and_justified(|ui| {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(log_level_label(p.t, item.level))
                                        .strong()
                                        .size(11.5)
                                        .color(col)
                                        .background_color(tcp_bg),
                                )
                                .truncate(),
                            );
                        }));
                    });
                    row.col(|ui| {
                        if i + 1 == shown {
                            last_row_bottom = Some((ui.max_rect().bottom(), ui.clip_rect().bottom()));
                        }
                        let rt = RichText::new(texts[i].as_ref()).monospace().size(12.0).background_color(tcp_bg);
                        anim.paint(ui, i, k, |ui| {
                            if wrap {
                                ui.add(egui::Label::new(rt).wrap());
                            } else {
                                // The label itself shows the whole text on hover when it is cut.
                                ui.add(egui::Label::new(rt).truncate());
                            }
                        });
                    });
                });
            });
        let at_bottom_now = shown == 0 || last_row_bottom.is_some_and(|(b, clip)| b <= clip + 3.0);
        ui.data_mut(|d| d.insert_temp(bottom_id, at_bottom_now));
        // Number of entries at the right end of the header; without room there, in the top
        // right corner of the list (stays put while scrolling).
        let galley = ui.painter().layout_no_wrap(
            crate::trf!("monitor.log.entries", a0 = shown),
            egui::FontId::proportional(12.0),
            palette.text_secondary,
        );
        let start = crate::reflow::begin(ui);
        let (pos, in_header) = log_count_pos(
            galley.size(),
            header_free,
            egui::pos2(ui.max_rect().right(), list_top + HEADER_H),
        );
        let area = egui::Rect::from_min_size(pos, galley.size());
        if !in_header {
            ui.painter().rect_filled(area.expand2(egui::vec2(6.0, 2.0)), 4.0, palette.bg_card.gamma_multiply(0.92));
        }
        ui.painter().galley(pos, galley, palette.text_secondary);
        crate::reflow::end_in_card(ui, Id::new("log_count"), start, area);
    });
}

/// Where the number of entries goes: in the free part of the header when it fits, else
/// just below the header. True: in the header. `corner`: the header's bottom right corner.
fn log_count_pos(size: egui::Vec2, header_free: egui::Rect, corner: egui::Pos2) -> (egui::Pos2, bool) {
    if header_free.is_positive() && header_free.width() >= size.x + 32.0 {
        (egui::pos2(header_free.right() - size.x - 12.0, header_free.center().y - size.y * 0.5), true)
    } else {
        (egui::pos2(corner.x - size.x - 18.0, corner.y + 8.0), false)
    }
}

/// Width of [`log_tools`] with its texts.
fn log_tools_width(ui: &Ui, t: &Texts) -> f32 {
    let button = |s: &str| {
        let font = egui::FontId::proportional(14.5);
        ui.painter().layout_no_wrap(s.to_string(), font, Color32::WHITE).size().x + 43.0
    };
    button(t.btn_copy_all) + button(t.btn_clear) + 28.0 + 2.0 * ui.spacing().item_spacing.x
}

/// Copy, clear and the "…" menu of the log, from the right end of a row leftwards.
/// Returns the area they take.
fn log_tools(ui: &mut Ui, palette: &FluentPalette, p: &mut LogViewParams<'_>, icons_only: bool) -> egui::Rect {
    crate::reflow::group(ui, Id::new("log_tools"), true, |ui| {
        let tool_label = |s: &'static str| if icons_only { "" } else { s };
        let opts_resp = draw_ellipsis_button(ui, palette, Id::new("log_opts_btn"))
            .on_hover_text(crate::i18n::tr("monitor.log.log_display_clearing_options"));
        let mut area = opts_resp.rect;
        let popup_id = Id::new("log_opts_popup");
        if opts_resp.clicked() {
            ui.memory_mut(|m| m.toggle_popup(popup_id));
        }
        fluent_popup_below(ui, palette, popup_id, &opts_resp, 180.0, |ui| {
            ui.set_min_width(160.0);
            fluent_checkbox(ui, palette, p.auto_scroll, p.t.lbl_auto_scroll);
            fluent_checkbox(ui, palette, p.word_wrap, crate::i18n::tr("monitor.log.word_wrap"));
            fluent_checkbox(ui, palette, p.limit_lines, p.t.opt_limit_log_lines);
            if !p.write_file {
                *p.auto_clear_on_start = true;
            }
            ui.add_enabled_ui(p.write_file, |ui| {
                fluent_checkbox(ui, palette, p.auto_clear_on_start, p.t.opt_auto_clear_log)
                    .on_disabled_hover_text(crate::i18n::tr("monitor.log.without_write_log_file_log_lives"));
            });
        });
        let clear = draw_flat_tool_button(ui, palette, Id::new("log_clear_btn"), ToolIcon::Trash, tool_label(p.t.btn_clear), true, 14.5)
            .on_hover_text(p.t.btn_clear);
        if clear.clicked() {
            *p.on_clear = true;
        }
        area = area.union(clear.rect);
        let copy = draw_flat_tool_button(ui, palette, Id::new("log_copy_all_btn"), ToolIcon::Copy, tool_label(p.t.btn_copy_all), true, 14.5)
            .on_hover_text(p.t.btn_copy_all);
        if copy.clicked() {
            ui.ctx().copy_text(p.logs.join("\n"));
        }
        area = area.union(copy.rect);
        (area, area)
    })
}

#[cfg(test)]
mod log_header_tests {
    use super::*;
    use egui::{pos2, vec2, Rect};

    #[test]
    fn the_number_of_entries_moves_below_a_header_without_room() {
        let size = vec2(80.0, 14.0);
        let corner = pos2(600.0, 128.0);
        let header = |w: f32| Rect::from_min_max(pos2(600.0 - w, 100.0), corner);
        let (pos, up) = log_count_pos(size, header(200.0), corner);
        assert!(up && pos.y > 100.0 && pos.y + size.y < 128.0 && pos.x + size.x < 600.0);
        let (pos, up) = log_count_pos(size, header(100.0), corner);
        assert!(!up && pos.y >= 128.0 && pos.x + size.x < 600.0);
        assert!(!log_count_pos(size, Rect::NOTHING, corner).1);
    }
}

/// The level tag of a log line in the interface language (unknown tags as written).
fn log_level_label<'a>(t: &Texts, level: &'a str) -> std::borrow::Cow<'a, str> {
    let u = level.trim().to_ascii_uppercase();
    let s: &str = match u.as_str() {
        "ERR" | "ERROR" => t.lvl_err,
        "WARN" | "WARNING" => t.lvl_warn,
        "NOTICE" => t.lvl_notice,
        "INFO" => t.lvl_info,
        "DEBUG" => t.lvl_debug,
        "TCP" | "TCP-RS" => crate::i18n::tr("monitor.log.level_panel"),
        "GUARD" => crate::i18n::tr("monitor.log.level_guard"),
        QUERY_LOG_TAG => crate::i18n::tr("monitor.log.level_query"),
        "HS_DESC" | "HS" => crate::i18n::tr("monitor.log.level_onion"),
        "STDERR" => crate::i18n::tr("monitor.log.level_stderr"),
        _ => return std::borrow::Cow::Owned(u),
    };
    std::borrow::Cow::Borrowed(s)
}

/// The kind of a message, shown before it in the log.
fn log_kind_label(kind: &str) -> &str {
    match kind {
        "NETWORK_LIVENESS" => crate::i18n::tr("monitor.log.level_network"),
        "STATUS_CLIENT" => crate::i18n::tr("monitor.log.kind_client"),
        "STATUS_SERVER" => crate::i18n::tr("monitor.log.kind_server"),
        "STATUS_GENERAL" => crate::i18n::tr("monitor.log.kind_general"),
        _ => kind,
    }
}

/// Name shown for the program at the application end of a stream: Tor Browser,
/// Firefox or the file name.
fn classify_program(path: &str, is_tor_browser: bool) -> String {
    let name = path.rsplit(['\\', '/']).next().unwrap_or(path);
    if name.is_empty() {
        String::new()
    } else if is_tor_browser {
        "Tor Browser".to_string()
    } else if name.eq_ignore_ascii_case("firefox.exe") {
        "Firefox".to_string()
    } else {
        name.to_string()
    }
}

/// [`classify_program`] for a stream's program; Tor Browser's firefox.exe has the
/// `TorBrowser` folder beside it (checked once per path).
pub(crate) fn program_label(path: &str) -> String {
    thread_local! {
        static TB: std::cell::RefCell<std::collections::HashMap<String, bool>> = Default::default();
    }
    if path.is_empty() {
        return String::new();
    }
    let tb = TB.with(|m| {
        let mut m = m.borrow_mut();
        if let Some(v) = m.get(path) {
            return *v;
        }
        let v = std::path::Path::new(path).parent().is_some_and(|d| d.join("TorBrowser").is_dir());
        if m.len() >= 256 {
            m.clear();
        }
        m.insert(path.to_string(), v);
        v
    });
    classify_program(path, tb)
}

/// The source column of a stream: the program's icon and name (path and address on
/// hover), or the address when the program is unknown.
fn source_cell(ui: &mut Ui, s: &StreamInfo) {
    let addr = if s.source_addr.is_empty() { "127.0.0.1" } else { s.source_addr.as_str() };
    let label = program_label(&s.source_app);
    if label.is_empty() {
        ui.label(addr);
        return;
    }
    let r = ui
        .horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 5.0;
            if let Some(tex) = program_icon(ui.ctx(), &s.source_app) {
                ui.add(egui::Image::new(&tex).fit_to_exact_size(egui::vec2(16.0, 16.0)));
            }
            ui.add(egui::Label::new(label).truncate());
        })
        .response;
    r.on_hover_text(format!("{}\n{addr}", s.source_app));
}

/// The program's icon as a texture, read once per program (None: it has none).
fn program_icon(ctx: &egui::Context, path: &str) -> Option<egui::TextureHandle> {
    thread_local! {
        static ICONS: std::cell::RefCell<std::collections::HashMap<String, Option<egui::TextureHandle>>> = Default::default();
    }
    ICONS.with(|m| {
        let mut m = m.borrow_mut();
        if let Some(v) = m.get(path) {
            return v.clone();
        }
        let tex = crate::platform::net::program_icon(path).map(|(w, h, px)| {
            let img = egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], &px);
            ctx.load_texture(format!("program_icon:{path}"), img, egui::TextureOptions::LINEAR)
        });
        if m.len() >= 128 {
            m.clear();
        }
        m.insert(path.to_string(), tex.clone());
        tex
    })
}

/// Place of a country filter in the country menu (sets the direction of the list
/// transition): all, then the groups, then single countries.
fn country_filter_order(f: &str) -> i32 {
    const GROUPS: [&str; 6] = ["GRP:5EYES", "GRP:9EYES", "GRP:14EYES", "GRP:EU", "GRP:NA", "GRP:"];
    if f == "ALL" {
        0
    } else {
        GROUPS.iter().position(|g| f.starts_with(g)).map_or(100, |i| i as i32 + 1)
    }
}

/// Initial widths of the date, time and level columns of the log.
const LOG_COL_W: [f32; 3] = [56.0, 96.0, 56.0];

pub struct CircuitsViewParams<'a> {
    pub t: &'a Texts,
    pub circuits: &'a [CircuitInfo],
    pub streams: &'a [StreamInfo],
    pub routers: &'a [RouterInfo],
    pub configured_bridges: &'a [String],
    pub lists: &'a mut ListsConfig,
    pub lists_mode_active: bool,
    pub guard_assign_allowed: bool,
    pub selected_circuit_id: &'a mut Option<String>,
    pub manual_selection: &'a mut bool,
    pub view: &'a mut CircuitView,
    /// Search text (title bar): circuit number, purpose, relay name, fingerprint,
    /// address or country.
    pub filter_text: &'a str,
    pub sort_by: &'a mut CircuitSortBy,
    /// Relay addresses with their port, and the IPv6 address in the tooltip.
    pub show_port_with_ip: &'a mut bool,
    pub inspected_relay: &'a mut Option<String>,
    pub onionoo_state: Option<&'a OnionooFetchState>,
    pub on_retry_onionoo: &'a mut bool,
    pub enable_onionoo_api: bool,
    pub close_circuit_id: &'a mut Option<String>,
    pub close_stream_id: &'a mut Option<String>,
    pub on_scan_fps: &'a mut Option<(Vec<String>, bool, bool)>,
    pub on_lists_changed: &'a mut bool,
    pub on_jump_to_relay: &'a mut Option<String>,
    pub on_jump_to_country: &'a mut Option<String>,
    pub diag_anomalies: &'a [crate::diagnostics::AnomalyItem],
    pub diag_action: &'a mut crate::diagnostics::DiagAction,
    pub renew_site_circuits: &'a mut Option<Vec<String>>,
}

fn yes_no(v: Option<bool>, yes: &str, no: &str) -> String {
    match v {
        Some(true) => yes.to_string(),
        Some(false) => no.to_string(),
        None => "—".to_string(),
    }
}

/// From this card width on, the traffic gauge and the share bar are on one row; below it
/// they are stacked and centred.
const TRAFFIC_ROW_MIN_W: f32 = 540.0;

/// Tor version check (part of the health card): local version, consensus verdict,
/// latest release and the manual check button.
fn render_version_section(ui: &mut Ui, palette: &FluentPalette, p: &mut StatusViewParams<'_>) {
    let ch = match p.release_channel {
        TorReleaseChannel::Stable => "Stable",
        TorReleaseChannel::Alpha => "Alpha",
    };
    crate::widgets::text_and_controls(
        ui,
        Id::new("status_tor_ver_row"),
        |ui| {
            ui.label(
                RichText::new(crate::trf!(
                    "monitor.version_section.tor_version_security_check",
                    ch = ch
                ))
                .strong()
                .size(15.0),
            );
        },
        |ui| {
            if fluent_flat_text_button(
                ui,
                palette,
                Id::new("status_check_tor_ver_btn"),
                Some("🔍"),
                crate::i18n::tr("monitor.version_section.check_tor_updates_now"),
            )
            .clicked()
            {
                *p.on_check_update = true;
            }
        },
    );
    ui.add_space(4.0);
    let has_local_tor = p.version_check.current_version.is_some();
    let cur_str = p
        .version_check
        .current_version
        .map(|v| v.to_string())
        .unwrap_or_else(|| {
            crate::i18n::tr("monitor.version_section.tor_exe_not_detected").to_string()
        });
    ui.label(crate::trf!(
        "monitor.version_section.current_tor_version",
        cur_str = cur_str
    ));

    let vc = p.version_check;
    let rec = if has_local_tor { vc.consensus_recommended } else { None };
    // The newest Expert Bundle as a link (opens the download page).
    let bundle_link = |ui: &mut Ui, text: String, col: Color32| {
        let dl = crate::widgets::link_url(ui.ctx(), &vc.download_url);
        if ui.link(RichText::new(text).color(col).underline()).on_hover_text(&dl).clicked() {
            crate::widgets::open_link(ui.ctx(), &dl);
        }
    };
    match (vc.latest_expert_bundle_tor, has_local_tor) {
        (Some(latest_eb_tor), false) => {
            let eb_ver = vc.latest_expert_bundle.as_deref().unwrap_or("?");
            crate::reflow::wrapped(ui, |ui| {
                ui.colored_label(palette.status_warn, crate::i18n::tr("monitor.version_section.local_tor_exe_not_found_so"));
                bundle_link(ui, format!("{eb_ver} (tor {latest_eb_tor})"), palette.accent);
            });
        }
        (Some(latest_eb_tor), true) => {
            // One line: whether this is the newest release and whether the network
            // (the consensus) still recommends it.
            let eb_ver = vc.latest_expert_bundle.as_deref().unwrap_or("?");
            let new_ver = crate::trf!("monitor.version_section.new_version_tor", eb_ver = eb_ver, latest_eb_tor = latest_eb_tor);
            crate::reflow::wrapped(ui, |ui| match (vc.update_available, rec) {
                (_, Some(false)) => {
                    ui.colored_label(palette.status_err, crate::i18n::tr("monitor.version_section.not_recommended_update"));
                    bundle_link(ui, new_ver, palette.status_err);
                }
                (true, _) => {
                    let key = if rec == Some(true) {
                        "monitor.version_section.update_still_recommended"
                    } else {
                        "monitor.version_section.tor_expert_bundle_update_available"
                    };
                    ui.colored_label(palette.status_warn, crate::i18n::tr(key));
                    bundle_link(ui, new_ver, palette.status_warn);
                }
                (false, Some(true)) => {
                    ui.colored_label(
                        palette.status_ok,
                        crate::trf!("monitor.version_section.latest_and_recommended", eb_ver = eb_ver, latest_eb_tor = latest_eb_tor),
                    );
                }
                (false, None) => {
                    ui.colored_label(
                        palette.status_ok,
                        crate::trf!("monitor.version_section.you_have_latest_windows_tor_expert", eb_ver = eb_ver, latest_eb_tor = latest_eb_tor),
                    );
                }
            });
        }
        (None, _) => {
            // The newest release is not known (yet): the consensus verdict alone, and
            // the source release as a reference.
            match rec {
                Some(true) if !vc.update_available => {
                    ui.colored_label(palette.status_ok, crate::i18n::tr("monitor.version_section.consensus_check_version_tor_project_s"));
                }
                Some(true) => {
                    ui.colored_label(palette.status_warn, crate::i18n::tr("monitor.version_section.consensus_check_version_still_allowed_by"));
                }
                Some(false) => {
                    ui.colored_label(palette.status_err, crate::i18n::tr("monitor.version_section.consensus_warning_tor_version_outdated_update"));
                }
                None => {}
            }
            ui.label(RichText::new(&vc.status_message).size(12.5).color(palette.text_secondary));
            if let Some(tag) = &vc.latest_tor_tag {
                let src_kind = if vc.latest_is_prerelease {
                    crate::i18n::tr("monitor.version_section.alpha")
                } else {
                    crate::i18n::tr("monitor.version_section.stable")
                };
                ui.label(
                    RichText::new(crate::trf!("monitor.version_section.little_t_tor_source_reference", src_kind = src_kind, tag = tag))
                        .size(12.0)
                        .color(palette.text_secondary),
                );
            }
        }
    }
}


/// "Connection health & statistics": tor's own status, circuits by purpose, guards in
/// use, accounting, onion services. Everything here is local (ControlPort / memory).
/// Whether the Tor version check found something to act on (no tor.exe, outdated
/// in the consensus, or a newer Expert Bundle).
fn tor_version_problem(p: &StatusViewParams<'_>) -> bool {
    let vc = p.version_check;
    vc.current_version.is_none() || vc.consensus_recommended == Some(false) || vc.update_available
}

/// One-line highlights of the folded health card (problems in warning colours).
fn render_health_summary(ui: &mut Ui, palette: &FluentPalette, p: &StatusViewParams<'_>) {
    let h = p.health;
    let built = p
        .circuits
        .values()
        .filter(|c| c.status == tcp_core::models::CircuitStatus::Built)
        .count();
    let dot = crate::widgets::RowSep::Dot(palette.text_secondary);
    let item = |ui: &mut Ui, sep: crate::widgets::RowSep, k: &str, v: String, col: Color32| {
        let (k, v) = (RichText::new(k).size(12.5).color(palette.text_secondary), RichText::new(v).size(12.5).color(col));
        crate::widgets::row_texts(ui, sep, vec![k.into(), v.into()]);
    };
    crate::reflow::wrapped(ui, |ui| {
        let net_col = if h.network_live == Some(false) { palette.status_err } else { palette.text_primary };
        item(
            ui,
            crate::widgets::RowSep::None,
            crate::i18n::tr("monitor.health_card.network"),
            yes_no(h.network_live, crate::i18n::tr("monitor.health_card.up"), crate::i18n::tr("monitor.health_card.down")),
            net_col,
        );
        let circ_col = if h.circuit_established == Some(false) { palette.status_warn } else { palette.text_primary };
        item(
            ui,
            dot,
            crate::i18n::tr("monitor.health_card.circuits_usable"),
            yes_no(h.circuit_established, crate::i18n::tr("monitor.health_card.yes"), crate::i18n::tr("monitor.health_card.no")),
            circ_col,
        );
        item(
            ui,
            dot,
            crate::i18n::tr("monitor.health_card.built_circuits"),
            crate::trf!("monitor.health_card.sum_count", n = built),
            palette.text_primary,
        );
        item(
            ui,
            dot,
            crate::i18n::tr("monitor.health_card.streams"),
            crate::trf!("monitor.health_card.text_3", open_streams = p.streams.len()),
            palette.text_primary,
        );
        let vc = p.version_check;
        let (txt, col) = match vc.current_version {
            None => (crate::i18n::tr("monitor.health_card.sum_ver_missing").to_string(), palette.status_warn),
            Some(v) if vc.consensus_recommended == Some(false) => {
                (crate::trf!("monitor.health_card.sum_ver_outdated", v = v), palette.status_err)
            }
            Some(v) if vc.update_available => (crate::trf!("monitor.health_card.sum_ver_update", v = v), palette.status_warn),
            Some(v) => (crate::trf!("monitor.health_card.sum_ver_ok", v = v), palette.status_ok),
        };
        crate::widgets::row_texts(ui, dot, vec![RichText::new(txt).size(12.5).color(col).into()]);
    });
}

fn render_health_card(ui: &mut Ui, palette: &FluentPalette, p: &mut StatusViewParams<'_>) {
    let h = p.health;
    // Folded by default; opened on arriving at the page when the version check found
    // something to act on (the user can still fold it again).
    let ctx = ui.ctx().clone();
    let exp_id = Id::new("health_card_expanded");
    let pass_id = Id::new("health_card_last_pass");
    let pass = ctx.cumulative_pass_nr();
    let last = ctx.data(|d| d.get_temp::<u64>(pass_id));
    ctx.data_mut(|d| d.insert_temp(pass_id, pass));
    let arriving = last.is_none_or(|l| pass > l + 2);
    let mut expanded = crate::widgets::fold_get(&ctx, &crate::widgets::fold_key(exp_id), false);
    if arriving && tor_version_problem(p) && !expanded {
        expanded = true;
        crate::widgets::fold_set(&ctx, &crate::widgets::fold_key(exp_id), true);
    }
    let exp_t = crate::motion::spring_bool(&ctx, exp_id.with("anim"), expanded);
    fluent_card(ui, palette, |ui| {
        let head_rect_id = exp_id.with("head_rect");
        let prev_head_rect = ui
            .ctx()
            .data(|d| d.get_temp::<egui::Rect>(head_rect_id))
            .unwrap_or_else(|| {
                egui::Rect::from_min_size(ui.cursor().min, egui::vec2(ui.available_width(), 28.0))
            });
        let head_click = ui.interact(
            prev_head_rect,
            exp_id.with("head_click"),
            egui::Sense::click(),
        );
        crate::widgets::suppress_press_feedback(ui.ctx(), head_click.id);
        let head_hov = crate::motion::animate_bool_ease_in_out(ui.ctx(), exp_id.with("hov"), head_click.hovered());
        let head_pressed = head_click.is_pointer_button_down_on();
        let head = ui.horizontal(|ui| {
            ui.label(
                RichText::new(crate::i18n::tr(
                    "monitor.health_card.connection_health_statistics",
                ))
                .strong()
                .size(15.0),
            );
            if let Some(t) = &h.updated_at {
                let note = crate::trf!("monitor.health_card.reported_by_tor_at_updated_every", t = t);
                crate::widgets::heading_note(ui, &note, 12.0, palette.text_secondary, 28.0);
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let (r, _) = ui.allocate_exact_size(egui::vec2(28.0, 28.0), egui::Sense::hover());
                if head_hov > 0.01 {
                    ui.painter().rect_filled(
                        r,
                        egui::CornerRadius::same(6),
                        crate::theme_win11::rgba(
                            palette.bg_control_hover.r(),
                            palette.bg_control_hover.g(),
                            palette.bg_control_hover.b(),
                            (220.0 * head_hov) as u8,
                        ),
                    );
                }
                if head_pressed {
                    let veil = if palette.dark {
                        Color32::from_black_alpha(46)
                    } else {
                        crate::theme_win11::rgba(255, 255, 255, 80)
                    };
                    ui.painter().rect_filled(r, egui::CornerRadius::same(6), veil);
                }
                crate::motion::paint_morph_chevron(
                    ui.painter(),
                    r.center(),
                    4.0,
                    2.0,
                    exp_t,
                    palette.text_secondary,
                );
            });
        });
        ui.ctx()
            .data_mut(|d| d.insert_temp(head_rect_id, head.response.rect));
        if head_click
            .on_hover_cursor(egui::CursorIcon::PointingHand)
            .clicked()
        {
            expanded = !expanded;
            crate::widgets::fold_set(ui.ctx(), &crate::widgets::fold_key(exp_id), expanded);
        }
        // Shown folded or not: without GeoIP, country entries do nothing.
        if p.geoip_missing {
            ui.add_space(4.0);
            ui.add(
                egui::Label::new(
                    RichText::new(crate::i18n::tr("monitor.health_card.no_geoip_file_found_relay_countries"))
                        .size(12.0)
                        .color(palette.status_warn),
                )
                .wrap(),
            );
        }
        crate::widgets::animated_fold_body(ui, exp_id.with("summary"), !expanded, |ui| {
            ui.add_space(4.0);
            render_health_summary(ui, palette, &*p);
        });
        crate::widgets::animated_fold_body(ui, exp_id.with("detail"), expanded, |ui| {
        ui.add_space(4.0);
        let running = matches!(p.state, TorProcessState::Running);
        // Two fixed-width columns; long values (purposes, guard lists) wrap inside their
        // column instead of stretching the card past the page edge.
        let row = |ui: &mut Ui, k: &str, v: String, hint: &str| {
            ui.horizontal_top(|ui| {
                ui.add_sized(
                    [120.0, 18.0],
                    egui::Label::new(RichText::new(k).size(12.5).color(palette.text_secondary)),
                )
                .on_hover_text(hint);
                ui.add(
                    egui::Label::new(RichText::new(v).size(12.5).color(palette.text_primary))
                        .wrap(),
                );
            });
        };
        ui.columns(2, |cols| {
            let (left, right) = cols.split_at_mut(1);
            let ui = &mut left[0];
            {
                row(
                    ui,
                    crate::i18n::tr("monitor.health_card.network"),
                    yes_no(
                        h.network_live,
                        crate::i18n::tr("monitor.health_card.up"),
                        crate::i18n::tr("monitor.health_card.down"),
                    ),
                    crate::i18n::tr(
                        "monitor.health_card.network_liveness_whether_tor_thinks_network",
                    ),
                );
                row(
                    ui,
                    crate::i18n::tr("monitor.health_card.dormant"),
                    yes_no(
                        h.dormant,
                        crate::i18n::tr("monitor.health_card.dormant_no_new_circuits"),
                        crate::i18n::tr("monitor.health_card.active"),
                    ),
                    crate::i18n::tr("monitor.health_card.dormant_after_long_idle_time_tor"),
                );
                row(
                    ui,
                    crate::i18n::tr("monitor.health_card.circuits_usable"),
                    yes_no(
                        h.circuit_established,
                        crate::i18n::tr("monitor.health_card.yes"),
                        crate::i18n::tr("monitor.health_card.no"),
                    ),
                    "status/circuit-established",
                );
                row(
                    ui,
                    crate::i18n::tr("monitor.health_card.directory_info"),
                    yes_no(
                        h.enough_dir_info,
                        crate::i18n::tr("monitor.health_card.enough"),
                        crate::i18n::tr("monitor.health_card.not_enough"),
                    ),
                    crate::i18n::tr("monitor.health_card.status_enough_dir_info_whether_tor"),
                );
                row(
                    ui,
                    crate::i18n::tr("monitor.health_card.consensus_relays"),
                    if p.relay_count > 0 {
                        p.relay_count.to_string()
                    } else {
                        "—".into()
                    },
                    crate::i18n::tr("monitor.health_card.consensus_relays_hint"),
                );
            }
            let ui = &mut right[0];
            {
                let built: Vec<&CircuitInfo> = p
                    .circuits
                    .values()
                    .filter(|c| c.status == tcp_core::models::CircuitStatus::Built)
                    .collect();
                let mut by_purpose: std::collections::BTreeMap<&'static str, usize> =
                    Default::default();
                for c in &built {
                    *by_purpose
                        .entry(circuit_purpose_label(&c.purpose))
                        .or_default() += 1;
                }
                let pending = p.circuits.len() - built.len();
                let purposes = if by_purpose.is_empty() {
                    "—".to_string()
                } else {
                    by_purpose
                        .iter()
                        .map(|(k, v)| format!("{k} {v}"))
                        .collect::<Vec<_>>()
                        .join(" · ")
                };
                row(
                    ui,
                    crate::i18n::tr("monitor.health_card.built_circuits"),
                    crate::trf!(
                        "monitor.health_card.building",
                        a0 = built.len(),
                        pending = pending
                    ),
                    crate::i18n::tr("monitor.health_card.circuits_whose_status_built"),
                );
                row(
                    ui,
                    crate::i18n::tr("monitor.health_card.circuit_purposes"),
                    purposes,
                    crate::i18n::tr("monitor.health_card.grouped_by_purpose_tor_reports"),
                );
                let mut guards: Vec<String> = built
                    .iter()
                    .filter_map(|c| c.hops.first())
                    .map(|h| {
                        if h.nickname.is_empty() {
                            h.fingerprint.chars().take(8).collect()
                        } else {
                            h.nickname.clone()
                        }
                    })
                    .collect();
                guards.sort();
                guards.dedup();
                row(
                    ui,
                    crate::i18n::tr("monitor.health_card.entry_relays_use"),
                    if guards.is_empty() {
                        "—".into()
                    } else {
                        crate::trf!(
                            "monitor.health_card.text",
                            a0 = guards.len(),
                            a1 = guards.join(crate::i18n::tr("monitor.health_card.text_2"))
                        )
                    },
                    crate::i18n::tr(
                        "monitor.health_card.first_hop_current_circuits_guards_bridges",
                    ),
                );
                let open_streams = p.streams.len();
                row(
                    ui,
                    crate::i18n::tr("monitor.health_card.streams"),
                    crate::trf!("monitor.health_card.text_3", open_streams = open_streams),
                    crate::i18n::tr("monitor.health_card.connections_currently_going_through_tor"),
                );
                if h.accounting_enabled {
                    let v = match h.accounting_bytes {
                        Some((r, w, lr, lw)) => crate::trf!(
                            "monitor.health_card.used_left",
                            a0 = format_bytes(r),
                            a1 = format_bytes(w),
                            a2 = format_bytes(lr),
                            a3 = format_bytes(lw)
                        ),
                        None => "—".into(),
                    };
                    row(
                        ui,
                        crate::i18n::tr("monitor.health_card.traffic_quota"),
                        v,
                        crate::i18n::tr("monitor.health_card.usage_current_accountingmax_period"),
                    );
                    row(
                        ui,
                        crate::i18n::tr("monitor.health_card.quota_state"),
                        crate::trf!(
                            "monitor.health_card.period_ends",
                            a0 = h
                                .accounting_hibernating
                                .clone()
                                .unwrap_or_else(|| "—".into()),
                            a1 = h
                                .accounting_interval_end
                                .clone()
                                .unwrap_or_else(|| "—".into())
                        ),
                        crate::i18n::tr("monitor.health_card.awake_normal_soft_hard_close_at"),
                    );
                }
                if let Some((n, intro, rend)) = p.hs_totals {
                    row(
                        ui,
                        crate::i18n::tr("monitor.log.onion_services"),
                        crate::trf!(
                            "monitor.health_card.enabled_intro_requests_rendezvous",
                            n = n,
                            intro = intro,
                            rend = rend
                        ),
                        crate::i18n::tr(
                            "monitor.health_card.intro_rendezvous_counts_need_metricsport",
                        ),
                    );
                }
            }
        });
        if !running && h.updated_at.is_none() {
            ui.label(
                RichText::new(crate::i18n::tr(
                    "monitor.health_card.tor_s_status_appears_here_once",
                ))
                .size(12.0)
                .color(palette.text_secondary),
            );
        }
        ui.add_space(6.0);
        fluent_card_divider(ui, palette);
        ui.add_space(4.0);
        render_version_section(ui, palette, p);
        });
    });
}

/// A circuit's purpose in the interface language, as detailed as Tor reports it
/// (unknown purposes as Tor wrote them).
fn circuit_purpose_detail(purpose: &str) -> std::borrow::Cow<'_, str> {
    let key = match purpose.to_ascii_uppercase().as_str() {
        "GENERAL" => "monitor.circuit_purpose_label.general",
        "CONFLUX_LINKED" => "monitor.circuit_purpose_label.conflux_linked",
        "CONFLUX_UNLINKED" => "monitor.circuit_purpose_label.conflux_linking",
        "HS_CLIENT_HSDIR" => "monitor.circuit_purpose.hs_client_hsdir",
        "HS_CLIENT_INTRO" => "monitor.circuit_purpose.hs_client_intro",
        "HS_CLIENT_REND" => "monitor.circuit_purpose.hs_client_rend",
        "HS_SERVICE_HSDIR" => "monitor.circuit_purpose.hs_service_hsdir",
        "HS_SERVICE_INTRO" => "monitor.circuit_purpose.hs_service_intro",
        "HS_SERVICE_REND" => "monitor.circuit_purpose.hs_service_rend",
        "HS_VANGUARDS" => "monitor.circuit_purpose.hs_vanguards",
        "CONTROLLER" => "monitor.circuit_purpose_label.controller",
        "TESTING" => "monitor.circuit_purpose_label.reachability_test",
        "MEASURE_TIMEOUT" => "monitor.circuit_purpose_label.timeout_measurement",
        "PATH_BIAS_TESTING" => "monitor.label.path_bias_testing",
        "CIRCUIT_PADDING" => "monitor.circuit_purpose.circuit_padding",
        _ => return std::borrow::Cow::Borrowed(purpose),
    };
    std::borrow::Cow::Borrowed(crate::i18n::tr(key))
}

/// What a circuit purpose is for (shown when hovering the purpose), with Tor's own word.
fn circuit_purpose_tip(purpose: &str) -> String {
    let key = match purpose.to_ascii_uppercase().as_str() {
        "GENERAL" => Some("monitor.circuit_purpose_tip.general"),
        "CONFLUX_LINKED" => Some("monitor.circuit_purpose_tip.conflux_linked"),
        "CONFLUX_UNLINKED" => Some("monitor.circuit_purpose_tip.conflux_unlinked"),
        "HS_CLIENT_HSDIR" => Some("monitor.circuit_purpose_tip.hs_client_hsdir"),
        "HS_CLIENT_INTRO" => Some("monitor.circuit_purpose_tip.hs_client_intro"),
        "HS_CLIENT_REND" => Some("monitor.circuit_purpose_tip.hs_client_rend"),
        "HS_SERVICE_HSDIR" => Some("monitor.circuit_purpose_tip.hs_service_hsdir"),
        "HS_SERVICE_INTRO" => Some("monitor.circuit_purpose_tip.hs_service_intro"),
        "HS_SERVICE_REND" => Some("monitor.circuit_purpose_tip.hs_service_rend"),
        "HS_VANGUARDS" => Some("monitor.circuit_purpose_tip.hs_vanguards"),
        "CONTROLLER" => Some("monitor.circuit_purpose_tip.controller"),
        "TESTING" => Some("monitor.circuit_purpose_tip.testing"),
        "MEASURE_TIMEOUT" => Some("monitor.circuit_purpose_tip.measure_timeout"),
        "PATH_BIAS_TESTING" => Some("monitor.circuit_purpose_tip.path_bias_testing"),
        "CIRCUIT_PADDING" => Some("monitor.circuit_purpose_tip.circuit_padding"),
        _ => None,
    };
    let raw = crate::trf!("monitor.circuit_purpose_tip.raw", p = purpose);
    match key {
        Some(k) => format!("{}\n{raw}", crate::i18n::tr(k)),
        None => raw,
    }
}

/// Human label for a tor circuit purpose.
fn circuit_purpose_label(purpose: &str) -> &'static str {
    let p = purpose.to_ascii_uppercase();
    match p.as_str() {
        "GENERAL" => crate::i18n::tr("monitor.circuit_purpose_label.general"),
        "CONFLUX_LINKED" => crate::i18n::tr("monitor.circuit_purpose_label.conflux_linked"),
        "CONFLUX_UNLINKED" => crate::i18n::tr("monitor.circuit_purpose_label.conflux_linking"),
        "HS_VANGUARDS" => "Vanguards",
        "CONTROLLER" => crate::i18n::tr("monitor.circuit_purpose_label.controller"),
        "TESTING" => crate::i18n::tr("monitor.circuit_purpose_label.reachability_test"),
        "MEASURE_TIMEOUT" => crate::i18n::tr("monitor.circuit_purpose_label.timeout_measurement"),
        "PATH_BIAS_TESTING" => crate::i18n::tr("monitor.label.path_bias_testing"),
        _ if p.starts_with("HS_CLIENT") => {
            crate::i18n::tr("monitor.circuit_purpose_label.visiting_onion_service")
        }
        _ if p.starts_with("HS_SERVICE") => {
            crate::i18n::tr("monitor.circuit_purpose_label.my_onion_service")
        }
        _ if p.contains("DIR") => crate::i18n::tr("monitor.circuit_purpose_label.directory"),
        _ => crate::i18n::tr("monitor.circuit_purpose_label.other"),
    }
}

const MAP_CIRCUIT_COLORS: [Color32; 8] = [
    Color32::from_rgb(59, 130, 246),
    Color32::from_rgb(245, 158, 11),
    Color32::from_rgb(16, 185, 129),
    Color32::from_rgb(236, 72, 153),
    Color32::from_rgb(139, 92, 246),
    Color32::from_rgb(20, 184, 166),
    Color32::from_rgb(239, 68, 68),
    Color32::from_rgb(132, 204, 22),
];

fn circuit_hop_role(c: &CircuitInfo, hop_idx: usize) -> (u8, &'static str) {
    if hop_idx == 0 {
        return (1, "monitor.circuit_map_card.entry");
    }
    if hop_idx + 1 == c.hops.len() {
        let purpose_u = c.purpose.to_ascii_uppercase();
        if purpose_u == "HS_CLIENT_REND" || purpose_u == "HS_SERVICE_REND" {
            return (4, "monitor.circuit_map_card.rendezvous");
        }
        let internal = circuit_is_onion(c)
            || c.build_flags
                .iter()
                .any(|f| f == "IS_INTERNAL" || f == "ONEHOP_TUNNEL")
            || matches!(
                purpose_u.as_str(),
                "TESTING" | "MEASURE_TIMEOUT" | "CIRCUIT_PADDING" | "HS_VANGUARDS" | "CONTROLLER"
            );
        if internal {
            return (2, "monitor.circuit_map_card.middle");
        }
        return (3, "monitor.status.exit");
    }
    (2, "monitor.circuit_map_card.middle")
}

/// World map of the currently built circuits.
///
/// Only circuits whose status is BUILT are drawn, so the map empties when tor closes
/// its circuits (dormant, stopped, NEWNYM). Each circuit gets its own color; relays are
/// placed at the center of their GeoIP country (not their real location), slightly
/// offset per circuit so paths through the same country stay distinguishable.
fn render_circuit_map_card(ui: &mut Ui, palette: &FluentPalette, p: &StatusViewParams<'_>) {
    let map_view_id = Id::new("map_circ_view");
    let mut map_view = ui
        .ctx()
        .data(|d| d.get_temp::<CircuitView>(map_view_id).unwrap_or(CircuitView::All));

    let built_all: Vec<&CircuitInfo> = p
        .circuits
        .values()
        .filter(|c| c.status == tcp_core::models::CircuitStatus::Built && !c.hops.is_empty())
        .collect();
    let active_ids: std::collections::HashSet<&str> = {
        let mut ids: std::collections::HashSet<&str> = built_all
            .iter()
            .filter(|c| p.streams.values().any(|s| s.circuit_id == c.id))
            .map(|c| c.id.as_str())
            .collect();
        let exits: std::collections::HashSet<&str> = built_all
            .iter()
            .filter(|c| ids.contains(c.id.as_str()))
            .filter_map(|c| conflux_exit(c))
            .collect();
        for c in &built_all {
            if conflux_exit(c).is_some_and(|e| exits.contains(e)) {
                ids.insert(c.id.as_str());
            }
        }
        ids
    };
    let mut view_counts = [0usize; 4];
    for c in &built_all {
        if active_ids.contains(c.id.as_str()) {
            view_counts[0] += 1;
        }
        if circuit_is_browsing(c) {
            view_counts[1] += 1;
        }
        if circuit_is_onion(c) {
            view_counts[2] += 1;
        }
        view_counts[3] += 1;
    }

    let mut circs: Vec<(&CircuitInfo, usize)> = built_all
        .iter()
        .copied()
        .filter(|c| match map_view {
            CircuitView::Active => active_ids.contains(c.id.as_str()),
            CircuitView::Browsing => circuit_is_browsing(c),
            CircuitView::Onion => circuit_is_onion(c),
            CircuitView::All => true,
        })
        .map(|c| {
            (
                c,
                p.streams.values().filter(|s| s.circuit_id == c.id).count(),
            )
        })
        .collect();
    circs.sort_by(|a, b| {
        b.1.cmp(&a.1).then_with(|| {
            a.0.id
                .parse::<u64>()
                .unwrap_or(0)
                .cmp(&b.0.id.parse::<u64>().unwrap_or(0))
                .reverse()
        })
    });
    let total_built = circs.len();
    circs.truncate(MAP_CIRCUIT_COLORS.len());

    fluent_card(ui, palette, |ui| {
        // Same colours as the role chips (guard, exit, rendezvous).
        let guard_col = palette.accent;
        let exit_col = palette.status_ok;
        let rend_col = if palette.dark {
            Color32::from_rgb(176, 114, 245)
        } else {
            Color32::from_rgb(126, 62, 206)
        };
        let view_labels: Vec<String> = CircuitView::ALL
            .iter()
            .zip(view_counts)
            .map(|(v, n)| format!("{} {n}", crate::i18n::tr(v.label_key())))
            .collect();
        let refs: Vec<&str> = view_labels.iter().map(String::as_str).collect();
        let seg_w = crate::widgets::segmented_width(ui, &refs);
        let mut idx = CircuitView::ALL.iter().position(|v| *v == map_view).unwrap_or(3);
        let mut choose_view = |ui: &mut Ui| {
            if crate::widgets::fluent_segmented(ui, palette, Id::new("map_circ_view_seg"), &mut idx, &refs) {
                map_view = CircuitView::ALL[idx];
                ui.ctx().data_mut(|d| d.insert_temp(map_view_id, map_view));
            }
        };
        let mut chosen_beside_title = false;
        crate::reflow::wrapped(ui, |ui| {
            ui.spacing_mut().interact_size.y = 28.0;
            centered_row_widget(ui, 28.0, |ui| {
                crate::widgets::title_hint(
                    ui,
                    palette,
                    crate::i18n::tr("monitor.circuit_map_card.circuit_map"),
                    15.0,
                    true,
                    crate::i18n::tr("monitor.circuit_map_card.each_line_one_built_circuit_one"),
                );
            });
            centered_row_widget(ui, 28.0, |ui| {
                ui.label(
                    RichText::new(crate::trf!(
                        "monitor.circuit_map_card.built_circuits_showing_first",
                        total_built = total_built,
                        a0 = circs.len()
                    ))
                    .size(12.0)
                    .color(palette.text_secondary),
                );
            });
            if ui.available_size_before_wrap().x >= seg_w {
                chosen_beside_title = true;
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), &mut choose_view);
            }
        });
        if !chosen_beside_title {
            // No room beside the title: a row of its own, in the middle.
            crate::widgets::centered_row(ui, Id::new("map_circ_view_row"), &mut choose_view);
        }
        // Legend: while no circuit is pointed at it explains the dot colours; while one
        // is (last frame's state), the role icons its nodes are drawn with.
        let circuit_pointed = ui.ctx().data(|d| {
            d.get_temp::<Option<String>>(Id::new("map_legend_hover_id"))
                .flatten()
                .is_some()
                || d.get_temp::<Option<String>>(Id::new("map_line_hover_id"))
                    .flatten()
                    .is_some()
        });
        crate::reflow::wrapped(ui, |ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            for (kind, key, dot_key) in [
                (1u8, "monitor.circuit_map_card.legend_guard", "monitor.circuit_map_card.legend_guard"),
                (2u8, "monitor.circuit_map_card.legend_middle", "monitor.circuit_map_card.legend_middle_dot"),
                (3u8, "monitor.circuit_map_card.legend_exit", "monitor.circuit_map_card.legend_exit"),
                (4u8, "monitor.circuit_map_card.legend_rendezvous", "monitor.circuit_map_card.legend_rendezvous"),
            ] {
                crate::widgets::row_group(ui, Id::new(("map_legend", kind)), |ui| {
                    let (r, _) = ui.allocate_exact_size(egui::vec2(22.0, 20.0), egui::Sense::hover());
                    if circuit_pointed {
                        crate::views::icons::paint_role_badge(ui.painter(), palette, r.center(), kind);
                    } else {
                        // The dots as drawn on the map: guard, exit and rendezvous in their own
                        // colours; a middle relay in its circuit's line colour.
                        let c = r.center();
                        let col = match kind {
                            1 => guard_col,
                            3 => exit_col,
                            4 => rend_col,
                            _ => palette.text_secondary,
                        };
                        ui.painter().circle_filled(c, 5.2, col.gamma_multiply(0.25));
                        ui.painter().circle_filled(c, 3.2, col);
                    }
                    let label = crate::i18n::tr(if circuit_pointed { key } else { dot_key });
                    ui.label(RichText::new(label).size(11.5).color(palette.text_secondary));
                });
                ui.add_space(8.0);
            }
        });
        ui.add_space(6.0);

        let map_w = ui.available_width().max(200.0);
        let map_h = (map_w * 0.27).clamp(150.0, 220.0);
        let (map_rect, _) = ui.allocate_exact_size(egui::vec2(map_w, map_h), egui::Sense::hover());
        let mut hover_tip: Option<String> = None;
        // Nodes of the hovered circuit, for the flags drawn beside them.
        let mut flag_nodes: Vec<(egui::Pos2, String, u8)> = Vec::new();
        let mut flag_lines: Vec<Vec<egui::Pos2>> = Vec::new();
        if ui.is_rect_visible(map_rect) {
            let painter = ui.painter_at(map_rect);
            let (ocean_bg, land_fill, land_stroke) = if palette.dark {
                (
                    Color32::from_rgb(22, 25, 31),
                    crate::theme_win11::rgba(64, 72, 86, 150),
                    Color32::from_rgb(92, 102, 120),
                )
            } else {
                (
                    Color32::from_rgb(232, 239, 247),
                    crate::theme_win11::rgba(186, 199, 216, 190),
                    Color32::from_rgb(142, 158, 178),
                )
            };
            let grid_col = crate::theme_win11::rgba(140, 155, 175, 28);
            painter.rect(
                map_rect,
                egui::CornerRadius::same(6),
                ocean_bg,
                Stroke::new(1.0_f32, palette.border_subtle),
                egui::StrokeKind::Inside,
            );
            let inner_map = map_rect.shrink(6.0);
            let pointer_pos = ui.ctx().pointer_hover_pos();
            // Freeze map zoom/pan while hovering any circuit (either on the map or in the legend)
            // so newly created or closed circuits do not shift the node under the pointer.
            let prev_hover_id: Option<String> = ui.ctx().data(|d| {
                d.get_temp::<Option<String>>(Id::new("map_legend_hover_id"))
                    .flatten()
                    .or_else(|| d.get_temp::<Option<String>>(Id::new("map_line_hover_id")).flatten())
            });
            let lock_zoom = prev_hover_id.is_some();
            let locked_view_id = Id::new("circuit_map_locked_view");
            let fit_pts: Vec<(f32, f32)> = circs
                .iter()
                .flat_map(|(c, _)| c.hops.iter())
                .filter_map(|hop| find_router(p.routers, &hop.fingerprint, &hop.nickname))
                .filter_map(|r| relay_geo(p.onionoo_cache, r).map(|(lon, lat, _)| (lon, lat)))
                .collect();
            let target = if lock_zoom {
                ui.ctx()
                    .data(|d| d.get_temp::<crate::views::icons::MapView>(locked_view_id))
                    .unwrap_or_else(|| {
                        crate::views::icons::MapView::fit(
                            &fit_pts,
                            inner_map.width() / inner_map.height().max(1.0),
                        )
                    })
            } else {
                crate::views::icons::MapView::fit(
                    &fit_pts,
                    inner_map.width() / inner_map.height().max(1.0),
                )
            };
            let view_id = Id::new("circuit_map_view");
            let ctx = ui.ctx().clone();
            let anim = |k: &str, v: f32| {
                crate::motion::animate_value_ease_in_out(&ctx, view_id.with(k), v, 0.4)
            };
            let view = crate::views::icons::MapView {
                west: anim("w", target.west),
                east: anim("e", target.east),
                south: anim("s", target.south),
                north: anim("n", target.north),
            };
            if !lock_zoom {
                ui.ctx().data_mut(|d| d.insert_temp(locked_view_id, view));
            }
            draw_world_map_background(
                &ui.painter_at(map_rect.shrink(1.0)),
                inner_map,
                view,
                land_fill,
                land_stroke,
                grid_col,
            );

            // Build a single deterministic position per physical relay across all visible circuits
            // so shared guards/middles coincide while same-country clusters separate cleanly.
            let mut unique_nodes: Vec<(String, String, egui::Pos2)> = Vec::new();
            let mut seen_fps: std::collections::HashSet<String> = std::collections::HashSet::new();
            for (c, _) in &circs {
                for hop in &c.hops {
                    let Some(r) = find_router(p.routers, &hop.fingerprint, &hop.nickname) else {
                        continue;
                    };
                    let fp_key = fingerprint_to_hex40(&r.fingerprint)
                        .unwrap_or_else(|| r.fingerprint.clone());
                    if !seen_fps.insert(fp_key.clone()) {
                        continue;
                    }
                    if let Some((lon, lat, _)) = relay_geo(p.onionoo_cache, r) {
                        let base_pt = clamp_into(
                            project_lon_lat(inner_map, view, lon, lat),
                            inner_map.shrink(6.0),
                        );
                        let cc = effective_router_country(p.onionoo_cache, r).to_ascii_lowercase();
                        unique_nodes.push((fp_key, cc, base_pt));
                    }
                }
            }
            unique_nodes.sort_by(|a, b| a.0.cmp(&b.0));
            spread_map_nodes(&mut unique_nodes, inner_map);
            let pos_by_fp: HashMap<String, egui::Pos2> = unique_nodes
                .into_iter()
                .map(|(fp, _, pt)| (fp, pt))
                .collect();

            // Geometry first, so the circuit under the pointer can be found and drawn on
            // top (thicker) while the others fade.
            struct MapCirc {
                ci: usize,
                /// Node position, hover text, country code, role kind (1 guard, 2 mid, 3 exit, 4 rend).
                pts: Vec<(egui::Pos2, String, String, u8)>,
                arcs: Vec<Vec<egui::Pos2>>,
                /// Per arc: the same two points are joined again later in this
                /// circuit (out and back), so this one is drawn wider underneath.
                under: Vec<bool>,
            }
            let mut geo: Vec<MapCirc> = Vec::with_capacity(circs.len());
            for (ci, (c, sc)) in circs.iter().enumerate() {
                let mut pts: Vec<(egui::Pos2, String, String, u8)> = Vec::new();
                for (idx, hop) in c.hops.iter().enumerate() {
                    let Some(r) = find_router(p.routers, &hop.fingerprint, &hop.nickname) else {
                        continue;
                    };
                    let Some((lon, lat, city)) = relay_geo(p.onionoo_cache, r) else {
                        continue;
                    };
                    let fp_key = fingerprint_to_hex40(&r.fingerprint)
                        .unwrap_or_else(|| r.fingerprint.clone());
                    let pos = pos_by_fp.get(&fp_key).copied().unwrap_or_else(|| {
                        clamp_into(
                            project_lon_lat(inner_map, view, lon, lat),
                            inner_map.shrink(6.0),
                        )
                    });
                    let (kind, role_key) = circuit_hop_role(c, idx);
                    let role = crate::i18n::tr(role_key);
                    let ip = r.ipv4.map(|x| x.to_string()).unwrap_or_else(|| "-".into());
                    let cc = effective_router_country(p.onionoo_cache, r);
                    pts.push((
                        pos,
                        crate::trf!(
                            "monitor.circuit_map_card.circuit_streams_ip",
                            a0 = c.id,
                            a1 = circuit_purpose_label(&c.purpose),
                            sc = sc,
                            role = role,
                            a2 = r.nickname,
                            a3 = match &city {
                                Some(c) => format!("{}：{c}", country_name(cc)),
                                None => country_name(cc),
                            },
                            ip = ip
                        ),
                        cc.to_ascii_lowercase(),
                        kind,
                    ));
                }
                // Each leg bends to one side. The first guess: to the left of the direction
                // of travel, and away from a leg that comes back between the same two places.
                // Then every combination of sides is tried and the one whose lines cross
                // (or lie on each other) the least is kept, changing as few legs as possible.
                let legs: Vec<(egui::Pos2, egui::Pos2)> = pts.windows(2).map(|w| (w[0].0, w[1].0)).collect();
                let near = |p: egui::Pos2, q: egui::Pos2| p.distance(q) < 40.0;
                let base_normal = |i: usize| -> egui::Vec2 {
                    let (a, b) = legs[i];
                    let mid = egui::pos2((a.x + b.x) * 0.5, (a.y + b.y) * 0.5);
                    let d = b - a;
                    let mut normal = egui::vec2(d.y, -d.x) * 0.16;
                    let partner = legs.iter().enumerate().find(|&(j, &(c, e))| {
                        j != i && ((near(a, e) && near(b, c)) || (near(a, c) && near(b, e)))
                    });
                    if let Some((j, &(c, e))) = partner {
                        let away = mid - egui::pos2((c.x + e.x) * 0.5, (c.y + e.y) * 0.5);
                        if away.length() > 0.5 {
                            if normal.dot(away) < 0.0 {
                                normal = -normal;
                            }
                        } else if (normal.y > 0.0) == (i < j) {
                            // Same two points: the first leg above, the other below.
                            normal = -normal;
                        }
                    }
                    normal
                };
                let make_arc = |i: usize, normal: egui::Vec2| -> Vec<egui::Pos2> {
                    let (a, b) = legs[i];
                    let mid = egui::pos2((a.x + b.x) * 0.5, (a.y + b.y) * 0.5);
                    let ctrl = clamp_into(mid + normal, inner_map.shrink(4.0));
                    (0..=20)
                        .map(|s| {
                            let t = s as f32 / 20.0;
                            let u = 1.0 - t;
                            egui::pos2(
                                u * u * a.x + 2.0 * u * t * ctrl.x + t * t * b.x,
                                u * u * a.y + 2.0 * u * t * ctrl.y + t * t * b.y,
                            )
                        })
                        .collect()
                };
                let normals: Vec<egui::Vec2> = (0..legs.len()).map(base_normal).collect();
                let node_pts: Vec<egui::Pos2> = pts.iter().map(|p| p.0).collect();
                // Crossings between two legs (away from the nodes they share) and legs lying
                // on each other.
                let cost = |arcs: &[Vec<egui::Pos2>]| -> usize {
                    let cross = |p1: egui::Pos2, p2: egui::Pos2, q1: egui::Pos2, q2: egui::Pos2| -> Option<egui::Pos2> {
                        let r = p2 - p1;
                        let s = q2 - q1;
                        let den = r.x * s.y - r.y * s.x;
                        if den.abs() < 1e-6 {
                            return None;
                        }
                        let qp = q1 - p1;
                        let t = (qp.x * s.y - qp.y * s.x) / den;
                        let u = (qp.x * r.y - qp.y * r.x) / den;
                        ((0.0..=1.0).contains(&t) && (0.0..=1.0).contains(&u)).then(|| p1 + r * t)
                    };
                    let mut n = 0;
                    for i in 0..arcs.len() {
                        for j in i + 1..arcs.len() {
                            for w in arcs[i].windows(2) {
                                for v in arcs[j].windows(2) {
                                    if let Some(x) = cross(w[0], w[1], v[0], v[1]) {
                                        if node_pts.iter().all(|p| p.distance(x) > 6.0) {
                                            n += 1;
                                        }
                                    }
                                }
                            }
                            if arcs[i][10].distance(arcs[j][10]) < 6.0 {
                                n += 1;
                            }
                        }
                    }
                    n
                };
                let arcs: Vec<Vec<egui::Pos2>> = if legs.len() < 2 || legs.len() > 6 {
                    (0..legs.len()).map(|i| make_arc(i, normals[i])).collect()
                } else {
                    let mut best: Option<(usize, Vec<Vec<egui::Pos2>>)> = None;
                    for mask in 0u32..(1 << legs.len()) {
                        let arcs: Vec<Vec<egui::Pos2>> = (0..legs.len())
                            .map(|i| make_arc(i, if mask & (1 << i) != 0 { -normals[i] } else { normals[i] }))
                            .collect();
                        let score = cost(&arcs) * 100 + mask.count_ones() as usize;
                        if best.as_ref().is_none_or(|(b, _)| score < *b) {
                            best = Some((score, arcs));
                        }
                    }
                    best.map(|(_, a)| a).unwrap_or_default()
                };
                let under: Vec<bool> = (0..pts.len().saturating_sub(1))
                    .map(|i| {
                        let (a, b) = (pts[i].0, pts[i + 1].0);
                        pts.windows(2).skip(i + 1).any(|w| {
                            (w[0].0.distance(b) < 1.0 && w[1].0.distance(a) < 1.0)
                                || (w[0].0.distance(a) < 1.0 && w[1].0.distance(b) < 1.0)
                        })
                    })
                    .collect();
                geo.push(MapCirc { ci, pts, arcs, under });
            }
            // Hovered circuit: pointer near one of its lines or nodes (or its legend row).
            let legend_hover_id = Id::new("map_legend_hover_id");
            let legend_hover_cid: Option<String> = ui
                .ctx()
                .data(|d| d.get_temp::<Option<String>>(legend_hover_id).flatten());
            let seg_dist = |p: egui::Pos2, a: egui::Pos2, b: egui::Pos2| -> f32 {
                let ab = b - a;
                let t = if ab.length_sq() > 0.0 {
                    ((p - a).dot(ab) / ab.length_sq()).clamp(0.0, 1.0)
                } else {
                    0.0
                };
                p.distance(a + ab * t)
            };
            let mut hovered: Option<usize> = legend_hover_cid
                .as_deref()
                .and_then(|cid| circs.iter().position(|(c, _)| c.id == cid));
            // The circuit hovered last frame keeps the hover a little longer (10 px
            // instead of 6), so moving along a line or between close lines does not
            // flicker between circuits.
            let map_hover_id = Id::new("map_line_hover_id");
            let prev_hover_cid: Option<String> = ui
                .ctx()
                .data(|d| d.get_temp::<Option<String>>(map_hover_id).flatten());
            if let Some(mp) = pointer_pos.filter(|mp| map_rect.contains(*mp)) {
                let mut best = f32::MAX;
                for g in &geo {
                    let d_line = g
                        .arcs
                        .iter()
                        .flat_map(|arc| arc.windows(2).map(|w| seg_dist(mp, w[0], w[1])))
                        .fold(f32::MAX, f32::min);
                    let d_node = g
                        .pts
                        .iter()
                        .map(|(pt, _, _, _)| mp.distance(*pt))
                        .fold(f32::MAX, f32::min);
                    let mut d = d_line.min(d_node);
                    if prev_hover_cid.as_deref() == Some(circs[g.ci].0.id.as_str()) {
                        d -= 4.0;
                    }
                    if d <= 6.0 && d < best {
                        best = d;
                        hovered = Some(g.ci);
                    }
                }
            }
            if legend_hover_cid.is_none() {
                let hovered_cid = hovered.map(|ci| circs[ci].0.id.clone());
                ui.ctx().data_mut(|d| d.insert_temp(map_hover_id, hovered_cid));
            }
            let hover_anim = crate::motion::animate_bool_ease_in_out_time(
                ui.ctx(),
                Id::new("map_hover_anim"),
                hovered.is_some(),
                0.12,
            );
            // Track circuit build intro animations (nodes fade in while connecting arcs extend hop-by-hop).
            let map_now = ui.ctx().input(|i| i.time);
            let intro_state_id = Id::new("map_circ_intro_state");
            let intro_map = match ui
                .ctx()
                .data(|d| d.get_temp::<(CircuitView, std::collections::HashMap<String, f64>)>(intro_state_id))
            {
                Some((prev_view, mut map)) if prev_view == map_view => {
                    let active_ids_now: std::collections::HashSet<&str> =
                        circs.iter().map(|(c, _)| c.id.as_str()).collect();
                    map.retain(|cid, _| active_ids_now.contains(cid.as_str()));
                    for (c, _) in &circs {
                        map.entry(c.id.clone()).or_insert(map_now);
                    }
                    map
                }
                _ => {
                    let mut map = std::collections::HashMap::with_capacity(circs.len());
                    for (ci, (c, _)) in circs.iter().enumerate() {
                        map.insert(c.id.clone(), map_now + (ci as f64) * 0.045);
                    }
                    map
                }
            };
            ui.ctx()
                .data_mut(|d| d.insert_temp(intro_state_id, (map_view, intro_map.clone())));

            // Draw others first, the hovered circuit last.
            let mut order: Vec<&MapCirc> = geo.iter().collect();
            order.sort_by_key(|g| Some(g.ci) == hovered);
            let mut any_map_animating = false;
            for g in order {
                let sc = circs[g.ci].1;
                let col = MAP_CIRCUIT_COLORS[g.ci];
                let is_hover = Some(g.ci) == hovered;
                // How far this circuit is the hovered one; the one the pointer just
                // left keeps some of it and fades out instead of vanishing.
                let focus = crate::motion::animate_bool_ease_in_out_time(
                    ui.ctx(),
                    Id::new(("map_circ_focus", circs[g.ci].0.id.as_str())),
                    is_hover,
                    0.12,
                );
                let shown = crate::motion::map_circuit_visibility(hover_anim, focus);
                let start_t = intro_map
                    .get(&circs[g.ci].0.id)
                    .copied()
                    .unwrap_or(map_now - 10.0);
                let elapsed = (map_now - start_t) as f32;
                let (node_alphas, arc_progs, animating) =
                    crate::motion::map_circuit_anim_factors(g.pts.len(), elapsed);
                any_map_animating |= animating;

                let mut alpha: f32 = if sc > 0 { 235.0 } else { 150.0 };
                let mut width: f32 = if sc > 0 { 2.4 } else { 1.5 };
                if is_hover {
                    alpha = 255.0;
                    width += 2.0 * hover_anim;
                } else {
                    // Other circuits fade out completely while one is hovered.
                    width += 2.0 * focus;
                    alpha *= shown;
                }
                if alpha < 1.0 {
                    continue;
                }
                let line_col =
                    crate::theme_win11::rgba(col.r(), col.g(), col.b(), alpha as u8);
                for (arc_idx, (arc, under)) in g.arcs.iter().zip(&g.under).enumerate() {
                    let prog = arc_progs.get(arc_idx).copied().unwrap_or(1.0);
                    let seg = crate::motion::partial_polyline(arc, prog);
                    if seg.len() >= 2 {
                        let w = if *under { width + 2.5 } else { width };
                        painter.add(egui::Shape::line(seg, Stroke::new(w, line_col)));
                    }
                }
                let node_a: f32 = if is_hover { 255.0 } else { 255.0 * shown };
                for (idx, (pt, tip, cc, kind)) in g.pts.iter().enumerate() {
                    let n_fade = node_alphas.get(idx).copied().unwrap_or(1.0);
                    let eff_node_a = node_a * n_fade;
                    if eff_node_a < 1.0 {
                        continue;
                    }
                    let node_col = match *kind {
                        1 => guard_col,
                        3 => exit_col,
                        4 => rend_col,
                        _ => col,
                    };
                    if is_hover {
                        // The hovered circuit shows each node as its role chip (guard,
                        // middle, exit or rendezvous), drawn with the flags on top of the lines.
                        if n_fade > 0.35 {
                            flag_nodes.push((*pt, cc.clone(), *kind));
                        }
                        if pointer_pos.is_some_and(|mp| mp.distance(*pt) <= 10.0) {
                            hover_tip = Some(tip.clone());
                        }
                        if idx == 0 {
                            for (arc_idx, arc) in g.arcs.iter().enumerate() {
                                let prog = arc_progs.get(arc_idx).copied().unwrap_or(1.0);
                                let seg = crate::motion::partial_polyline(arc, prog);
                                if seg.len() >= 2 {
                                    flag_lines.push(seg);
                                }
                            }
                        }
                        continue;
                    }
                    let r = 3.2 * egui::lerp(0.65..=1.0, n_fade);
                    painter.circle_filled(
                        *pt,
                        r + 2.0,
                        crate::theme_win11::rgba(
                            col.r(),
                            col.g(),
                            col.b(),
                            (eff_node_a / 4.0) as u8,
                        ),
                    );
                    painter.circle_filled(
                        *pt,
                        r,
                        crate::theme_win11::rgba(
                            node_col.r(),
                            node_col.g(),
                            node_col.b(),
                            eff_node_a as u8,
                        ),
                    );
                    if pointer_pos.is_some_and(|mp| mp.distance(*pt) <= 8.0) {
                        hover_tip = Some(tip.clone());
                    }
                }
            }
            if any_map_animating {
                ui.ctx().request_repaint();
            }
            // The hovered circuit: each node gets its country's flag beside it (on top of
            // the lines), on the side that covers the fewest lines, inside the map and
            // clear of the other flags.
            let mut placed: Vec<egui::Rect> = Vec::new();
            let line_hits = |r: egui::Rect| -> usize {
                let r = r.expand(3.0);
                flag_lines
                    .iter()
                    .flat_map(|arc| arc.windows(2))
                    .filter(|w| (0..=4).any(|k| r.contains(w[0].lerp(w[1], k as f32 / 4.0))))
                    .count()
            };
            // Role chips first (they take their place before the flags look for one).
            for (pt, _, kind) in &flag_nodes {
                crate::views::icons::paint_role_badge(&painter, palette, *pt, *kind);
                placed.push(egui::Rect::from_center_size(*pt, egui::vec2(20.0, 18.0)));
            }
            for (pt, cc, _) in flag_nodes.iter().filter(|(_, cc, _)| cc.len() == 2) {
                let size = egui::vec2(21.0, 14.0);
                let (hw, hh) = (size.x * 0.5, size.y * 0.5);
                // Right, left, above, below, then the four corners (clear of the chip).
                let tries = [
                    egui::vec2(13.0, -hh),
                    egui::vec2(-13.0 - size.x, -hh),
                    egui::vec2(-hw, -12.0 - size.y),
                    egui::vec2(-hw, 12.0),
                    egui::vec2(11.0, -10.0 - size.y),
                    egui::vec2(-11.0 - size.x, -10.0 - size.y),
                    egui::vec2(11.0, 10.0),
                    egui::vec2(-11.0 - size.x, 10.0),
                ];
                let rect = tries
                    .iter()
                    .enumerate()
                    .map(|(i, o)| {
                        let r = egui::Rect::from_min_size(*pt + *o, size);
                        let mut cost = line_hits(r) * 10 + i;
                        if !inner_map.contains_rect(r) {
                            cost += 10_000;
                        }
                        if placed.iter().any(|q| q.expand(2.0).intersects(r)) {
                            cost += 1_000;
                        }
                        (cost, r)
                    })
                    .min_by_key(|(cost, _)| *cost)
                    .map(|(_, r)| r)
                    .unwrap_or_else(|| egui::Rect::from_min_size(*pt + tries[0], size));
                painter.rect_filled(rect.expand(1.5), 2.0, Color32::from_black_alpha(160));
                paint_country_flag(&painter, rect, cc);
                placed.push(rect);
            }
            // Hovering a line: the circuit's path by country (nothing on empty map).
            if hover_tip.is_none() && pointer_pos.is_some_and(|mp| inner_map.contains(mp)) {
                if let Some(ci) = hovered.filter(|_| legend_hover_cid.is_none()) {
                    let c = circs[ci].0;
                    let path: Vec<String> = c
                        .hops
                        .iter()
                        .filter_map(|h| find_router(p.routers, &h.fingerprint, &h.nickname))
                        .map(|r| country_name(effective_router_country(p.onionoo_cache, r)))
                        .collect();
                    hover_tip = Some(path.join(" → "));
                }
            }
            if circs.is_empty() {
                let msg = match p.state {
                    TorProcessState::Running => {
                        if map_view == CircuitView::Active {
                            crate::i18n::tr(
                                "monitor.circuit_map_card.no_circuits_carrying_traffic_right_now",
                            )
                        } else {
                            crate::i18n::tr(
                                "monitor.circuit_map_card.no_built_circuits_right_now_tor",
                            )
                        }
                    }
                    _ => crate::i18n::tr(
                        "monitor.circuit_map_card.tor_not_connected_circuits_use_drawn",
                    ),
                };
                painter.text(
                    map_rect.center(),
                    egui::Align2::CENTER_CENTER,
                    msg,
                    egui::FontId::proportional(13.0),
                    palette.text_secondary,
                );
            }
        }
        if let Some(tip) = hover_tip {
            egui::show_tooltip_at_pointer(
                ui.ctx(),
                ui.layer_id(),
                Id::new("world_map_node_tip"),
                |ui| {
                    // One line per entry, never broken inside a country name.
                    ui.add(egui::Label::new(tip).extend());
                },
            );
        }

        // Legend: two columns, one entry per drawn circuit (flags show the path).
        // Hovering a row highlights that circuit on the map (next frame).
        let mut legend_hovered_cid: Option<String> = None;
        let mut legend_rect: Option<egui::Rect> = None;
        // The circuit pointed at (last frame, on the map or in this list): every other
        // row is dimmed, text, colour mark and flags alike.
        let active_circ_cid: Option<String> = ui.ctx().data(|d| {
            d.get_temp::<Option<String>>(Id::new("map_legend_hover_id"))
                .flatten()
                .or_else(|| d.get_temp::<Option<String>>(Id::new("map_line_hover_id")).flatten())
        });
        let dim_t = crate::motion::animate_bool_ease_in_out_time(
            ui.ctx(),
            Id::new("map_legend_dim"),
            active_circ_cid.is_some(),
            0.12,
        );
        if !circs.is_empty() {
            ui.add_space(6.0);
            // Two columns when there is room, otherwise one; rows never run past the card.
            let avail = ui.available_width();
            let cols: usize = if avail >= 640.0 { 2 } else { 1 };
            let col_w = ((avail - 16.0 * (cols as f32 - 1.0)) / cols as f32).max(120.0);
            legend_rect = Some(egui::Grid::new("map_legend_grid")
                .num_columns(cols)
                .spacing([16.0, 2.0])
                .min_col_width(col_w)
                .max_col_width(col_w)
                .show(ui, |ui| {
                    for (ci, (c, sc)) in circs.iter().enumerate() {
                        let col = MAP_CIRCUIT_COLORS[ci];
                        let txt_col = palette.text_primary;
                        let resp = ui
                            .horizontal(|ui| {
                                let cell = egui::Rect::from_min_size(ui.max_rect().min, egui::vec2(col_w, 40.0));
                                ui.set_clip_rect(cell.intersect(ui.clip_rect()));
                                if active_circ_cid.as_deref().is_some_and(|a| a != c.id) {
                                    ui.multiply_opacity(1.0 - 0.72 * dim_t);
                                }
                                ui.spacing_mut().item_spacing.x = 4.0;
                                let (sw, _) = ui.allocate_exact_size(
                                    egui::vec2(16.0, 16.0),
                                    egui::Sense::hover(),
                                );
                                ui.painter().rect_filled(
                                    sw.shrink2(egui::vec2(0.0, 6.0)),
                                    2.0,
                                    col,
                                );
                                ui.label(
                                    RichText::new(format!(
                                        "#{} {}",
                                        c.id,
                                        circuit_purpose_label(&c.purpose)
                                    ))
                                    .size(12.0)
                                    .strong()
                                    .color(txt_col),
                                );
                                ui.add_space(4.0);
                                for (hi, h) in c.hops.iter().enumerate() {
                                    if hi > 0 {
                                        ui.label(
                                            RichText::new("→")
                                                .size(11.0)
                                                .color(palette.text_secondary),
                                        );
                                    }
                                    match find_router(p.routers, &h.fingerprint, &h.nickname) {
                                        Some(r) => {
                                            let cc = effective_router_country(p.onionoo_cache, r);
                                            if !cc.is_empty() {
                                                draw_country_flag(ui, cc);
                                            } else {
                                                ui.label(
                                                    RichText::new("?")
                                                        .size(11.0)
                                                        .color(palette.text_secondary),
                                                );
                                            }
                                        }
                                        None if hi == 0 => {
                                            // The first hop is not in the consensus: a bridge.
                                            ui.label(
                                                RichText::new(crate::i18n::tr(
                                                    "monitor.map.bridge_hop",
                                                ))
                                                .size(11.0)
                                                .color(palette.accent),
                                            )
                                            .on_hover_text(crate::i18n::tr(
                                                "monitor.map.bridge_hop_tip",
                                            ));
                                        }
                                        None => {
                                            ui.label(
                                                RichText::new("?")
                                                    .size(11.0)
                                                    .color(palette.text_secondary),
                                            );
                                        }
                                    }
                                }
                                ui.add_space(4.0);
                                ui.label(
                                    RichText::new(crate::trf!(
                                        "monitor.circuit_map_card.streams",
                                        sc = sc,
                                        a0 = format_bytes(
                                            c.bytes_read.saturating_add(c.bytes_written)
                                        )
                                    ))
                                    .size(11.5)
                                    .color(palette.text_secondary),
                                );
                            })
                            .response;
                        if resp.hovered() {
                            legend_hovered_cid = Some(c.id.clone());
                        }
                        if ci % cols == cols - 1 {
                            ui.end_row();
                        }
                    }
                }).response.rect);
        }
        let prev_legend_cid = ui.ctx().data(|d| {
            d.get_temp::<Option<String>>(Id::new("map_legend_hover_id"))
                .flatten()
        });
        // Between two legend rows the last row stays highlighted (no flicker).
        if legend_hovered_cid.is_none()
            && legend_rect.is_some_and(|r| ui.ctx().pointer_hover_pos().is_some_and(|p| r.contains(p)))
        {
            legend_hovered_cid = prev_legend_cid.clone();
        }
        if prev_legend_cid != legend_hovered_cid {
            ui.ctx().request_repaint();
        }
        ui.ctx()
            .data_mut(|d| d.insert_temp(Id::new("map_legend_hover_id"), legend_hovered_cid));
    });
}

/// `p` moved inside `r`; never panics, even for a rect smaller than nothing (a window
/// too small to show the map).
fn clamp_into(p: egui::Pos2, r: egui::Rect) -> egui::Pos2 {
    egui::pos2(p.x.min(r.max.x).max(r.min.x), p.y.min(r.max.y).max(r.min.y))
}

fn fp_hash(fingerprint: &str) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for b in fingerprint.trim_start_matches('$').bytes() {
        h = (h ^ u32::from(b.to_ascii_uppercase())).wrapping_mul(0x0100_0193);
    }
    h
}

fn is_large_country(cc: &str) -> bool {
    matches!(
        cc.trim().to_ascii_uppercase().as_str(),
        "US" | "CA" | "RU" | "AU" | "BR" | "CN" | "IN"
    )
}

/// Curated inland regional hubs `(lon, lat)` for geographically large or relay-dense
/// countries so relays without city precision (or mapped to a generic national centroid)
/// distribute naturally instead of piling onto the geographic center.
fn country_region_hubs(cc: &str) -> &'static [(f32, f32)] {
    match cc.trim().to_ascii_uppercase().as_str() {
        "US" => &[
            (-122.3, 47.6), // Seattle
            (-121.9, 37.4), // San Jose
            (-118.2, 34.1), // Los Angeles
            (-112.0, 33.5), // Phoenix
            (-105.0, 39.7), // Denver
            (-96.8, 32.8),  // Dallas
            (-93.3, 44.9),  // Minneapolis
            (-87.6, 41.9),  // Chicago
            (-84.4, 33.8),  // Atlanta
            (-77.5, 39.0),  // Ashburn
            (-74.0, 40.7),  // New York / Newark
            (-71.1, 42.4),  // Boston
        ],
        "CA" => &[
            (-123.1, 49.3),
            (-114.1, 51.0),
            (-97.1, 49.9),
            (-79.4, 43.7),
            (-73.6, 45.5),
            (-63.6, 44.6),
        ],
        "RU" => &[
            (30.3, 59.9),
            (37.6, 55.8),
            (49.1, 55.8),
            (60.6, 56.8),
            (82.9, 55.0),
            (104.3, 52.3),
            (131.9, 43.1),
        ],
        "AU" => &[
            (115.9, -32.0),
            (138.6, -34.9),
            (145.0, -37.8),
            (151.2, -33.9),
            (153.0, -27.5),
        ],
        "BR" => &[
            (-60.0, -3.1),
            (-48.5, -1.5),
            (-47.9, -15.8),
            (-46.6, -23.5),
            (-43.2, -22.9),
            (-38.5, -12.9),
            (-51.2, -30.0),
        ],
        "CN" => &[
            (116.4, 39.9),
            (121.5, 31.2),
            (113.3, 23.1),
            (104.1, 30.7),
            (108.9, 34.3),
            (126.6, 45.8),
        ],
        "IN" => &[
            (72.9, 19.1),
            (77.2, 28.6),
            (77.6, 13.0),
            (80.3, 13.1),
            (88.4, 22.6),
            (78.5, 17.4),
        ],
        "DE" => &[
            (8.7, 50.1),
            (10.0, 53.5),
            (13.4, 52.5),
            (11.6, 48.1),
            (6.8, 51.2),
            (11.1, 49.5),
        ],
        "FR" => &[
            (2.35, 48.86),
            (4.84, 45.76),
            (5.37, 43.30),
            (-1.55, 47.22),
            (1.44, 43.60),
            (7.75, 48.58),
        ],
        "GB" => &[
            (-0.13, 51.51),
            (-2.24, 53.48),
            (-3.19, 55.95),
            (-1.89, 52.48),
            (-2.59, 51.45),
        ],
        "SE" => &[(18.06, 59.33), (11.97, 57.71), (13.00, 55.61), (20.26, 63.83)],
        "FI" => &[(24.94, 60.17), (23.76, 61.50), (25.47, 65.01)],
        "NO" => &[(10.75, 59.91), (5.32, 60.39), (10.40, 63.43)],
        "ES" => &[(-3.70, 40.42), (2.17, 41.39), (-5.98, 37.39), (-2.93, 43.26)],
        "IT" => &[(9.19, 45.46), (12.50, 41.90), (14.27, 40.85), (11.34, 44.49)],
        "PL" => &[(21.01, 52.23), (19.94, 50.06), (16.93, 52.41), (18.65, 54.35)],
        "UA" => &[(30.52, 50.45), (36.23, 49.99), (24.03, 49.84), (30.72, 46.48)],
        "JP" => &[(139.69, 35.69), (135.50, 34.69), (141.35, 43.06), (130.40, 33.59)],
        "MX" => &[(-99.13, 19.43), (-103.35, 20.67), (-100.32, 25.69)],
        "AR" => &[(-58.38, -34.60), (-64.19, -31.42), (-68.85, -32.89)],
        "NL" => &[(4.90, 52.37), (4.48, 51.92), (5.47, 51.44), (6.57, 53.22)],
        "CH" => &[(8.54, 47.37), (6.14, 46.20), (7.45, 46.95), (7.59, 47.56)],
        _ => &[],
    }
}

fn is_generic_country_centroid(cc: &str, lon: f32, lat: f32) -> bool {
    let near = |a_lon: f32, a_lat: f32, tol: f32| {
        (lon - a_lon).abs() <= tol && (lat - a_lat).abs() <= tol
    };
    if cc.trim().eq_ignore_ascii_case("US")
        && (near(-97.822, 37.751, 2.0) || near(-95.7129, 37.0902, 2.0))
    {
        return true;
    }
    country_coords(cc).is_some_and(|(clon, clat)| near(clon, clat, 1.8))
}

/// Map position of a relay: real GeoIP city coordinates from Onionoo when specific to
/// a city/region, or deterministically distributed across regional inland hubs for large
/// countries / national centroids so multi-node clusters spread naturally on the map.
fn effective_router_country<'a>(
    cache: &'a HashMap<String, OnionooFetchState>,
    r: &'a RouterInfo,
) -> &'a str {
    if !r.country_code.is_empty() {
        return r.country_code.as_str();
    }
    fingerprint_to_hex40(&r.fingerprint)
        .and_then(|h| match cache.get(&h) {
            Some(OnionooFetchState::Loaded(i)) => i.country.as_deref(),
            _ => None,
        })
        .filter(|c| c.len() == 2 && *c != "??")
        .unwrap_or("")
}

fn relay_geo(cache: &HashMap<String, OnionooFetchState>, r: &RouterInfo) -> Option<(f32, f32, Option<String>)> {
    let cc = effective_router_country(cache, r);
    let intel = fingerprint_to_hex40(&r.fingerprint).and_then(|h| match cache.get(&h) {
        Some(OnionooFetchState::Loaded(i)) => Some(i),
        _ => None,
    });
    if let Some(i) = intel {
        let same_country = r.country_code.is_empty()
            || i.country
                .as_deref()
                .is_none_or(|c| c.eq_ignore_ascii_case(&r.country_code));
        if let (Some(lat), Some(lon), true) = (i.latitude, i.longitude, same_country) {
            let specific = i.city.is_some() && (cc.is_empty() || !is_generic_country_centroid(cc, lon, lat));
            if specific || cc.is_empty() {
                return Some((lon, lat, i.city.clone()));
            }
        }
    }
    let city_hint = intel.and_then(|i| i.city.clone());
    let hubs = country_region_hubs(cc);
    if !hubs.is_empty() {
        let h = fp_hash(&r.fingerprint);
        let (hlon, hlat) = hubs[(h as usize) % hubs.len()];
        let h2 = h.rotate_right(13).wrapping_mul(0x9e37_79b1);
        let u_lon = ((h2 & 0xff) as f32 / 255.0) * 2.0 - 1.0;
        let u_lat = (((h2 >> 8) & 0xff) as f32 / 255.0) * 2.0 - 1.0;
        let (j_lon, j_lat) = if is_large_country(cc) {
            (1.8, 0.9)
        } else {
            (0.6, 0.4)
        };
        return Some((hlon + u_lon * j_lon, (hlat + u_lat * j_lat).clamp(-78.0, 82.0), city_hint));
    }
    country_coords(cc).map(|(lon, lat)| (lon, lat, city_hint))
}

/// Deterministically declusters co-located or dense map nodes while keeping each node near
/// its projected hub/city anchor (larger minimum gap inside big countries like the US).
fn spread_map_nodes(nodes: &mut [(String, String, egui::Pos2)], inner_map: egui::Rect) {
    let n = nodes.len();
    if n <= 1 {
        return;
    }
    let bounds = inner_map.shrink(6.0);
    let origins: Vec<egui::Pos2> = nodes.iter().map(|(_, _, p)| *p).collect();

    // Break exact screen coordinate ties cleanly using fingerprint hash before repulsion.
    for i in 0..n {
        for j in (i + 1)..n {
            if nodes[i].2.distance(nodes[j].2) < 0.5 {
                let h = fp_hash(&nodes[j].0);
                let ang = (h & 0xffff) as f32 / 65_536.0 * std::f32::consts::TAU;
                nodes[j].2 = clamp_into(nodes[j].2 + egui::vec2(ang.cos(), ang.sin()) * 3.0, bounds);
            }
        }
    }

    for _ in 0..12 {
        let mut moved = false;
        for i in 0..n {
            for j in (i + 1)..n {
                let same_cc = !nodes[i].1.is_empty() && nodes[i].1 == nodes[j].1;
                let min_gap = if same_cc && is_large_country(&nodes[i].1) {
                    26.0
                } else if same_cc {
                    24.0
                } else {
                    18.0
                };
                let d = nodes[j].2 - nodes[i].2;
                let len = d.length();
                if len >= min_gap {
                    continue;
                }
                let dir = if len > 1e-3 {
                    d / len
                } else {
                    let ang = (fp_hash(&nodes[j].0) & 0xffff) as f32 / 65_536.0 * std::f32::consts::TAU;
                    egui::vec2(ang.cos(), ang.sin())
                };
                let push = dir * ((min_gap - len) * 0.5);
                nodes[i].2 -= push;
                nodes[j].2 += push;
                moved = true;
            }
        }
        for i in 0..n {
            let max_drift = if is_large_country(&nodes[i].1) { 48.0 } else { 26.0 };
            let delta = nodes[i].2 - origins[i];
            let dlen = delta.length();
            if dlen > max_drift {
                nodes[i].2 = origins[i] + delta * (max_drift / dlen);
            }
            nodes[i].2 = clamp_into(nodes[i].2, bounds);
        }
        if !moved {
            break;
        }
    }
}

/// Index of a router list by fingerprint (40 hex digits) and nickname (lower case),
/// for the list it was built from (address, length, first and last fingerprint).
struct RouterIndex {
    key: (usize, usize, String, String),
    by_fp: std::collections::HashMap<String, usize>,
    by_nick: std::collections::HashMap<String, usize>,
}

thread_local! {
    static ROUTER_INDEX: std::cell::RefCell<Option<RouterIndex>> = const { std::cell::RefCell::new(None) };
}

/// The router for a circuit hop: by fingerprint, else by nickname. Uses an index built
/// once per router list (a scan of every router for every hop made the map and the
/// lists slow to redraw).
fn find_router<'a>(routers: &'a [RouterInfo], fp: &str, nick: &str) -> Option<&'a RouterInfo> {
    let key = (
        routers.as_ptr() as usize,
        routers.len(),
        routers.first().map(|r| r.fingerprint.clone()).unwrap_or_default(),
        routers.last().map(|r| r.fingerprint.clone()).unwrap_or_default(),
    );
    let idx = ROUTER_INDEX.with(|cell| {
        let mut cell = cell.borrow_mut();
        if cell.as_ref().is_none_or(|ix| ix.key != key) {
            let mut by_fp = std::collections::HashMap::with_capacity(routers.len());
            let mut by_nick = std::collections::HashMap::with_capacity(routers.len());
            for (i, r) in routers.iter().enumerate() {
                if let Some(hex) = fingerprint_to_hex40(&r.fingerprint) {
                    by_fp.entry(hex).or_insert(i);
                }
                if !r.nickname.is_empty() {
                    by_nick.entry(r.nickname.to_ascii_lowercase()).or_insert(i);
                }
            }
            *cell = Some(RouterIndex { key, by_fp, by_nick });
        }
        let ix = cell.as_ref()?;
        fingerprint_to_hex40(fp)
            .and_then(|hex| ix.by_fp.get(&hex).copied())
            .or_else(|| (!nick.is_empty()).then(|| ix.by_nick.get(&nick.to_ascii_lowercase()).copied()).flatten())
    })?;
    routers.get(idx)
}

fn draw_circuit_tags(ui: &mut Ui, palette: &FluentPalette, c: &CircuitInfo) -> bool {
    let purpose_u = c.purpose.to_ascii_uppercase();
    let is_internal = c
        .build_flags
        .iter()
        .any(|f| f.eq_ignore_ascii_case("IS_INTERNAL"));
    let is_onehop = c
        .build_flags
        .iter()
        .any(|f| f.eq_ignore_ascii_case("ONEHOP_TUNNEL"));
    let is_hs = purpose_u.starts_with("HS_");
    let mut emitted = 0u8;
    let mut any_hovered = false;

    fn chip(
        ui: &mut Ui,
        emitted: &mut u8,
        any_hovered: &mut bool,
        label: &str,
        color: Color32,
        tip: &str,
    ) {
        if *emitted >= 3 {
            return;
        }
        *emitted += 1;
        let bg = crate::theme_win11::rgba(color.r(), color.g(), color.b(), 40);
        let stroke = Stroke::new(
            1.0_f32,
            crate::theme_win11::rgba(color.r(), color.g(), color.b(), 140),
        );
        let resp = egui::Frame::NONE
            .fill(bg)
            .stroke(stroke)
            .corner_radius(egui::CornerRadius::same(4))
            .inner_margin(egui::Margin::symmetric(5, 1))
            .show(ui, |ui| {
                ui.add(
                    egui::Label::new(RichText::new(label).size(11.0).strong().color(color))
                        .selectable(false),
                );
            })
            .response;
        if !ui.memory(|m| m.any_popup_open()) && ui.rect_contains_pointer(resp.rect) {
            *any_hovered = true;
            egui::show_tooltip_at_pointer(
                ui.ctx(),
                ui.layer_id(),
                Id::new(("circ_tag_tip", label)),
                |ui| {
                    ui.label(tip);
                },
            );
        }
    }

    if purpose_u == "CONFLUX_LINKED" {
        chip(
            ui,
            &mut emitted,
            &mut any_hovered,
            "CF",
            Color32::from_rgb(56, 189, 248),
            crate::i18n::tr("monitor.chip.conflux_linked_active_multi_path_traffic"),
        );
    } else if purpose_u == "CONFLUX_UNLINKED" {
        chip(
            ui,
            &mut emitted,
            &mut any_hovered,
            "CF",
            Color32::from_rgb(100, 140, 170),
            crate::i18n::tr("monitor.chip.conflux_unlinked_standby_multi_path_circuit"),
        );
    }

    if is_hs {
        chip(
            ui,
            &mut emitted,
            &mut any_hovered,
            "HS",
            Color32::from_rgb(192, 132, 252),
            crate::i18n::tr("monitor.chip.hidden_service_circuit_onion"),
        );
        if purpose_u.contains("VANGUARDS") {
            chip(
                ui,
                &mut emitted,
                &mut any_hovered,
                "VG",
                Color32::from_rgb(167, 139, 250),
                crate::i18n::tr("monitor.chip.vanguards_layer_anti_guard_discovery_protection"),
            );
        } else if purpose_u.contains("INTRO") {
            chip(
                ui,
                &mut emitted,
                &mut any_hovered,
                crate::i18n::tr("monitor.chip.in"),
                Color32::from_rgb(167, 139, 250),
                crate::i18n::tr("monitor.chip.introduction_point_circuit"),
            );
        } else if purpose_u.contains("REND") {
            chip(
                ui,
                &mut emitted,
                &mut any_hovered,
                crate::i18n::tr("monitor.chip.re"),
                Color32::from_rgb(167, 139, 250),
                crate::i18n::tr("monitor.chip.rendezvous_point_circuit"),
            );
        }
    }

    if is_onehop {
        chip(
            ui,
            &mut emitted,
            &mut any_hovered,
            crate::i18n::tr("monitor.chip.dir"),
            Color32::from_rgb(96, 165, 250),
            crate::i18n::tr("monitor.chip.directory_request_one_hop_consensus_descriptor"),
        );
    } else if is_internal && !is_hs {
        chip(
            ui,
            &mut emitted,
            &mut any_hovered,
            crate::i18n::tr("monitor.chip.int"),
            palette.status_warn,
            crate::i18n::tr("monitor.chip.internal_circuit_tor_internal_maintenance_path"),
        );
    }

    if purpose_u == "GENERAL" && !is_internal && !is_onehop {
        chip(
            ui,
            &mut emitted,
            &mut any_hovered,
            crate::i18n::tr("monitor.chip.ex"),
            palette.status_ok,
            crate::i18n::tr("monitor.chip.general_exit_circuit_carries_regular_internet"),
        );
    } else if purpose_u == "MEASURE_TIMEOUT" {
        chip(
            ui,
            &mut emitted,
            &mut any_hovered,
            crate::i18n::tr("monitor.chip.tmo"),
            palette.text_secondary,
            crate::i18n::tr("monitor.chip.circuit_build_timeout_measurement"),
        );
    } else if purpose_u == "CIRCUIT_PADDING" {
        chip(
            ui,
            &mut emitted,
            &mut any_hovered,
            crate::i18n::tr("monitor.chip.pad"),
            palette.text_secondary,
            crate::i18n::tr("monitor.chip.circuit_padding_traffic_analysis_mitigation"),
        );
    } else if purpose_u == "CONTROLLER" {
        chip(
            ui,
            &mut emitted,
            &mut any_hovered,
            crate::i18n::tr("monitor.chip.ctl"),
            palette.text_secondary,
            crate::i18n::tr("monitor.chip.controller_built_circuit"),
        );
    } else if purpose_u.contains("TESTING") {
        chip(
            ui,
            &mut emitted,
            &mut any_hovered,
            crate::i18n::tr("monitor.chip.tst"),
            palette.text_secondary,
            crate::i18n::tr("monitor.chip.path_reachability_testing"),
        );
    }

    if emitted == 0 {
        let tip = if c.purpose.is_empty() {
            "Circuit"
        } else {
            c.purpose.as_str()
        };
        chip(
            ui,
            &mut emitted,
            &mut any_hovered,
            "•",
            palette.text_secondary,
            tip,
        );
    }

    any_hovered
}

/// Height of the tables in the streams and sites card: default, and what dragging allows.
const CIRC_DETAIL_H: f32 = 120.0;
const CIRC_DETAIL_H_RANGE: (f32, f32) = (72.0, 600.0);

/// Space between the two columns of the streams and sites card: the dividing line with
/// 12 px on each side.
const CIRC_DETAIL_GUTTER: f32 = 25.0;
/// Least width of the left column at which the streams table is still readable.
const CIRC_DETAIL_MIN_LEFT: f32 = 400.0;

/// Widths of the two columns in a card this wide, or `None` when the streams table
/// would not fit its column: the card then shows one of them at a time.
fn circ_detail_columns(avail: f32) -> Option<(f32, f32)> {
    let left = ((avail - CIRC_DETAIL_GUTTER) * 0.52).floor();
    (left >= CIRC_DETAIL_MIN_LEFT).then_some((left, avail - CIRC_DETAIL_GUTTER - left))
}

/// Column widths of the selected circuit's streams table: source, destination, status,
/// downloaded, uploaded.
fn sel_stream_columns(w: f32) -> [f32; 5] {
    let scale = (w / 500.0).clamp(0.65, 1.0);
    let source = (110.0 * scale).floor();
    let status = (84.0 * scale).floor();
    // Room for "888.88 MB".
    let bytes = 62.0;
    let dest = (w - (source + status + 2.0 * bytes) - SEL_STREAM_REST_W).max(56.0);
    [source, dest, status, bytes, bytes]
}

/// What the streams table needs besides its columns: the close button, the gaps and the
/// scroll bar.
const SEL_STREAM_REST_W: f32 = 26.0 + 5.0 * 4.0 + 18.0;

/// What the overview of all streams needs besides its columns: the scroll bar.
const ALL_STREAMS_REST_W: f32 = 18.0;

/// Column widths of the overview of all streams in a card this wide, `gap` between the
/// columns: source, destination, type, downloaded, uploaded.
fn all_stream_columns(w: f32, gap: f32) -> [f32; 5] {
    let scale = (w / 540.0).clamp(0.7, 1.0);
    let [source, kind] = [150.0, 68.0].map(|c: f32| (c * scale).floor());
    // Room for "888.88 MB".
    let bytes = (72.0 * scale).floor().max(64.0);
    let dest = (w - (source + kind + 2.0 * bytes) - 4.0 * gap - ALL_STREAMS_REST_W).max(80.0);
    [source, dest, kind, bytes, bytes]
}

/// What a row of the active circuits list needs besides its columns: the row's margins,
/// the gaps and the arrow at the right end.
const CIRCUIT_ROW_REST_W: f32 = 72.0;

/// Column widths of the active circuits list in a card this wide: number, tags, exit
/// country, purpose, downloaded, uploaded, streams.
fn circuit_list_columns(avail: f32) -> [f32; 7] {
    let usable = (avail - CIRCUIT_ROW_REST_W).max(180.0);
    let scale = (usable / 540.0).clamp(0.40, 1.0);
    let [id, tags, cc] = [(34.0, 30.0), (72.0, 46.0), (98.0, 60.0)].map(|(w, least): (f32, f32)| (w * scale).max(least));
    // Room for "888.88 MB" and for the heading of the streams column.
    let (bytes, streams) = (62.0, (34.0 * scale).max(28.0));
    let purpose = (usable - id - tags - cc - 2.0 * bytes - streams).max(60.0);
    [id, tags, cc, purpose, bytes, bytes, streams]
}

/// Switches off the column dividers of the next table while the pointer is over, or was
/// pressed on, one of `covers` (what lay on top of the table in the last frame). A widget
/// on top is not enough: egui prefers a thin divider to the wide widget covering it.
fn cover_dividers(ui: &mut Ui, covers: &[egui::Rect]) {
    let at = ui.input(|i| i.pointer.press_origin().or(i.pointer.latest_pos()));
    if at.is_some_and(|p| covers.iter().any(|r| r.contains(p))) {
        // A negative width: nothing to hit.
        ui.style_mut().interaction.resize_grab_radius_side = -1.0;
    }
}

#[cfg(test)]
mod cover_dividers_tests {
    use super::*;
    use egui::{pos2, vec2, Event, PointerButton, Rect};

    /// Drags the divider of a two-column table at height `y`; the change in column width.
    fn dragged(y: f32) -> f32 {
        let ctx = egui::Context::default();
        let cover = Rect::from_min_size(pos2(0.0, 60.0), vec2(400.0, 30.0));
        let mut width = 0.0;
        let mut frame = |events: Vec<Event>| {
            let input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, vec2(400.0, 300.0))),
                events,
                ..Default::default()
            };
            let _ = ctx.run(input, |ctx| {
                egui::CentralPanel::default().frame(egui::Frame::NONE).show(ctx, |ui| {
                    ui.scope(|ui| {
                        cover_dividers(ui, &[cover]);
                        TableBuilder::new(ui)
                            .resizable(true)
                            .column(Column::initial(100.0).at_least(20.0).clip(true))
                            .column(Column::remainder())
                            .body(|body| {
                                body.rows(30.0, 6, |mut row| {
                                    row.col(|ui| width = ui.max_rect().width());
                                    row.col(|_| {});
                                });
                            });
                    });
                    ui.interact(cover, Id::new("cover"), egui::Sense::click_and_drag());
                });
            });
            width
        };
        frame(vec![]);
        let before = frame(vec![]);
        let button = |pos, pressed| Event::PointerButton { pos, button: PointerButton::Primary, pressed, modifiers: Default::default() };
        let from = pos2(before + 4.0, y);
        frame(vec![Event::PointerMoved(from)]);
        frame(vec![]);
        frame(vec![button(from, true)]);
        for x in [15.0, 30.0, 40.0] {
            frame(vec![Event::PointerMoved(from + vec2(x, 0.0))]);
        }
        frame(vec![button(from + vec2(40.0, 0.0), false)]);
        frame(vec![]) - before
    }

    #[test]
    fn a_divider_moves_beside_a_heading_but_not_on_it() {
        assert!(dragged(130.0) > 20.0, "beside: {}", dragged(130.0));
        assert_eq!(dragged(75.0), 0.0);
    }
}

/// Handle (a short bar) that resizes the content above it when dragged up or down.
fn resize_grip(ui: &mut Ui, palette: &FluentPalette) -> egui::Response {
    let (rect, resp) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), 10.0), egui::Sense::click_and_drag());
    if ui.is_rect_visible(rect) {
        let col = if resp.hovered() || resp.dragged() { palette.accent } else { palette.border_subtle };
        ui.painter()
            .rect_filled(egui::Rect::from_center_size(rect.center(), egui::vec2(44.0, 3.0)), 1.5, col);
    }
    resp.on_hover_cursor(egui::CursorIcon::ResizeVertical)
}

/// Heading of one column of a card: title on the left, `right` at the right end, and a
/// dividing line below.
/// The controls on the right keep their size; the title, then `status`, are cut short
/// when the column is narrow, so nothing overlaps.
fn detail_column_heading(
    ui: &mut Ui,
    palette: &FluentPalette,
    title: &str,
    status: Option<RichText>,
    right: impl FnOnce(&mut Ui),
) {
    detail_column_heading_row(ui, palette, right, |ui| {
        if !title.is_empty() {
            ui.add(egui::Label::new(RichText::new(title).size(13.5).strong()).truncate());
        }
        if let Some(status) = status {
            ui.add(egui::Label::new(status).truncate());
        }
    });
}

/// Row of [`detail_column_heading`] with any content on the left.
fn detail_column_heading_row(
    ui: &mut Ui,
    palette: &FluentPalette,
    right: impl FnOnce(&mut Ui),
    left: impl FnOnce(&mut Ui),
) {
    let w = ui.available_width();
    ui.allocate_ui_with_layout(egui::vec2(w, 28.0), egui::Layout::right_to_left(egui::Align::Center), |ui| {
        ui.set_min_size(egui::vec2(w, 28.0));
        right(ui);
        ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), left);
    });
    crate::widgets::fluent_subcard_divider(ui, palette);
}

pub fn render_circuits(ui: &mut Ui, palette: &FluentPalette, p: CircuitsViewParams<'_>) {
    ui.heading(RichText::new(p.t.circuits).size(22.0).strong());
    ui.add_space(8.0);

    // What circuits, streams and traffic splitting are, plus network maintenance.
    fluent_card(ui, palette, |ui| {
        crate::widgets::text_and_controls(
            ui,
            Id::new("circ_intro_row"),
            |ui| {
                ui.add(egui::Label::new(RichText::new(crate::i18n::tr("monitor.circuits_intro.summary")).size(12.5)).wrap());
            },
            |ui| {
                if draw_flat_tool_button(
                    ui,
                    palette,
                    Id::new("circ_diag_wizard_btn"),
                    ToolIcon::Scan,
                    crate::i18n::tr("diag.wizard.btn_open"),
                    true,
                    13.5,
                )
                .on_hover_text(crate::i18n::tr("diag.wizard.btn_tip"))
                .clicked()
                {
                    *p.diag_action = crate::diagnostics::DiagAction::OpenWizard;
                }
            },
        );
        ui.add_space(4.0);
        fluent_setting_expander_row(
            ui,
            palette,
            Id::new("circuits_intro_expander"),
            crate::i18n::tr("monitor.circuits_intro.more_title"),
            Some(crate::i18n::tr("monitor.circuits_intro.more_subtitle")),
            |ui| {
                for (title, body) in [
                    (
                        "monitor.circuits_intro.circuit_title",
                        "monitor.circuits_intro.circuit_body",
                    ),
                    (
                        "monitor.circuits_intro.stream_title",
                        "monitor.circuits_intro.stream_body",
                    ),
                    (
                        "monitor.circuits_intro.conflux_title",
                        "monitor.circuits_intro.conflux_body",
                    ),
                    (
                        "monitor.circuits_intro.isolation_title",
                        "monitor.circuits_intro.isolation_body",
                    ),
                    (
                        "monitor.circuits_intro.purpose_title",
                        "monitor.circuits_intro.purpose_body",
                    ),
                ] {
                    ui.label(RichText::new(crate::i18n::tr(title)).strong().size(13.0));
                    ui.label(
                        RichText::new(crate::i18n::tr(body))
                            .size(12.5)
                            .color(palette.text_secondary),
                    );
                    ui.add_space(6.0);
                }
            },
        );
    });
    if !p.diag_anomalies.is_empty() {
        ui.add_space(8.0);
        let a = crate::diagnostics::render_diagnostic_banner(ui, palette, p.diag_anomalies);
        if !matches!(a, crate::diagnostics::DiagAction::None) {
            *p.diag_action = a;
        }
    }
    ui.add_space(8.0);

    // Del closes the selected circuit.
    if !ui.ctx().wants_keyboard_input() && ui.ctx().input(|i| i.key_pressed(egui::Key::Delete)) {
        if let Some(cid) = p.selected_circuit_id.clone() {
            *p.close_circuit_id = Some(cid);
        }
    }

    let active_ids = active_circuit_ids(p.circuits, p.streams);
    let in_view = |v: CircuitView, c: &CircuitInfo| match v {
        CircuitView::Active => active_ids.contains(c.id.as_str()),
        CircuitView::Browsing => circuit_is_browsing(c),
        CircuitView::Onion => circuit_is_onion(c),
        CircuitView::All => true,
    };
    let view_counts = CircuitView::ALL.map(|v| p.circuits.iter().filter(|c| in_view(v, c)).count());
    let query = p.filter_text.trim().to_lowercase();
    let matches_query = |c: &CircuitInfo| query.is_empty() || circuit_matches(c, p.routers, &query);
    // Matches of the search outside the current view (offered when it finds none here).
    let matches_elsewhere = if query.is_empty() || *p.view == CircuitView::All {
        0
    } else {
        p.circuits.iter().filter(|c| !in_view(*p.view, c) && matches_query(c)).count()
    };
    let mut filtered_circs: Vec<&CircuitInfo> =
        p.circuits.iter().filter(|c| in_view(*p.view, c) && matches_query(c)).collect();

    filtered_circs.sort_by(|a, b| match *p.sort_by {
        CircuitSortBy::Id => {
            a.id.parse::<u64>()
                .unwrap_or(0)
                .cmp(&b.id.parse::<u64>().unwrap_or(0))
        }
        CircuitSortBy::Status => {
            format!("{:?}{}", a.status, a.purpose).cmp(&format!("{:?}{}", b.status, b.purpose))
        }
        CircuitSortBy::Flags => a.build_flags.join(",").cmp(&b.build_flags.join(",")),
        CircuitSortBy::DlDesc => b.bytes_read.cmp(&a.bytes_read),
        CircuitSortBy::UlDesc => b.bytes_written.cmp(&a.bytes_written),
        CircuitSortBy::StreamsDesc => {
            let sa = p.streams.iter().filter(|s| s.circuit_id == a.id).count();
            let sb = p.streams.iter().filter(|s| s.circuit_id == b.id).count();
            sb.cmp(&sa)
        }
    });

    release_lost_selection(
        p.selected_circuit_id,
        p.manual_selection,
        |id| p.circuits.iter().any(|c| c.id == id),
        |id| filtered_circs.iter().any(|c| c.id == id),
    );
    if !*p.manual_selection {
        // The circuit carrying the user's connections: one with streams first (the most
        // traffic among them), else the one with the most traffic as shown in the list.
        // CIRC_BW is not used here: it also counts control cells, so idle circuits
        // (e.g. unlinked Conflux legs) look busy.
        let shown_bytes = |c: &CircuitInfo| c.bytes_read.saturating_add(c.bytes_written);
        let first_with_traffic = filtered_circs
            .iter()
            .copied()
            .filter(|c| p.streams.iter().any(|s| s.circuit_id == c.id))
            .max_by_key(|c| shown_bytes(c))
            .or_else(|| {
                filtered_circs
                    .iter()
                    .copied()
                    .filter(|c| shown_bytes(c) > 0)
                    .max_by_key(|c| shown_bytes(c))
            });
        if let Some(first) = first_with_traffic {
            *p.selected_circuit_id = Some(first.id.clone());
        }
    }
    let selected_circ = p
        .selected_circuit_id
        .as_ref()
        .and_then(|id| p.circuits.iter().find(|c| &c.id == id));

    // The selected circuit's streams and the circuits by site, side by side in one card.
    fluent_card(ui, palette, |ui| {
        let circ_streams: Vec<&StreamInfo> = p
            .selected_circuit_id
            .as_deref()
            .map(|cid| p.streams.iter().filter(|s| s.circuit_id == cid).collect())
            .unwrap_or_default();
        let sites = collect_site_circuits(p.circuits, p.streams);
        let sel_open = crate::widgets::fold_card_header(
            ui,
            palette,
            Id::new("circ_sel_streams_card"),
            false,
            RichText::new(crate::i18n::tr("monitor.circuits.detail_card")).size(15.5).strong(),
            |_| {},
        );
        crate::widgets::animated_fold_body(ui, Id::new("circ_sel_streams_card"), sel_open, |ui| {
            ui.spacing_mut().scroll.floating = false;
            let avail = ui.available_width().max(240.0);
            ui.set_min_width(avail);
            ui.set_max_width(avail);
            let action_col_w = 26.0_f32;
            let body_h_id = Id::new("circ_detail_custom_h");
            let mut body_h = ui
                .ctx()
                .data(|d| d.get_temp::<f32>(body_h_id))
                .unwrap_or(CIRC_DETAIL_H)
                .clamp(CIRC_DETAIL_H_RANGE.0, CIRC_DETAIL_H_RANGE.1);
            let draw_action_icon_btn = |ui: &mut Ui, tip: &str, is_refresh: bool| -> bool {
                let mut clicked = false;
                ui.centered_and_justified(|ui| {
                    let (rect, resp) =
                        ui.allocate_exact_size(egui::vec2(22.0, 22.0), egui::Sense::click());
                    let hov = !crate::widgets::hover_blocked_by_popup(ui) && resp.hovered();
                    if ui.is_rect_visible(rect) {
                        if hov {
                            ui.painter().rect_filled(
                                rect,
                                egui::CornerRadius::same(4),
                                if is_refresh {
                                    palette.bg_control_hover
                                } else {
                                    crate::theme_win11::rgba(196, 43, 28, 180)
                                },
                            );
                        }
                        let c = rect.center();
                        let col = if hov && !is_refresh {
                            Color32::WHITE
                        } else if hov {
                            palette.text_primary
                        } else {
                            palette.text_secondary
                        };
                        let st = Stroke::new(1.5_f32, col);
                        if is_refresh {
                            let r = 4.6_f32;
                            let (start, end) = (-0.40_f32, 4.30_f32);
                            let pts: Vec<egui::Pos2> = (0..=14)
                                .map(|i| {
                                    let a = start + (end - start) * (i as f32 / 14.0);
                                    egui::pos2(c.x + r * a.cos(), c.y + r * a.sin())
                                })
                                .collect();
                            ui.painter().add(egui::Shape::line(pts, st));
                            let tip_pt = egui::pos2(c.x + r * start.cos(), c.y + r * start.sin());
                            ui.painter()
                                .line_segment([tip_pt, egui::pos2(tip_pt.x - 2.6, tip_pt.y - 0.8)], st);
                            ui.painter()
                                .line_segment([tip_pt, egui::pos2(tip_pt.x + 0.5, tip_pt.y - 2.6)], st);
                        } else {
                            let d = 4.0_f32;
                            ui.painter().line_segment(
                                [egui::pos2(c.x - d, c.y - d), egui::pos2(c.x + d, c.y + d)],
                                st,
                            );
                            ui.painter().line_segment(
                                [egui::pos2(c.x + d, c.y - d), egui::pos2(c.x - d, c.y + d)],
                                st,
                            );
                        }
                    }
                    clicked = resp
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .on_hover_text(tip)
                        .clicked();
                });
                clicked
            };
            // Side by side when both fit; otherwise one at a time, chosen with the pills,
            // which then carry the titles.
            let columns = circ_detail_columns(avail);
            let single = columns.is_none();
            let streams_title = format!("{} ({})", p.t.card_sel_circ_streams, circ_streams.len());
            let sites_title = format!("{} ({})", crate::i18n::tr("monitor.sites.title"), sites.len());
            let sites_help = |ui: &mut Ui| {
                let tip = crate::i18n::tr("monitor.sites.hint");
                let (mark, mark_resp) = ui.allocate_exact_size(egui::vec2(18.0, 18.0), egui::Sense::click());
                crate::widgets::paint_help_mark(ui.painter(), mark.center(), mark_resp.hovered());
                crate::widgets::pinned_hint(ui.ctx(), Id::new("circ_sites_help"), mark, tip);
                mark_resp.outer_tip(tip);
            };
            let mut streams_column = |ui: &mut Ui, left_w: f32| {
                    ui.set_width(left_w);
                    let gap = 4.0_f32;
                    ui.spacing_mut().item_spacing.x = gap;
                    let title = if single { "" } else { streams_title.as_str() };
                    let status = selected_circ.map(|sc| {
                        if *p.manual_selection {
                            RichText::new(crate::trf!("monitor.circuits.circuit_pinned_manually", a0 = sc.id))
                                .size(12.0)
                                .strong()
                                .color(palette.accent)
                        } else {
                            RichText::new(crate::trf!("monitor.circuits.auto_selected_active_circuit", a0 = sc.id))
                                .size(12.0)
                                .color(palette.text_secondary)
                        }
                    });
                    if !single || selected_circ.is_some() {
                    detail_column_heading(ui, palette, title, status, |ui| {
                        let Some(sc) = selected_circ else { return };
                        if fluent_flat_text_button_sized(
                            ui,
                            palette,
                            Id::new("circ_close_this_btn"),
                            Some("✕"),
                            crate::i18n::tr("monitor.circuits.close_this"),
                            12.0,
                        )
                        .clicked()
                        {
                            *p.close_circuit_id = Some(sc.id.clone());
                        }
                        if *p.manual_selection
                            && fluent_flat_text_button_sized(
                                ui,
                                palette,
                                Id::new("circ_unlock_manual_btn"),
                                Some("↺"),
                                crate::i18n::tr("monitor.circuits.unlock"),
                                12.0,
                            )
                            .clicked()
                        {
                            *p.manual_selection = false;
                            *p.selected_circuit_id = None;
                        }
                    });
                    }
                    let [cs, c0, c1, c2, c3] = sel_stream_columns(left_w);
                    // Another circuit selected: its streams slide in.
                    let sel_keys: Vec<u64> = circ_streams.iter().map(|s| crate::list_anim::key(&s.id)).collect();
                    let mut anim = crate::list_anim::ListAnim::begin(
                        ui.ctx(),
                        Id::new("sel_circ_streams_tbl"),
                        crate::list_anim::key(&p.selected_circuit_id.as_deref()),
                        p.selected_circuit_id.as_deref().and_then(|id| id.parse::<i32>().ok()).unwrap_or(0),
                        crate::list_anim::key(&sel_keys),
                        24.0,
                        || sel_keys.clone(),
                    );
                    crate::widgets::table_for_width(ui, "sel_circ_streams_tbl", left_w)
                                .striped(true)
                                .resizable(true)
                                .auto_shrink(false)
                                .min_scrolled_height(body_h)
                                .max_scroll_height(body_h)
                                .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                                .column(Column::initial(cs).at_least(60.0).clip(true))
                                .column(Column::initial(c0).at_least(56.0).clip(true))
                                .column(Column::initial(c1).at_least(48.0).clip(true))
                                .column(Column::initial(c2).at_least(44.0).clip(true))
                                .column(Column::initial(c3).at_least(44.0).clip(true))
                                .column(Column::exact(action_col_w).clip(true).resizable(false))
                                .header(22.0, |mut h| {
                                    h.col(|ui| {
                                        ui.strong(crate::i18n::tr("monitor.circuits.source"));
                                    });
                                    h.col(|ui| {
                                        ui.strong(crate::i18n::tr("monitor.circuits.destination"));
                                    });
                                    h.col(|ui| {
                                        ui.strong(crate::i18n::tr("monitor.circuits.status"));
                                    });
                                    h.col(|ui| {
                                        ui.strong("↓DL");
                                    });
                                    h.col(|ui| {
                                        ui.strong("↑UL");
                                    });
                                    h.col(|_ui| {});
                                })
                                .body(|mut body| {
                                    anim.set_viewport(body.ui_mut());
                                    body.rows(24.0, circ_streams.len(), |mut row| {
                                        let si = row.index();
                                        let s = circ_streams[si];
                                        let sk = sel_keys[si];
                                        row.col(|ui| { anim.paint(ui, si, sk, |ui| {
                                            source_cell(ui, s);
                                        });
});
                                        row.col(|ui| { anim.paint(ui, si, sk, |ui| {
                                            let resp = ui.add(egui::Label::new(&s.target).truncate());
                                            resp.context_menu(|ui| {
                                                if ui
                                                    .button(crate::i18n::tr("monitor.circuits.copy_destination"))
                                                    .clicked()
                                                {
                                                    ui.ctx().copy_text(s.target.clone());
                                                    ui.close_menu();
                                                }
                                            });
                                        });
});
                                        row.col(|ui| { anim.paint(ui, si, sk, |ui| {
                                            ui.add(egui::Label::new(&s.status).truncate());
                                        });
});
                                        row.col(|ui| { anim.paint(ui, si, sk, |ui| {
                                            ui.label(format_bytes(s.bytes_read));
                                        });
});
                                        row.col(|ui| { anim.paint(ui, si, sk, |ui| {
                                            ui.label(format_bytes(s.bytes_written));
                                        });
});
                                        row.col(|ui| { anim.paint(ui, si, sk, |ui| {
                                            if draw_action_icon_btn(
                                                ui,
                                                crate::i18n::tr("monitor.circuits.close_stream"),
                                                false,
                                            ) {
                                                *p.close_stream_id = Some(s.id.clone());
                                            }
                                        });
});
                                    });
                                });
            };
            let sites_column = |ui: &mut Ui, right_w: f32, body_h: f32| {
                    ui.set_width(right_w);
                    let gap = 4.0_f32;
                    ui.spacing_mut().item_spacing.x = gap;
                    if !single {
                        detail_column_heading(ui, palette, &sites_title, None, sites_help);
                    }
                    if sites.is_empty() {
                        ui.add_space(6.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(crate::i18n::tr("monitor.sites.empty"))
                                    .size(12.0)
                                    .color(palette.text_secondary),
                            )
                            .wrap(),
                        );
                        return;
                    }
                    let s_cnt_w = 40.0_f32;
                    let s_rem = (right_w - s_cnt_w - action_col_w - 3.0 * gap - 18.0).max(120.0);
                    let s_site_w = (s_rem * 0.45).floor().max(60.0);
                    let s_circ_w = (s_rem - s_site_w).max(60.0);
                            let entries: Vec<_> = sites.into_iter().collect();
                            crate::widgets::table_for_width(ui, "site_circuits_tbl", right_w)
                                .striped(true)
                                .resizable(false)
                                .auto_shrink(false)
                                .min_scrolled_height(body_h)
                                .max_scroll_height(body_h)
                                .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                                .column(Column::initial(s_site_w).at_least(60.0).clip(true))
                                .column(Column::initial(s_circ_w).at_least(60.0).clip(true))
                                .column(Column::exact(s_cnt_w).clip(true))
                                .column(Column::exact(action_col_w).clip(true))
                                .header(22.0, |mut h| {
                                    h.col(|ui| {
                                        ui.strong(crate::i18n::tr("monitor.sites.col_site"));
                                    });
                                    h.col(|ui| {
                                        ui.strong(crate::i18n::tr("monitor.sites.col_circuits"));
                                    });
                                    h.col(|ui| {
                                        ui.strong(crate::i18n::tr("monitor.sites.col_streams"));
                                    });
                                    h.col(|_ui| {});
                                })
                                .body(|body| {
                                    body.rows(24.0, entries.len(), |mut row| {
                                        let (user, (ids, n_streams)) = &entries[row.index()];
                                        let label = if user == SITE_BM_KEY {
                                            crate::i18n::tr("monitor.sites.bookmarks").to_string()
                                        } else {
                                            user.clone()
                                        };
                                        row.col(|ui| {
                                            ui.add(egui::Label::new(RichText::new(label).size(12.5)).truncate());
                                        });
                                        row.col(|ui| {
                                            let mut idl: Vec<String> =
                                                ids.iter().take(6).map(|i| format!("#{i}")).collect();
                                            if ids.len() > 6 {
                                                idl.push(crate::trf!("monitor.sites.more", n = ids.len() - 6));
                                            }
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(idl.join(" "))
                                                        .size(12.0)
                                                        .color(palette.text_secondary),
                                                )
                                                .truncate(),
                                            );
                                        });
                                        row.col(|ui| {
                                            ui.label(RichText::new(n_streams.to_string()).size(12.0));
                                        });
                                        row.col(|ui| {
                                            if !ids.is_empty()
                                                && draw_action_icon_btn(
                                                    ui,
                                                    crate::i18n::tr("monitor.sites.renew"),
                                                    true,
                                                )
                                            {
                                                *p.renew_site_circuits = Some(ids.iter().cloned().collect());
                                            }
                                        });
                                    });
                                });
            };
            if let Some((left_w, right_w)) = columns {
                let column = egui::Layout::top_down(egui::Align::Min);
                let cols = ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    ui.allocate_ui_with_layout(egui::vec2(left_w, 0.0), column, |ui| streams_column(ui, left_w));
                    ui.add_space(CIRC_DETAIL_GUTTER);
                    ui.allocate_ui_with_layout(egui::vec2(right_w, 0.0), column, |ui| sites_column(ui, right_w, body_h));
                });
                let r = cols.response.rect;
                ui.painter().vline(
                    r.left() + left_w + (CIRC_DETAIL_GUTTER * 0.5).floor(),
                    r.y_range(),
                    Stroke::new(1.0_f32, palette.border_subtle),
                );
            } else {
                let view_id = Id::new("circ_detail_view");
                let shown: usize = ui.data(|d| d.get_temp(view_id)).unwrap_or(0);
                let mut view = shown;
                detail_column_heading_row(
                    ui,
                    palette,
                    |ui| {
                        if shown == 1 {
                            sites_help(ui);
                        }
                    },
                    |ui| {
                        let labels = [streams_title.as_str(), sites_title.as_str()];
                        crate::widgets::fluent_segmented(ui, palette, Id::new("circ_detail_view_pills"), &mut view, &labels);
                    },
                );
                ui.data_mut(|d| d.insert_temp(view_id, view));
                // Both views are equally high, so the page below stays where it is.
                let row_gap = ui.spacing().item_spacing.y;
                let status_h = if selected_circ.is_some() { 28.0 + 6.0 + 2.0 * row_gap } else { 0.0 };
                let slide = crate::list_anim::SwitchSlide::begin(ui, view_id, view as i32);
                ui.allocate_ui_with_layout(egui::vec2(avail, 0.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                    ui.set_min_height(status_h + 22.0 + row_gap + body_h);
                    if view == 0 {
                        streams_column(ui, avail);
                    } else {
                        sites_column(ui, avail, body_h + status_h);
                    }
                });
                slide.end(ui);
            }
            crate::widgets::fluent_subcard_divider(ui, palette);
            let grip = resize_grip(ui, palette).on_hover_text(crate::i18n::tr("monitor.circuits.detail_resize_tip"));
            if grip.dragged() {
                body_h = (body_h + grip.drag_delta().y).clamp(CIRC_DETAIL_H_RANGE.0, CIRC_DETAIL_H_RANGE.1);
                ui.ctx().data_mut(|d| d.insert_temp(body_h_id, body_h));
            }
            if grip.double_clicked() {
                ui.ctx().data_mut(|d| d.remove::<f32>(body_h_id));
            }
        });
    });

    {
        ui.add_space(8.0);
        fluent_card(ui, palette, |ui| {
            // Filter by program (the Source column).
            let prog_id = Id::new("streams_program_filter");
            let mut prog: String = ui.data(|d| d.get_temp(prog_id)).unwrap_or_default();
            let unknown = crate::i18n::tr("monitor.circuits.unknown_program");
            let label_of = |s: &StreamInfo| {
                let l = program_label(&s.source_app);
                if l.is_empty() { unknown.to_string() } else { l }
            };
            let mut progs: Vec<String> = p.streams.iter().map(label_of).collect();
            progs.sort();
            progs.dedup();
            if !prog.is_empty() && !progs.contains(&prog) {
                progs.push(prog.clone());
            }
            let mut opts: Vec<(String, String)> = vec![(String::new(), crate::i18n::tr("monitor.circuits.all_programs").to_string())];
            opts.extend(progs.into_iter().map(|l| (l.clone(), l)));
            // Each program's icon, from the first stream of that program.
            let icons: Vec<Option<egui::TextureId>> = opts
                .iter()
                .map(|(v, _)| {
                    let s = p.streams.iter().find(|s| !v.is_empty() && !s.source_app.is_empty() && label_of(s) == *v)?;
                    program_icon(ui.ctx(), &s.source_app).map(|t| t.id())
                })
                .collect();
            let jobs: Vec<(String, egui::text::LayoutJob)> = opts
                .iter()
                .map(|(v, l)| {
                    let mut job = egui::text::LayoutJob::default();
                    job.append(l, 0.0, egui::TextFormat { font_id: egui::FontId::proportional(13.5), color: palette.text_primary, ..Default::default() });
                    (v.clone(), job)
                })
                .collect();
            let shown: Vec<&StreamInfo> = p.streams.iter().filter(|s| prog.is_empty() || label_of(s) == prog).collect();
            let all_open = crate::widgets::fold_card_header(
                ui,
                palette,
                Id::new("circ_all_streams_card"),
                false,
                RichText::new(format!("{} ({})", p.t.card_all_streams, shown.len()))
                    .size(15.5)
                    .strong(),
                |ui| {
                    if crate::widgets::fluent_dropdown_icons(ui, palette, prog_id.with("dd"), &mut prog, &jobs, &icons, 150.0) {
                        ui.data_mut(|d| d.insert_temp(prog_id, prog.clone()));
                    }
                },
            );
            let order = opts.iter().position(|(v, _)| *v == prog).unwrap_or(0) as i32;
            let keys: Vec<u64> = shown.iter().map(|s| crate::list_anim::key(&s.id)).collect();
            let mut anim = crate::list_anim::ListAnim::begin(
                ui.ctx(),
                Id::new("all_active_streams_tbl"),
                crate::list_anim::key(&prog),
                order,
                crate::list_anim::key(&keys),
                22.0,
                || keys.clone(),
            );
            crate::widgets::animated_fold_body(ui, Id::new("circ_all_streams_card"), all_open, |ui| {
            ui.add_space(4.0);
            ui.spacing_mut().scroll.floating = false;
            let all_avail = ui.available_width().max(240.0);
            ui.set_min_width(all_avail);
            ui.set_max_width(all_avail);
            let [a0, a1, a2, a3, a4] = all_stream_columns(all_avail, ui.spacing().item_spacing.x);
            // Height set by dragging the handle under the list (double-click: default).
            let streams_h_id = Id::new("all_streams_list_height");
            let mut streams_h: f32 = ui.data(|d| d.get_temp(streams_h_id)).unwrap_or(110.0);
            crate::widgets::table_for_width(ui, "all_active_streams_tbl", all_avail)
                .striped(true)
                .resizable(true)
                .auto_shrink([false, false])
                .min_scrolled_height(streams_h)
                .max_scroll_height(streams_h)
                .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                .column(Column::initial(a0).at_least(72.0).clip(true))
                .column(Column::initial(a1).at_least(80.0).clip(true))
                .column(Column::initial(a2).at_least(48.0).clip(true))
                .column(Column::initial(a3).at_least(64.0).clip(true))
                .column(Column::initial(a4).at_least(64.0).clip(true).resizable(false))
                .header(22.0, |mut h| {
                    h.col(|ui| {
                        ui.strong(crate::i18n::tr("monitor.circuits.source"));
                    });
                    h.col(|ui| {
                        ui.strong(crate::i18n::tr("monitor.circuits.destination_2"));
                    });
                    h.col(|ui| {
                        ui.strong(crate::i18n::tr("monitor.status.type"));
                    });
                    h.col(|ui| {
                        ui.strong("↓DL");
                    });
                    h.col(|ui| {
                        ui.strong("↑UL");
                    });
                })
                .body(|mut body| {
                    anim.set_viewport(body.ui_mut());
                    body.rows(22.0, shown.len(), |mut row| {
                        let i = row.index();
                        let s = shown[i];
                        let k = keys[i];
                        row.col(|ui| {
                            anim.paint(ui, i, k, |ui| {
                                source_cell(ui, s);
                            });
                        });
                        row.col(|ui| {
                            anim.paint(ui, i, k, |ui| ui.add(egui::Label::new(&s.target).truncate()));
                        });
                        row.col(|ui| {
                            let kind = if s.purpose.is_empty() {
                                &s.protocol
                            } else {
                                &s.purpose
                            };
                            anim.paint(ui, i, k, |ui| ui.add(egui::Label::new(kind).truncate()));
                        });
                        row.col(|ui| {
                            anim.paint(ui, i, k, |ui| ui.label(format_bytes(s.bytes_read)));
                        });
                        row.col(|ui| {
                            anim.paint(ui, i, k, |ui| ui.label(format_bytes(s.bytes_written)));
                        });
                    });
                });
            let grip = resize_grip(ui, palette);
            if grip.dragged() {
                streams_h = (streams_h + grip.drag_delta().y).clamp(72.0, 900.0);
                ui.data_mut(|d| d.insert_temp(streams_h_id, streams_h));
            }
            if grip.double_clicked() {
                ui.data_mut(|d| d.remove::<f32>(streams_h_id));
            }
            grip.on_hover_text(crate::i18n::tr("monitor.circuits.drag_resize_streams"));
            });
        });
    }

    if let Some(ref insp) = *p.inspected_relay {
        let clean_insp = insp.trim_start_matches('$');
        let insp_hex = fingerprint_to_hex40(clean_insp);
        let still_exists = p.circuits.iter().any(|c| {
            c.hops.iter().any(|h| {
                let h_clean = h.fingerprint.trim_start_matches('$');
                (!clean_insp.is_empty() && h_clean.eq_ignore_ascii_case(clean_insp))
                    || (insp_hex.is_some() && fingerprint_to_hex40(h_clean) == insp_hex)
            })
        });
        if !still_exists {
            *p.inspected_relay = None;
        }
    }
    if p.enable_onionoo_api {
        ui.add_space(8.0);
        render_inspected_relay_card(
            ui,
            palette,
            p.routers,
            p.inspected_relay,
            p.onionoo_state,
            p.on_retry_onionoo,
            p.enable_onionoo_api,
            "circuits",
        );
    }

    ui.add_space(8.0);

    let exp_store_id = Id::new("circ_expanded_set");
    let mut expanded_set: BTreeSet<String> = ui
        .ctx()
        .data(|d| d.get_temp::<BTreeSet<String>>(exp_store_id))
        .unwrap_or_default();

    let col_cell = |ui: &mut Ui, w: f32, h: f32, add: &dyn Fn(&mut Ui)| {
        ui.allocate_ui_with_layout(
            egui::vec2(w, h),
            egui::Layout::left_to_right(egui::Align::Center),
            |ui| {
                ui.set_min_width(w);
                add(ui);
            },
        );
    };
    let col_cell_center = |ui: &mut Ui, w: f32, h: f32, add: &dyn Fn(&mut Ui)| {
        ui.allocate_ui_with_layout(
            egui::vec2(w, h),
            egui::Layout::centered_and_justified(egui::Direction::LeftToRight),
            |ui| {
                ui.set_min_width(w);
                add(ui);
            },
        );
    };

    let circ_h_id = Id::new("circ_list_custom_h");
    // Room below the list: card padding (14) + resize grip (10) + page frame margin (18).
    // At least 320 px: when cards above (e.g. an expanded relay card) take the space,
    // the page scrolls instead of squeezing the circuit list.
    let max_circ_h = remaining_viewport_height(ui, 52.0, 320.0);
    let default_circ_h = max_circ_h;
    let mut list_h = ui
        .ctx()
        .data(|d| d.get_temp::<f32>(circ_h_id))
        .unwrap_or(default_circ_h)
        .clamp(140.0, max_circ_h);
    fluent_card(ui, palette, |ui| {
        crate::reflow::wrapped(ui, |ui| {
            ui.label(RichText::new(p.t.card_active_circuits).size(15.5).strong());
            crate::widgets::row_texts(ui, crate::widgets::RowSep::Line, vec![RichText::new(crate::trf!(
                    "monitor.circuits.circuits",
                    a0 = filtered_circs.len(),
                    a1 = p.circuits.len()
                ))
                .strong().into()]);
            crate::widgets::row_texts(ui, crate::widgets::RowSep::Line, vec![RichText::new(crate::trf!(
                    "monitor.circuits.streams",
                    a0 = p.streams.len()
                ))
                .strong().into()]);
            let conflux =
                selected_circ.is_some_and(|c| c.build_flags.iter().any(|f| f.contains("CONFLUX")));
            crate::widgets::row_texts(ui, crate::widgets::RowSep::Line, vec![crate::trf!(
                "monitor.circuits.conflux",
                a0 = if conflux {
                    crate::i18n::tr("monitor.circuits.use")
                } else {
                    crate::i18n::tr("monitor.circuit_purpose_label.general")
                }
            ).into()]);
            if let Some(c) = selected_circ {
                if !c.created_at.is_empty() {
                    crate::widgets::row_texts(ui, crate::widgets::RowSep::Line, vec![crate::trf!("monitor.circuits.created", a0 = c.created_at).into()]);
                }
            }
        });
        ui.add_space(4.0);
        let view_labels: Vec<String> = CircuitView::ALL
            .iter()
            .zip(view_counts)
            .map(|(v, n)| format!("{} {n}", crate::i18n::tr(v.label_key())))
            .collect();
        // One row: the views (with how many circuits each holds) and the tools on the
        // left (wrapping only when the window is too narrow), the "…" menu at the right
        // end as on the other lists.
        let toolbar_w = (ui.available_width() - 40.0).max(120.0);
        ui.horizontal_top(|ui| {
            ui.allocate_ui_with_layout(
                egui::vec2(toolbar_w, 28.0),
                egui::Layout::left_to_right(egui::Align::Center).with_main_wrap(true),
                |ui| {
            {
                let refs: Vec<&str> = view_labels.iter().map(String::as_str).collect();
                let mut idx = CircuitView::ALL.iter().position(|v| v == p.view).unwrap_or(0);
                if crate::widgets::fluent_segmented(ui, palette, Id::new("circ_view_seg"), &mut idx, &refs) {
                    *p.view = CircuitView::ALL[idx];
                }
                let (mark, mark_resp) = ui.allocate_exact_size(egui::vec2(18.0, 28.0), egui::Sense::hover());
                crate::widgets::paint_help_mark(ui.painter(), mark.center(), mark_resp.hovered());
                mark_resp.outer_tip(crate::i18n::tr("monitor.circuits.view_tip"));
            }
            // The label and its menu stay together; the dividing line only within a row.
            const SORT_DD_W: f32 = 110.0;
            let gap = ui.spacing().item_spacing.x;
            let sorts = [
                (
                    CircuitSortBy::Id,
                    crate::i18n::tr("monitor.circuits.created_2"),
                ),
                (
                    CircuitSortBy::Status,
                    crate::i18n::tr("monitor.circuits.purpose_status"),
                ),
                (
                    CircuitSortBy::Flags,
                    crate::i18n::tr("monitor.circuits.flags"),
                ),
                (CircuitSortBy::DlDesc, "↓DL"),
                (CircuitSortBy::UlDesc, "↑UL"),
                (CircuitSortBy::StreamsDesc, p.t.col_streams),
            ];
            let current = sorts.iter().find(|(v, _)| v == p.sort_by).map_or("", |(_, s)| *s);
            let sort_w = crate::widgets::row_label_width(ui, p.t.lbl_sort, 14.5)
                + gap
                + crate::widgets::dropdown_width(ui, current, SORT_DD_W);
            if crate::widgets::wrap_before(ui, 6.0 + gap + sort_w) {
                ui.separator();
            }
            row_label_sized(ui, palette, p.t.lbl_sort, 14.5);
            fluent_dropdown(
                ui,
                palette,
                Id::new("circ_sort_dd"),
                p.sort_by,
                &sorts,
                SORT_DD_W,
            );
                },
            );
            ui.with_layout(
                egui::Layout::right_to_left(egui::Align::Min),
                |ui| {
                    let opts_resp = draw_ellipsis_button(ui, palette, Id::new("circ_opts_btn"))
                        .on_hover_text(crate::i18n::tr("monitor.circuits.circuit_display_settings"));
                    let popup_id = Id::new("circ_opts_popup");
                    if opts_resp.clicked() {
                        ui.memory_mut(|m| m.toggle_popup(popup_id));
                    }
                    fluent_popup_below(ui, palette, popup_id, &opts_resp, 250.0, |ui| {
                        fluent_checkbox(
                            ui,
                            palette,
                            p.show_port_with_ip,
                            crate::i18n::tr("monitor.circuits.show_ipv6_and_ports"),
                        );
                    });
                },
            );
        });
        ui.add_space(6.0);
        let avail_w = ui.available_width().max(260.0);
        let [w_id, w_tags, w_cc, w_st, w_dl, w_ul, w_sc] = circuit_list_columns(avail_w);

        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            ui.add_space(10.0);
            col_cell(ui, w_id, 20.0, &|ui| {
                ui.strong(p.t.col_id);
            });
            col_cell(ui, w_tags, 20.0, &|ui| {
                ui.strong(crate::i18n::tr("monitor.circuits.tags"));
            });
            col_cell(ui, w_cc, 20.0, &|ui| {
                ui.strong(p.t.col_exit_country);
            });
            col_cell(ui, w_st, 20.0, &|ui| {
                ui.strong(p.t.col_status_purpose);
            });
            col_cell_center(ui, w_dl, 20.0, &|ui| {
                ui.strong("↓DL");
            });
            col_cell_center(ui, w_ul, 20.0, &|ui| {
                ui.strong("↑UL");
            });
            col_cell_center(ui, w_sc, 20.0, &|ui| {
                ui.strong(p.t.col_streams);
            });
        });
        ui.add_space(4.0);

        // Circuits grouped by their entry (guard or bridge): one heading per entry, the
        // circuits below it in the chosen order. One-hop circuits have no guard and go last.
        let collapsed_id = Id::new("circ_group_collapsed");
        let mut collapsed_groups: BTreeSet<String> =
            ui.ctx().data(|d| d.get_temp(collapsed_id)).unwrap_or_default();
        let mut groups: Vec<CircuitGroup<'_>> = Vec::new();
        for c in &filtered_circs {
            let key = circuit_entry_key(c);
            let n_streams = p.streams.iter().filter(|s| s.circuit_id == c.id).count();
            match groups.iter_mut().find(|g| g.key == key) {
                Some(g) => {
                    g.circuits.push(c);
                    g.streams += n_streams;
                }
                None => groups.push(CircuitGroup {
                    collapsed: collapsed_groups.contains(&key),
                    key,
                    nickname: c.hops.first().map(|h| h.nickname.as_str()).unwrap_or(""),
                    circuits: vec![c],
                    streams: n_streams,
                }),
            }
        }
        groups.sort_by(|a, b| {
            a.key.is_empty().cmp(&b.key.is_empty()).then_with(|| b.circuits.len().cmp(&a.circuits.len()))
        });
        let mut rows: Vec<(Option<&CircuitGroup<'_>>, Option<&CircuitInfo>)> = Vec::new();
        for g in &groups {
            rows.push((Some(g), None));
            if !g.collapsed {
                rows.extend(g.circuits.iter().map(|c| (None, Some(*c))));
            }
        }
        // Conflux sets (legs sharing an exit), numbered by their lowest circuit number.
        let conflux_sets: std::collections::HashMap<&str, usize> = {
            let mut by_exit: Vec<(&str, u64, usize)> = Vec::new();
            for c in p.circuits.iter() {
                let Some(e) = conflux_exit(c) else { continue };
                let id = c.id.parse::<u64>().unwrap_or(u64::MAX);
                match by_exit.iter_mut().find(|x| x.0 == e) {
                    Some(x) => {
                        x.1 = x.1.min(id);
                        x.2 += 1;
                    }
                    None => by_exit.push((e, id, 1)),
                }
            }
            by_exit.retain(|x| x.2 >= 2);
            by_exit.sort_by_key(|x| x.1);
            by_exit.iter().enumerate().map(|(i, x)| (x.0, i + 1)).collect()
        };
        let sel_conflux_exit: Option<&str> = p
            .selected_circuit_id
            .as_deref()
            .and_then(|id| p.circuits.iter().find(|c| c.id == id))
            .and_then(conflux_exit)
            .filter(|e| conflux_sets.contains_key(e));

        let mut switch_to_all = false;
        // View, search and sort changes: circuits move to their new places.
        let circ_keys: Vec<u64> = rows
            .iter()
            .map(|(h, c)| match (h, c) {
                (_, Some(c)) => crate::list_anim::key(&c.id),
                (Some(g), None) => crate::list_anim::key(&("group", &g.key)),
                (None, None) => 0,
            })
            .collect();
        let mut anim = crate::list_anim::ListAnim::begin(
            ui.ctx(),
            Id::new("circuits_accordion_scroll"),
            crate::list_anim::key(&format!("{:?}|{:?}|{query}", p.view, p.sort_by)),
            *p.view as i32,
            crate::list_anim::key(&circ_keys),
            34.0,
            || circ_keys.clone(),
        );
        egui::ScrollArea::vertical()
            .id_salt("circuits_accordion_scroll")
            .min_scrolled_height(list_h.min(220.0))
            .max_height(list_h)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                if filtered_circs.is_empty() {
                    ui.add_space(8.0);
                    let key = if !query.is_empty() {
                        "monitor.circuits.empty_search"
                    } else if *p.view == CircuitView::Active {
                        "monitor.circuits.empty_active"
                    } else {
                        "monitor.circuits.empty_view"
                    };
                    ui.label(RichText::new(crate::i18n::tr(key)).size(13.0).color(palette.text_secondary));
                    // A search that finds nothing here but something in other views.
                    if matches_elsewhere > 0 {
                        ui.add_space(4.0);
                        if fluent_flat_text_button(
                            ui,
                            palette,
                            Id::new("circ_search_all_btn"),
                            Some("🔍"),
                            &crate::trf!("monitor.circuits.search_in_all", n = matches_elsewhere),
                        )
                        .clicked()
                        {
                            switch_to_all = true;
                        }
                    }
                    ui.add_space(8.0);
                }
                anim.set_viewport(ui);
                for (ri, (head, c)) in rows.iter().enumerate() {
                    let shift = anim.row(ui, ri, circ_keys[ri]);
                    if let Some(g) = head {
                        if draw_circuit_group_header(ui, palette, p.routers, g) {
                            if g.collapsed {
                                collapsed_groups.remove(&g.key);
                            } else {
                                collapsed_groups.insert(g.key.clone());
                            }
                        }
                    }
                    let Some(c) = c else {
                        shift.end(ui);
                        continue;
                    };
                    let is_sel = p.selected_circuit_id.as_deref() == Some(c.id.as_str());
                    // The other leg of the selected Conflux set (it runs through another guard).
                    let is_peer = !is_sel
                        && sel_conflux_exit.is_some_and(|e| conflux_exit(c) == Some(e));
                    let is_exp = expanded_set.contains(&c.id);
                    let scount = p.streams.iter().filter(|s| s.circuit_id == c.id).count();
                    let exit_cc = c
                        .hops
                        .last()
                        .and_then(|h| find_router(p.routers, &h.fingerprint, &h.nickname))
                        .map(|r| r.country_code.as_str())
                        .unwrap_or("");
                    // Only built circuits are listed, so the column shows the purpose alone
                    // (in the interface language; Tor's own word in the tooltip).
                    let lbl = if c.purpose.is_empty() {
                        circuit_purpose_detail("GENERAL").into_owned()
                    } else {
                        circuit_purpose_detail(&c.purpose).into_owned()
                    };
                    let lbl = match conflux_exit(c).and_then(|e| conflux_sets.get(e)) {
                        Some(n) => format!("{lbl} · {}", crate::trf!("monitor.circuits.conflux_set", n = n)),
                        None => lbl,
                    };
                    let lbl_raw = if c.purpose.is_empty() { "GENERAL".to_string() } else { c.purpose.clone() };

                    let card_id = Id::new(("circ_expander", &c.id));
                    let (was_left, was_right) = ui
                        .ctx()
                        .data(|d| d.get_temp::<(bool, bool)>(card_id).unwrap_or((false, false)));
                    let left_t = crate::motion::animate_bool_ease_in_out(ui.ctx(), card_id.with("lh"), was_left);
                    let right_t = crate::motion::animate_bool_ease_in_out(ui.ctx(), card_id.with("rh"), was_right);
                    let card_border = if is_sel || is_peer || is_exp || was_left || was_right {
                        palette.accent
                    } else {
                        palette.border_subtle
                    };

                    egui::Frame::NONE
                        .fill(palette.bg_card)
                        .stroke(Stroke::new(1.0_f32, card_border))
                        .corner_radius(egui::CornerRadius::same(8))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            let bg_slot = ui.painter().add(egui::Shape::Noop);
                            let tag_hovered = std::cell::Cell::new(false);
                            // Where the purpose text is: hovering it explains the purpose.
                            let purpose_rect: std::cell::Cell<Option<egui::Rect>> = std::cell::Cell::new(None);
                            let header_inner = egui::Frame::NONE
                                .fill(Color32::TRANSPARENT)
                                .inner_margin(egui::Margin::symmetric(10, 8))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = 4.0;
                                        col_cell(ui, w_id, 20.0, &|ui| {
                                            ui.label(RichText::new(&c.id).strong());
                                        });
                                        col_cell(ui, w_tags, 20.0, &|ui| {
                                            tag_hovered.set(draw_circuit_tags(ui, palette, c));
                                        });
                                        col_cell(ui, w_cc, 20.0, &|ui| {
                                            if !exit_cc.is_empty() {
                                                draw_country_flag(ui, exit_cc);
                                                ui.add(egui::Label::new(country_name(exit_cc)).truncate());
                                            } else {
                                                ui.label("--");
                                            }
                                        });
                                        col_cell(ui, w_st, 20.0, &|ui| {
                                            purpose_rect.set(Some(ui.add(egui::Label::new(&lbl).truncate()).rect));
                                        });
                                        col_cell_center(ui, w_dl, 20.0, &|ui| {
                                            ui.label(format_bytes(c.bytes_read));
                                        });
                                        col_cell_center(ui, w_ul, 20.0, &|ui| {
                                            ui.label(format_bytes(c.bytes_written));
                                        });
                                        col_cell_center(ui, w_sc, 20.0, &|ui| {
                                            ui.label(scount.to_string());
                                        });
                                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                            let (chev_rect, _) = ui.allocate_exact_size(egui::vec2(20.0, 20.0), egui::Sense::hover());
                                            let exp_t = crate::motion::spring_bool(
                                                ui.ctx(),
                                                card_id.with("chev_exp"),
                                                is_exp,
                                            );
                                            crate::motion::paint_morph_chevron(
                                                ui.painter(),
                                                chev_rect.center(),
                                                4.0,
                                                2.0,
                                                exp_t,
                                                if was_right || is_exp { palette.text_primary } else { palette.text_secondary },
                                            );
                                        });
                                    });
                                });
                            let header_rect = header_inner.response.rect;
                            let cx = header_rect.center().x;
                            let left_rect = egui::Rect::from_min_max(
                                header_rect.min,
                                egui::pos2(cx, header_rect.bottom()),
                            );
                            let right_rect = egui::Rect::from_min_max(
                                egui::pos2(cx, header_rect.top()),
                                header_rect.max,
                            );
                            let left_alpha = if is_sel { 26.0 + 28.0 * left_t } else { 42.0 * left_t };
                            let left_col = crate::theme_win11::rgba(
                                palette.accent.r(),
                                palette.accent.g(),
                                palette.accent.b(),
                                left_alpha as u8,
                            );
                            let right_alpha = if is_exp { 18.0 + 34.0 * right_t } else { 6.0 + 42.0 * right_t };
                            let right_col = crate::theme_win11::rgba(
                                110,
                                180,
                                255,
                                right_alpha as u8,
                            );
                            let sw_r = if is_exp { 0 } else { 8 };
                            let se_r = if is_exp { 0 } else { 8 };
                            ui.painter().set(
                                bg_slot,
                                egui::Shape::Vec(vec![
                                    egui::Shape::rect_filled(
                                        left_rect,
                                        egui::CornerRadius { nw: 8, ne: 0, sw: sw_r, se: 0 },
                                        left_col,
                                    ),
                                    egui::Shape::rect_filled(
                                        right_rect,
                                        egui::CornerRadius { nw: 0, ne: 8, sw: 0, se: se_r },
                                        right_col,
                                    ),
                                    egui::Shape::line_segment(
                                        [
                                            egui::pos2(cx, header_rect.top() + 5.0),
                                            egui::pos2(cx, header_rect.bottom() - 5.0),
                                        ],
                                        Stroke::new(1.0_f32, palette.border_subtle),
                                    ),
                                ]),
                            );

                            let pointer_pos = ui.ctx().pointer_hover_pos();
                            let hover_in = pointer_pos.filter(|pos| header_rect.contains(*pos));
                            let hover_right = hover_in.is_some_and(|pos| pos.x >= cx);
                            let mut header_resp = header_inner
                                .response
                                .interact(egui::Sense::click())
                                .on_hover_cursor(egui::CursorIcon::PointingHand);
                            let over_purpose =
                                hover_in.zip(purpose_rect.get()).is_some_and(|(pos, r)| r.contains(pos));
                            if over_purpose {
                                header_resp = header_resp.outer_tip(circuit_purpose_tip(&lbl_raw));
                            } else if !tag_hovered.get() {
                                header_resp = header_resp.outer_tip(if hover_right {
                                    if is_exp {
                                        crate::i18n::tr("monitor.circuits.click_right_half_collapse_hops")
                                    } else {
                                        crate::i18n::tr("monitor.circuits.click_right_half_expand_hops")
                                    }
                                } else if is_sel && *p.manual_selection {
                                    crate::i18n::tr("monitor.circuits.click_left_half_unpin_circuit")
                                } else {
                                    crate::i18n::tr("monitor.circuits.click_left_half_pin_circuit")
                                });
                            }
                            let h_left = header_resp.hovered() && hover_in.is_some_and(|pos| pos.x < cx);
                            let h_right = header_resp.hovered() && hover_right;
                            ui.ctx().data_mut(|d| d.insert_temp(card_id, (h_left, h_right)));
                            if header_resp.clicked() {
                                let clicked_right = header_resp
                                    .interact_pointer_pos()
                                    .is_some_and(|pos| pos.x >= cx);
                                if clicked_right {
                                    // Accordion: opening one circuit closes the others.
                                    if is_exp {
                                        expanded_set.remove(&c.id);
                                    } else {
                                        expanded_set.clear();
                                        expanded_set.insert(c.id.clone());
                                    }
                                } else if is_sel && *p.manual_selection {
                                    *p.manual_selection = false;
                                    *p.selected_circuit_id = None;
                                } else {
                                    *p.selected_circuit_id = Some(c.id.clone());
                                    *p.manual_selection = true;
                                }
                            }
                            header_resp.context_menu(|ui| {
                                *p.selected_circuit_id = Some(c.id.clone());
                                *p.manual_selection = true;
                                // Actions on this circuit only (views, sorting and display
                                // settings are in the toolbar).
                                if ui.button(crate::i18n::tr("monitor.circuits.close_this")).clicked() {
                                    *p.close_circuit_id = Some(c.id.clone());
                                    ui.close_menu();
                                }
                            });

                            if is_exp {
                                let div_rect = ui.available_rect_before_wrap();
                                ui.painter().line_segment(
                                    [egui::pos2(div_rect.left(), div_rect.top()), egui::pos2(div_rect.right(), div_rect.top())],
                                    Stroke::new(1.0_f32, palette.border_subtle),
                                );
                                egui::Frame::NONE
                                    .fill(palette.bg_window)
                                    .corner_radius(egui::CornerRadius { nw: 0, ne: 0, sw: 8, se: 8 })
                                    .inner_margin(egui::Margin::symmetric(12, 10))
                                    .show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        let hop_label = if c.hops.len() == 3 {
                                            crate::trf!("monitor.circuits.guard_middle_exit", a0 = p.t.col_hops)
                                        } else {
                                            format!("{} ({})", p.t.col_hops, c.hops.len())
                                        };
                                        ui.label(
                                            RichText::new(hop_label)
                                                .strong()
                                                .size(12.5),
                                        );
                                        ui.add_space(6.0);
                                        let h_avail = ui.available_width().max(300.0);
                                        let hs = ((h_avail - 24.0) / 683.0).clamp(0.55, 1.0);
                                        let hw_cc = 112.0 * hs;
                                        let hw_nick = 130.0 * hs;
                                        let hw_ep = 148.0 * hs;
                                        let hw_bw = 82.0 * hs;
                                        let hw_ping = 58.0 * hs;
                                        ui.horizontal(|ui| {
                                            ui.add_space(6.0);
                                            col_cell(ui, hw_cc, 18.0, &|ui| { ui.strong(crate::i18n::tr("monitor.circuits.country")); });
                                            col_cell(ui, hw_nick, 18.0, &|ui| { ui.strong(crate::i18n::tr("monitor.circuits.nickname")); });
                                            col_cell(ui, hw_ep, 18.0, &|ui| { ui.strong(crate::i18n::tr("monitor.circuits.ip_address_port")); });
                                            col_cell(ui, hw_bw, 18.0, &|ui| { ui.strong(crate::i18n::tr("monitor.circuits.weight")); });
                                            col_cell(ui, hw_ping, 18.0, &|ui| { ui.strong("Ping"); });
                                            col_cell(ui, 100.0 * hs, 18.0, &|ui| { ui.strong(crate::i18n::tr("monitor.circuits.flags_2")); });
                                        });
                                        ui.add_space(2.0);

                                        for (h_idx, hop) in c.hops.iter().enumerate() {
                                            let r_opt = find_router(p.routers, &hop.fingerprint, &hop.nickname);
                                            let hop_fp_clean = hop.fingerprint.trim_start_matches('$');
                                            let parsed_bridge = if h_idx == 0 && r_opt.is_none() {
                                                let parsed_list: Vec<_> = p
                                                    .configured_bridges
                                                    .iter()
                                                    .filter_map(|line| tcp_core::parsers::parse_bridge_line(line))
                                                    .collect();
                                                parsed_list
                                                    .iter()
                                                    .find(|b| {
                                                        b.fingerprint.as_deref().is_some_and(|bfp| {
                                                            bfp.trim_start_matches('$')
                                                                .eq_ignore_ascii_case(hop_fp_clean)
                                                        })
                                                    })
                                                    .cloned()
                                                    .or_else(|| (parsed_list.len() == 1).then(|| parsed_list[0].clone()))
                                            } else {
                                                None
                                            };
                                            let is_unmatched_bridge_hop = h_idx == 0
                                                && r_opt.is_none()
                                                && parsed_bridge.is_none()
                                                && !p.configured_bridges.is_empty();
                                            let cc = r_opt.map(|r| r.country_code.as_str()).unwrap_or("");
                                            let ep_v6 = r_opt
                                                .filter(|_| *p.show_port_with_ip)
                                                .and_then(|r| r.ipv6.map(|ip| format!("[{ip}]:{}", r.or_port_v6)));
                                            let ep = r_opt
                                                .and_then(|r| {
                                                    r.ipv4.map(|ip| {
                                                        if *p.show_port_with_ip {
                                                            format!("{ip}:{}", r.or_port_v4)
                                                        } else {
                                                            ip.to_string()
                                                        }
                                                    })
                                                })
                                                .or_else(|| {
                                                    parsed_bridge.as_ref().map(|br| {
                                                        if *p.show_port_with_ip {
                                                            br.endpoint.clone()
                                                        } else if let Some((host, _)) = br.endpoint.rsplit_once(':') {
                                                            if !host.contains(':') || host.starts_with('[') {
                                                                host.to_string()
                                                            } else {
                                                                br.endpoint.clone()
                                                            }
                                                        } else {
                                                            br.endpoint.clone()
                                                        }
                                                    })
                                                })
                                                .unwrap_or_else(|| "-".into());
                                            let name = if hop.nickname.is_empty() {
                                                hop.fingerprint.chars().take(12).collect::<String>()
                                            } else {
                                                hop.nickname.clone()
                                            };
                                            let bw = r_opt
                                                .map(|r| format!("{:.1} MB/s", r.bandwidth_kb as f64 / 1024.0))
                                                .unwrap_or_else(|| "-".into());
                                            // Measured for the entry (first hop) only.
                                            let ping = if h_idx == 0 {
                                                r_opt
                                                    .and_then(|r| r.ping_ms.map(|ms| format!("{ms} ms")))
                                                    .unwrap_or_else(|| "∞".into())
                                            } else {
                                                "—".to_string()
                                            };

                                            let hop_id = Id::new(("circ_hop_row", &c.id, h_idx));
                                            let hop_hovered = ui.ctx().data(|d| d.get_temp::<bool>(hop_id).unwrap_or(false));
                                            let hop_bg = if hop_hovered {
                                                palette.bg_control_hover
                                            } else {
                                                Color32::TRANSPARENT
                                            };
                                            let mut badge_hovered = false;
                                            let mut cc_cell_rect = egui::Rect::NOTHING;
                                            let hop_inner = ui.scope_builder(
                                                egui::UiBuilder::new().sense(egui::Sense::click()),
                                                |ui| {
                                                    ui.style_mut().interaction.selectable_labels = false;
                                                    egui::Frame::NONE
                                                        .fill(hop_bg)
                                                        .corner_radius(egui::CornerRadius::same(4))
                                                        .inner_margin(egui::Margin::symmetric(6, 4))
                                                        .show(ui, |ui| {
                                                            ui.set_width(ui.available_width());
                                                            ui.horizontal(|ui| {
                                                                let cc_res = ui.allocate_ui_with_layout(
                                                                    egui::vec2(hw_cc, 20.0),
                                                                    egui::Layout::left_to_right(egui::Align::Center),
                                                                    |ui| {
                                                                        ui.set_min_width(hw_cc);
                                                                        if !cc.is_empty() {
                                                                            draw_country_flag(ui, cc);
                                                                            ui.add(egui::Label::new(country_name(cc)).truncate());
                                                                        } else if let Some(ref br) = parsed_bridge {
                                                                            let b_lbl = if br.transport.is_empty() || br.transport == "vanilla" {
                                                                                crate::i18n::tr("monitor.status.bridge").to_string()
                                                                            } else {
                                                                                crate::trf!("monitor.circuits.bridge", a0 = br.transport)
                                                                            };
                                                                            ui.label(RichText::new(b_lbl).color(palette.accent));
                                                                        } else if is_unmatched_bridge_hop {
                                                                            ui.label(RichText::new(crate::i18n::tr("monitor.status.bridge")).color(palette.accent));
                                                                        } else {
                                                                            ui.label("--");
                                                                        }
                                                                    },
                                                                );
                                                                cc_cell_rect = cc_res.response.rect;
                                                                col_cell(ui, hw_nick, 20.0, &|ui| {
                                                                    ui.add(egui::Label::new(&name).truncate());
                                                                });
                                                                col_cell(ui, hw_ep, 20.0, &|ui| {
                                                                    let r = ui.add(egui::Label::new(&ep).truncate());
                                                                    if let Some(v6) = ep_v6.as_deref() {
                                                                        r.on_hover_text(v6);
                                                                    }
                                                                });
                                                                col_cell(ui, hw_bw, 20.0, &|ui| {
                                                                    ui.label(&bw);
                                                                });
                                                                col_cell(ui, hw_ping, 20.0, &|ui| {
                                                                    if h_idx == 0 {
                                                                        ui.label(&ping);
                                                                    } else {
                                                                        ui.label(&ping).on_hover_text(crate::i18n::tr("monitor.relays.ping_entry_only"));
                                                                    }
                                                                });
                                                                if let Some(r) = r_opt {
                                                                    badge_hovered = draw_router_flag_badges(
                                                                        ui,
                                                                        palette,
                                                                        r.flags,
                                                                        r.ipv6.is_some(),
                                                                        r.is_bridge,
                                                                        r.port_alive == Some(true),
                                                                    );
                                                                } else if parsed_bridge.is_some() || is_unmatched_bridge_hop {
                                                                    badge_hovered = draw_router_flag_badges(
                                                                        ui,
                                                                        palette,
                                                                        RouterFlags(0),
                                                                        false,
                                                                        true,
                                                                        false,
                                                                    );
                                                                } else {
                                                                    ui.label("-");
                                                                }
                                                            });
                                                        });
                                                },
                                            );
                                            let mut hop_resp = hop_inner
                                                .response
                                                .on_hover_cursor(egui::CursorIcon::ContextMenu);
                                            if !badge_hovered {
                                                // The Relays page (and its jump) exists only in advanced mode.
                                                hop_resp = hop_resp.outer_tip(if crate::widgets::node_advanced(ui.ctx()) {
                                                    crate::i18n::tr("monitor.circuits.click_load_onionoo_info_above_double")
                                                } else {
                                                    crate::i18n::tr("monitor.circuits.click_load_onionoo_info_basic")
                                                });
                                            }
                                            if hop_resp.clicked() {
                                                if let Some(r) = r_opt {
                                                    *p.inspected_relay = Some(r.fingerprint.clone());
                                                } else if !hop.fingerprint.is_empty() {
                                                    *p.inspected_relay = Some(hop.fingerprint.clone());
                                                }
                                            }
                                            if hop_resp.double_clicked() {
                                                let dbl_pos = ui.ctx().input(|i| i.pointer.interact_pos());
                                                if !cc.is_empty()
                                                    && dbl_pos.is_some_and(|pos| cc_cell_rect.contains(pos))
                                                {
                                                    *p.on_jump_to_country = Some(cc.to_ascii_lowercase());
                                                } else if !crate::widgets::node_advanced(ui.ctx()) {
                                                    // The Relays page exists only in advanced mode.
                                                } else if let Some(r) = r_opt {
                                                    *p.on_jump_to_relay = Some(r.fingerprint.clone());
                                                } else if !hop.fingerprint.is_empty() {
                                                    *p.on_jump_to_relay = Some(hop.fingerprint.clone());
                                                } else if let Some(ip_only) = ep.split(':').next() {
                                                    if ip_only != "-" {
                                                        *p.on_jump_to_relay = Some(ip_only.to_string());
                                                    }
                                                }
                                            }
                                            ui.ctx().data_mut(|d| {
                                                d.insert_temp(hop_id, hop_resp.hovered() || badge_hovered)
                                            });
                                            hop_resp.context_menu(|ui| {
                                                if let Some(r) = r_opt {
                                                    render_change_node_list_submenu(
                                                        ui,
                                                        r,
                                                        p.lists,
                                                        p.lists_mode_active,
                                                        p.guard_assign_allowed,
                                                        p.on_lists_changed,
                                                    );
                                                    ui.separator();
                                                    render_relay_ops_submenu(
                                                        ui,
                                                        &[r],
                                                        p.on_scan_fps,
                                                    );
                                                } else {
                                                    if ui.button(crate::i18n::tr("monitor.circuits.copy_ip_port")).clicked() {
                                                        ui.ctx().copy_text(ep.clone());
                                                        ui.close_menu();
                                                    }
                                                    if ui.button(crate::i18n::tr("monitor.circuits.copy_fingerprint")).clicked() {
                                                        ui.ctx().copy_text(hop.fingerprint.clone());
                                                        ui.close_menu();
                                                    }
                                                }
                                            });
                                        }
                                    });
                            }
                        });
                    ui.add_space(6.0);
                    shift.end(ui);
                }
            });
        ui.ctx().data_mut(|d| d.insert_temp(collapsed_id, collapsed_groups));
        if switch_to_all {
            *p.view = CircuitView::All;
        }
    });

    ui.ctx()
        .data_mut(|d| d.insert_temp(exp_store_id, expanded_set));

    // Resize handle below the circuit list.
    let grip_resp = resize_grip(ui, palette);
    if grip_resp.dragged() {
        list_h = (list_h + grip_resp.drag_delta().y).clamp(140.0, max_circ_h);
        ui.ctx().data_mut(|d| d.insert_temp(circ_h_id, list_h));
    }
    if grip_resp.double_clicked() {
        ui.ctx().data_mut(|d| d.remove::<f32>(circ_h_id));
    }
    grip_resp.on_hover_text(crate::i18n::tr("monitor.circuits.drag_up_down_resize_circuit_list"));

    let confirm_id = Id::new("circ_hop_list_confirm");
    let pending_confirm = ui.ctx().data(|d| {
        d.get_temp::<Option<(u8, String, String, bool)>>(confirm_id)
            .flatten()
    });
    if let Some((kind, fp, node_name, is_remove)) = pending_confirm {
        let list_name = match kind {
            0 => crate::i18n::tr("monitor.circuits.entry_list"),
            1 => crate::i18n::tr("monitor.circuits.middle_list"),
            2 => crate::i18n::tr("monitor.circuits.exit_list"),
            _ => crate::i18n::tr("monitor.circuits.exclude_list"),
        };
        let verb = if is_remove {
            crate::i18n::tr("monitor.circuits.remove_from")
        } else {
            crate::i18n::tr("monitor.circuits.add")
        };
        let body = crate::trf!(
            "monitor.circuits.relay",
            node_name = node_name,
            verb = verb,
            list_name = list_name
        );
        if let Some(confirmed) = fluent_confirm_dialog(
            ui.ctx(),
            palette,
            confirm_id.with("win"),
            crate::i18n::tr("monitor.circuits.confirm_list_change"),
            &body,
            p.t.btn_confirm,
            p.t.btn_cancel,
        ) {
            if confirmed {
                match kind {
                    0 => toggle_list_fp(&mut p.lists.entry_nodes, &fp),
                    1 => toggle_list_fp(&mut p.lists.middle_nodes, &fp),
                    2 => toggle_list_fp(&mut p.lists.exit_nodes, &fp),
                    _ => toggle_list_fp(&mut p.lists.exclude_nodes, &fp),
                }
            }
            ui.ctx().data_mut(|d| {
                d.insert_temp::<Option<(u8, String, String, bool)>>(confirm_id, None)
            });
        }
    }
}

pub struct RelaysViewParams<'a> {
    pub t: &'a Texts,
    /// Scan menu and network maintenance (top of the page).
    pub measure: NodeMeasureParams<'a>,
    pub routers: &'a [RouterInfo],
    pub lists: &'a mut ListsConfig,
    pub scanner: &'a mut ScannerConfig,
    pub use_bridges: bool,
    pub safe_groups: &'a SafeRelayGroups,
    pub onionoo_cache: &'a HashMap<String, OnionooFetchState>,
    pub on_recompute_safe_groups: &'a mut bool,
    /// The user asked for the recompute: confirm it in the banner.
    pub on_recomputed_banner: &'a mut bool,
    /// Settings changed here (picks criteria): save them.
    pub on_save_settings: &'a mut bool,
    /// Replace the recommender's own list entries with the current recommendation.
    pub on_update_recommendations: &'a mut bool,
    /// False while bridges are used and direct relay scans are not allowed.
    pub scan_allowed: bool,
    pub search_query: &'a mut String,
    pub role: &'a mut RelayRoleFilter,
    pub country_filter: &'a mut String,
    pub min_bw_mb: &'a mut u32,
    pub flag_fast: &'a mut bool,
    pub flag_stable: &'a mut bool,
    pub flag_conflux: &'a mut bool,
    pub inspected_relay: &'a mut Option<String>,
    pub onionoo_state: Option<&'a OnionooFetchState>,
    pub on_retry_onionoo: &'a mut bool,
    pub enable_onionoo_api: bool,
    pub jump_target_fp: &'a mut Option<String>,
    pub jump_to_country: &'a mut Option<String>,
    pub on_scan_fps: &'a mut Option<(Vec<String>, bool, bool)>,
    pub on_lists_changed: &'a mut bool,
}

fn toggle_list_fp(list: &mut Vec<String>, fp: &str) {
    let tag = if fp.starts_with('$') {
        fp.to_string()
    } else {
        format!("${fp}")
    };
    if let Some(pos) = list.iter().position(|x| {
        x.trim_start_matches('$')
            .eq_ignore_ascii_case(fp.trim_start_matches('$'))
    }) {
        list.remove(pos);
    } else {
        list.push(tag);
    }
}

fn has_list_fp(list: &[String], fp: &str) -> bool {
    let clean = fp.trim_start_matches('$');
    list.iter()
        .any(|x| x.trim_start_matches('$').eq_ignore_ascii_case(clean))
}

/// Edit buffers of the picks criteria dialog: min weight, max ping, count, priority,
/// min version, min uptime, percent, AS weight cap.
type CriteriaDraft = (String, String, String, AutoSelectPriority, String, String, String, String);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum RelaySortCol {
    Country,
    Ip,
    Bandwidth,
    Port,
    Version,
    Ping,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RelayGroupBy {
    None,
    Country,
    IpSubnet,
    Role,
    /// By autonomous system (hosting provider), largest network share first.
    As,
}

impl RelayGroupBy {
    fn as_str(self) -> &'static str {
        match self {
            RelayGroupBy::None => "none",
            RelayGroupBy::Country => "country",
            RelayGroupBy::IpSubnet => "subnet",
            RelayGroupBy::Role => "role",
            RelayGroupBy::As => "as",
        }
    }

    fn from_str(s: &str) -> Self {
        match s {
            "country" => RelayGroupBy::Country,
            "subnet" => RelayGroupBy::IpSubnet,
            "role" => RelayGroupBy::Role,
            "as" => RelayGroupBy::As,
            _ => RelayGroupBy::None,
        }
    }
}

/// Key under which a group's opened / closed state is kept: AS groups are sorted by a
/// rank prefix ("000003_AS16276") that changes with the network, so it is left out.
fn group_toggle_key(key: &str) -> &str {
    let b = key.as_bytes();
    if b.len() > 7 && b[6] == b'_' && b[..6].iter().all(u8::is_ascii_digit) {
        &key[7..]
    } else {
        key
    }
}

/// Relays page grouping as saved in the settings: grouping, collapsed by default, and
/// the groups toggled by hand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayListUiState {
    pub group_by: String,
    pub collapsed: bool,
    pub toggled: Vec<String>,
}

pub fn relay_list_ui_state(ctx: &egui::Context) -> RelayListUiState {
    ctx.data(|d| RelayListUiState {
        group_by: d.get_temp::<RelayGroupBy>(Id::new("relay_group_by")).unwrap_or(RelayGroupBy::None).as_str().to_string(),
        collapsed: d.get_temp::<bool>(Id::new("relay_groups_default_collapsed")).unwrap_or(false),
        toggled: d
            .get_temp::<BTreeSet<String>>(Id::new("relay_group_toggled_set"))
            .unwrap_or_default()
            .into_iter()
            .collect(),
    })
}

/// Restores the saved grouping (at start).
pub fn set_relay_list_ui_state(ctx: &egui::Context, st: &RelayListUiState) {
    let by = RelayGroupBy::from_str(&st.group_by);
    let toggled: BTreeSet<String> = st.toggled.iter().take(2000).cloned().collect();
    ctx.data_mut(|d| {
        d.insert_temp(Id::new("relay_group_by"), by);
        d.insert_temp(Id::new("relay_groups_default_collapsed"), st.collapsed);
        // Marks this grouping as current, so the toggled groups are not reset.
        d.insert_temp(Id::new("relay_group_last_cfg"), (by, st.collapsed));
        d.insert_temp(Id::new("relay_group_toggled_set"), toggled);
    });
}

/// Groups the relay list by AS (after the download dialog allowed it).
pub fn set_relay_group_by_as(ctx: &egui::Context) {
    ctx.data_mut(|d| d.insert_temp(Id::new("relay_group_by"), RelayGroupBy::As));
}

pub fn render_relays(ui: &mut Ui, palette: &FluentPalette, mut p: RelaysViewParams<'_>) {
    ui.heading(RichText::new(p.t.title_relays).size(22.0).strong());
    ui.add_space(8.0);
    // Picks need the relay data: say when it is still on its way.
    match onionoo_state(ui.ctx()) {
        OnionooDataState::Ready => {}
        st => {
            fluent_card(ui, palette, |ui| {
                ui.horizontal(|ui| {
                    if st == OnionooDataState::Downloading {
                        ui.spinner();
                    }
                    let (msg, col) = if st == OnionooDataState::Downloading {
                        (crate::i18n::tr("gate.wait_picks"), palette.accent)
                    } else {
                        (crate::i18n::tr("gate.missing_picks"), palette.status_warn)
                    };
                    ui.add(egui::Label::new(RichText::new(msg).size(12.5).color(col)).wrap());
                });
            });
            ui.ctx().request_repaint_after(std::time::Duration::from_millis(500));
            ui.add_space(10.0);
        }
    }

    // Node lists are always the active selection (v21); only the entry list is
    // unavailable while bridges act as the first hop.
    let lists_mode_active = true;
    let guard_allowed = !p.use_bridges;

    // Mode switcher bar: 精選節點 vs 全部節點 + inline scan menu + (?) help bubble
    fluent_card(ui, palette, |ui| {
        let is_group = p.scanner.relay_list_group_mode;
        crate::reflow::wrapped(ui, |ui| {
            ui.spacing_mut().interact_size.y = 28.0;
            let mut sel = usize::from(!is_group);
            let labels = [
                crate::i18n::tr("monitor.relays.recommended"),
                crate::i18n::tr("monitor.relays.all_relays"),
            ];
            if crate::widgets::fluent_segmented(ui, palette, Id::new("relays_mode_seg"), &mut sel, &labels) {
                if sel == 0 {
                    p.scanner.relay_list_group_mode = true;
                    *p.on_recompute_safe_groups = true;
                } else {
                    p.scanner.relay_list_group_mode = false;
                }
                // Only the view changed: save it quietly (no "node lists updated" banner).
                *p.on_save_settings = true;
            }
            ui.add_space(8.0);
            crate::widgets::row_group(ui, Id::new("relay_scan_grp"), |ui| {
                render_scan_menu_controls(ui, palette, &mut p.measure);
                let scan_tip = crate::i18n::tr("monitor.relays.scanning_connects_directly_relays_orports_measure");
                let (mark, mark_resp) = ui.allocate_exact_size(egui::vec2(18.0, 28.0), egui::Sense::click());
                crate::widgets::paint_help_mark(ui.painter(), mark.center(), mark_resp.hovered());
                crate::widgets::pinned_hint(ui.ctx(), Id::new("relay_scan_help"), mark, scan_tip);
                mark_resp.outer_tip(scan_tip);
            });
        });
        // The explanation always starts on its own line under the switch.
        ui.add_space(4.0);
        let (mode_hint, hint_col) = if is_group {
            (crate::i18n::tr("monitor.relays.only_relays_pass_recommendation_thresholds_spread"), palette.status_warn)
        } else {
            (crate::i18n::tr("monitor.relays.all_consensus_relays_filter_scan_add"), palette.text_secondary)
        };
        ui.add(egui::Label::new(RichText::new(mode_hint).size(12.0).color(hint_col)).wrap());
        ui.add_space(6.0);
        fluent_card_divider(ui, palette);
        ui.add_space(4.0);
        // The picks criteria (same settings as on the strategy page), folded by default.
        if is_group {
            let lists = p.lists.clone();
            let mut changed = false;
            crate::widgets::fluent_setting_expander_row(
                ui,
                palette,
                Id::new("relays_criteria_expander"),
                crate::i18n::tr("monitor.relays.criteria_settings"),
                None,
                |ui| {
                    changed = render_recommend_criteria(ui, palette, p.t, p.scanner, &lists, true);
                },
            );
            if changed {
                *p.on_recompute_safe_groups = true;
                *p.on_save_settings = true;
            }
            ui.add_space(4.0);
            fluent_card_divider(ui, palette);
            ui.add_space(4.0);
        }
        let desc = |on: bool, list: &[String], owned: usize| -> String {
            if !on {
                crate::i18n::tr("monitor.status.off_2").to_string()
            } else if list.is_empty() {
                crate::i18n::tr("monitor.relays.tor_picks").to_string()
            } else if owned > 0 {
                crate::trf!(
                    "monitor.relays.entries_recommended",
                    a0 = list.len(),
                    a1 = owned
                )
            } else {
                crate::trf!("monitor.relays.entries", a0 = list.len())
            }
        };
        let entry = if p.use_bridges {
            crate::i18n::tr("monitor.status.bridge").to_string()
        } else {
            desc(
                p.lists.use_entry_nodes,
                &p.lists.entry_nodes,
                p.lists.recommend.entry.len(),
            )
        };
        crate::reflow::wrapped(ui, |ui| {
            ui.label(
                RichText::new(crate::i18n::tr("monitor.relays.active_node_lists"))
                    .strong()
                    .size(13.5),
            );
            ui.label(
                RichText::new(crate::trf!(
                    "monitor.relays.entry_middle_exit_exclude",
                    entry = entry,
                    a0 = desc(
                        p.lists.use_middle_nodes,
                        &p.lists.middle_nodes,
                        p.lists.recommend.middle.len()
                    ),
                    a1 = desc(
                        p.lists.use_exit_nodes,
                        &p.lists.exit_nodes,
                        p.lists.recommend.exit.len()
                    ),
                    a2 = desc(p.lists.use_exclude_nodes, &p.lists.exclude_nodes, 0)
                ))
                .size(13.0)
                .color(palette.text_secondary),
            );
        });
        ui.label(
            RichText::new(crate::i18n::tr(
                "monitor.relays.edit_lists_lists_add_countries_country",
            ))
            .size(12.0)
            .color(palette.text_secondary),
        );
        if !p.scan_allowed {
            ui.label(
                RichText::new(crate::i18n::tr(
                    "monitor.relays.bridges_enabled_pinging_probing_public_relays",
                ))
                .size(12.0)
                .color(palette.status_warn),
            );
        }
        if p.scanner.relay_list_group_mode {
            ui.add_space(6.0);
            fluent_card_divider(ui, palette);
            ui.add_space(6.0);
            let st = &p.safe_groups.stats;
            ui.label(
                RichText::new(crate::trf!(
                    "monitor.relays.consensus_relays_not_recommended_unsuitable_offline",
                    a0 = st.total_routers,
                    a1 = st.excluded_bad_flags,
                    a2 = st.excluded_low_bw,
                    a3 = st.excluded_high_ping,
                    a4 = st.excluded_low_version,
                    a5 = st.excluded_low_uptime,
                    a9 = st.excluded_high_as,
                    a6 = st.excluded_country,
                    a7 = st.excluded_duplicate_diversity,
                    a8 = st.onionoo_enriched_count
                ))
                .size(12.0)
                .color(palette.text_secondary),
            );
            ui.label(
                RichText::new(crate::i18n::tr(
                    "monitor.relays.recommendations_recomputed_automatically_when_consensus_scan",
                ))
                .size(12.0)
                .color(palette.text_secondary),
            );
            ui.add_space(4.0);
            crate::reflow::wrapped(ui, |ui| {
                // Two separate actions: recompute the picks (lists untouched), and
                // write the current picks into the node lists.
                if fluent_button(
                    ui,
                    palette,
                    Id::new("sg_recompute_btn"),
                    crate::i18n::tr("monitor.relays.recompute_now"),
                    120.0,
                )
                .on_hover_text(crate::i18n::tr("monitor.relays.recompute_now_tip"))
                .clicked()
                {
                    *p.on_recompute_safe_groups = true;
                    *p.on_recomputed_banner = true;
                }
                ui.add_space(6.0);
                if fluent_button(
                    ui,
                    palette,
                    Id::new("sg_apply_all_btn"),
                    p.t.btn_run_auto_select,
                    140.0,
                )
                .on_hover_text(crate::i18n::tr(
                    "monitor.relays.write_current_recommendations_into_entry_middle",
                ))
                .clicked()
                {
                    *p.on_update_recommendations = true;
                }
            });
        }
    });
    ui.add_space(8.0);

    // Onionoo details for the clicked relay, right above the relay lists. Once the
    // page scrolls past it, it stays pinned at the top of the page and the lists slide
    // underneath, so the details stay visible next to any row.
    if p.enable_onionoo_api {
        let pin_id = Id::new("relays_inspector_pin");
        let pinned_h = ui
            .ctx()
            .data(|d| d.get_temp::<(f32, bool)>(pin_id))
            .map_or(0.0, |v| v.0);
        let clip = ui.clip_rect();
        let slot_top = ui.cursor().top();
        let pin_now = p.inspected_relay.is_some() && pinned_h > 0.0 && slot_top < clip.top();
        if pin_now {
            // Keep the card's place in the page, draw the card itself on top.
            let (slot, _) = ui.allocate_exact_size(
                egui::vec2(ui.available_width(), pinned_h),
                egui::Sense::hover(),
            );
            let area = egui::Area::new(Id::new("relays_inspector_area"))
                .order(egui::Order::Middle)
                .fixed_pos(egui::pos2(slot.left(), clip.top()))
                .show(ui.ctx(), |ui| {
                    ui.set_width(slot.width());
                    ui.set_max_width(slot.width());
                    render_inspected_relay_card(
                        ui,
                        palette,
                        p.routers,
                        p.inspected_relay,
                        p.onionoo_state,
                        p.on_retry_onionoo,
                        p.enable_onionoo_api,
                        "relays",
                    );
                });
            let r = area.response.rect;
            ui.ctx()
                .layer_painter(area.response.layer_id)
                .add(egui::Shape::rect_filled(
                    egui::Rect::from_min_max(
                        egui::pos2(r.left(), r.bottom()),
                        egui::pos2(r.right(), r.bottom() + 6.0),
                    ),
                    0.0,
                    egui::Color32::from_black_alpha(40),
                ));
            ui.ctx()
                .data_mut(|d| d.insert_temp(pin_id, (r.height(), true)));
        } else {
            let r = ui
                .scope(|ui| {
                    render_inspected_relay_card(
                        ui,
                        palette,
                        p.routers,
                        p.inspected_relay,
                        p.onionoo_state,
                        p.on_retry_onionoo,
                        p.enable_onionoo_api,
                        "relays",
                    );
                })
                .response
                .rect;
            ui.ctx()
                .data_mut(|d| d.insert_temp(pin_id, (r.height(), false)));
        }
        ui.add_space(8.0);
    }

    // Recommended or all relays: the new view slides in from the side of the choice.
    let mode_slide = crate::list_anim::SwitchSlide::begin(ui, Id::new("relays_mode_slide"), i32::from(!p.scanner.relay_list_group_mode));
    if p.scanner.relay_list_group_mode {
        ui.add_space(8.0);
        let router_by_fp: HashMap<String, &RouterInfo> = p
            .routers
            .iter()
            .map(|r| {
                let key = fingerprint_to_hex40(&r.fingerprint)
                    .unwrap_or_else(|| r.fingerprint.trim_start_matches('$').to_ascii_uppercase());
                (key, r)
            })
            .collect();

        let role_groups: [(&str, &str, &[String], &[String]); 3] = [
            (
                crate::i18n::tr("monitor.relays.recommended_entry_guard"),
                crate::i18n::tr("monitor.relays.long_term_stable_fast_stable_low"),
                &p.safe_groups.guard_fps,
                &p.lists.entry_nodes,
            ),
            (
                crate::i18n::tr("monitor.relays.recommended_middle"),
                crate::i18n::tr("monitor.relays.spread_across_as_family_16_subnets"),
                &p.safe_groups.middle_fps,
                &p.lists.middle_nodes,
            ),
            (
                crate::i18n::tr("monitor.relays.recommended_exit"),
                crate::i18n::tr("monitor.relays.no_badexit_different_country_data_center"),
                &p.safe_groups.exit_fps,
                &p.lists.exit_nodes,
            ),
        ];

        // The title bar search also narrows the recommended tables.
        let reco_q = p.search_query.trim().to_lowercase();
        for (role_idx, (title, subtitle, fps, target_list)) in role_groups.into_iter().enumerate() {
            let fps_found: Vec<String>;
            let fps: &[String] = if reco_q.is_empty() {
                fps
            } else {
                fps_found = fps
                    .iter()
                    .filter(|f| {
                        let clean = f.trim_start_matches('$');
                        let hex = fingerprint_to_hex40(clean).unwrap_or_else(|| clean.to_ascii_uppercase());
                        let mut hay = hex.to_lowercase();
                        if let Some(r) = router_by_fp.get(&hex) {
                            hay.push_str(&format!(
                                " {} {} {} {} {} {}",
                                r.nickname,
                                r.version,
                                r.ipv4.map(|ip| ip.to_string()).unwrap_or_default(),
                                r.ipv6.map(|ip| ip.to_string()).unwrap_or_default(),
                                r.country_code,
                                country_name(&r.country_code)
                            ).to_lowercase());
                        }
                        if let Some(OnionooFetchState::Loaded(i)) = p.onionoo_cache.get(&hex) {
                            if let Some(a) = &i.as_number {
                                hay.push(' ');
                                hay.push_str(&a.to_lowercase());
                            }
                        }
                        reco_q.split_whitespace().all(|w| hay.contains(w))
                    })
                    .cloned()
                    .collect();
                &fps_found
            };
            let in_list = fps
                .iter()
                .filter(|f| {
                    let k = f.trim_start_matches('$');
                    target_list
                        .iter()
                        .any(|e| e.trim().trim_start_matches('$').eq_ignore_ascii_case(k))
                })
                .count();
            let bridged = role_idx == 0 && p.use_bridges;
            fluent_card(ui, palette, |ui| {
                crate::widgets::text_and_controls(
                    ui,
                    Id::new(("reco_role_row", role_idx)),
                    |ui| {
                        crate::reflow::wrapped(ui, |ui| {
                            ui.label(
                                RichText::new(crate::trf!(
                                    "monitor.relays.relays",
                                    title = title,
                                    a0 = fps.len()
                                ))
                                .strong()
                                .size(14.5)
                                .color(palette.text_primary),
                            );
                            ui.label(
                                RichText::new(subtitle)
                                    .size(12.0)
                                    .color(palette.text_secondary),
                            );
                        });
                    },
                    |ui| {
                        let (txt, col) = if bridged {
                            (
                                crate::i18n::tr("monitor.relays.bridges_use_not_filled_into_entry")
                                    .to_string(),
                                palette.text_secondary,
                            )
                        } else {
                            (
                                crate::trf!(
                                    "monitor.relays.already_list",
                                    in_list = in_list,
                                    a0 = fps.len()
                                ),
                                palette.text_secondary,
                            )
                        };
                        ui.add(egui::Label::new(RichText::new(txt).size(12.0).color(col)).extend());
                    },
                );
                ui.add_space(4.0);
                fluent_card_divider(ui, palette);
                ui.add_space(4.0);

                if fps.is_empty() {
                    ui.label(
                        RichText::new(crate::i18n::tr(
                            "monitor.relays.no_relays_meet_safety_thresholds_diversity",
                        ))
                        .size(12.5)
                        .color(palette.text_secondary),
                    );
                } else {
                    // Same layout as the relay list: aligned columns with draggable
                    // separators, hover highlight, and the inspected relay kept selected.
                    let tc = palette.text_secondary;
                    let small = |t: String| RichText::new(t).size(12.0).color(tc);
                    let as_cell_rk = ui
                        .ctx()
                        .data(|d| d.get_temp::<std::sync::Arc<tcp_core::ranking::RelayRanking>>(Id::new(RANKING_DATA_ID)))
                        .unwrap_or_default();
                    let selected_fp = p.inspected_relay.clone();
                    let mut clicked: Option<String> = None;
                    // Header sort (click again to reverse); "#" keeps the picking order.
                    let sort_id = Id::new(("sg_role_sort", role_idx));
                    let sort: Option<(u8, bool)> = ui.ctx().data(|d| d.get_temp::<Option<(u8, bool)>>(sort_id)).flatten();
                    let uptime_of = |i: Option<&Box<OnionooRelayIntel>>| -> f32 {
                        i.filter(|i| !i.uptime_1_month.is_empty())
                            .map_or(-1.0, |i| i.uptime_1_month.iter().sum::<f32>() / i.uptime_1_month.len() as f32)
                    };
                    let mut order: Vec<usize> = (0..fps.len()).collect();
                    if let Some((col, asc)) = sort {
                        let info = |k: usize| {
                            let clean = fps[k].trim_start_matches('$');
                            let hex = fingerprint_to_hex40(clean).unwrap_or_else(|| clean.to_ascii_uppercase());
                            let r = router_by_fp.get(&hex).copied();
                            let i = match p.onionoo_cache.get(&hex) {
                                Some(OnionooFetchState::Loaded(i)) => Some(i),
                                _ => None,
                            };
                            (r, i)
                        };
                        order.sort_by(|&a, &b| {
                            let (ra, ia) = info(a);
                            let (rb, ib) = info(b);
                            let share = |i: Option<&Box<OnionooRelayIntel>>| {
                                i.and_then(|i| i.as_number.as_deref())
                                    .and_then(|a| as_cell_rk.as_rank(a))
                                    .map_or(-1.0, |(_, r)| r.weight)
                            };
                            let o = match col {
                                1 => ra.map(|r| country_name(&r.country_code)).cmp(&rb.map(|r| country_name(&r.country_code))),
                                2 => ra.map(|r| r.nickname.to_ascii_lowercase()).cmp(&rb.map(|r| r.nickname.to_ascii_lowercase())),
                                3 => ra.and_then(|r| r.ipv4).cmp(&rb.and_then(|r| r.ipv4)),
                                4 => ra.map(|r| r.bandwidth_kb).cmp(&rb.map(|r| r.bandwidth_kb)),
                                5 => ra.map(|r| r.version.clone()).cmp(&rb.map(|r| r.version.clone())),
                                6 => ra.and_then(|r| r.ping_ms).unwrap_or(u32::MAX).cmp(&rb.and_then(|r| r.ping_ms).unwrap_or(u32::MAX)),
                                7 => ia.and_then(|i| i.as_number.clone()).cmp(&ib.and_then(|i| i.as_number.clone())),
                                8 => share(ia).total_cmp(&share(ib)),
                                9 => uptime_of(ia).total_cmp(&uptime_of(ib)),
                                _ => a.cmp(&b),
                            };
                            if asc { o } else { o.reverse() }
                        });
                    }
                    // Ping is measured for entries only: the middle and exit tables have no
                    // Ping column.
                    let show_ping = role_idx == 0;
                    let cols: [(&str, &str); 10] = [
                        ("monitor.reco.col_no", "monitor.reco.tip_no"),
                        ("monitor.reco.col_country", "monitor.reco.tip_country"),
                        ("monitor.reco.col_nickname", "monitor.reco.tip_nickname"),
                        ("monitor.reco.col_ip", "monitor.reco.tip_ip"),
                        ("monitor.reco.col_weight", "monitor.reco.tip_weight"),
                        ("monitor.reco.col_version", "monitor.reco.tip_version"),
                        ("monitor.reco.col_ping", "monitor.reco.tip_ping"),
                        ("monitor.reco.col_as", "monitor.reco.tip_as"),
                        ("monitor.reco.col_as_share", "monitor.reco.tip_as_share"),
                        ("monitor.reco.col_uptime", "monitor.reco.tip_uptime"),
                    ];
                    let avail_w = ui.available_width().max(240.0);
                    egui::ScrollArea::horizontal()
                        .id_salt(("sg_role_hscroll", role_idx))
                        .max_width(avail_w)
                        .auto_shrink([false, true])
                        .show(ui, |ui| {
                    let table_w = avail_w.max(980.0);
                    ui.set_min_width(table_w);
                    ui.set_max_width(table_w);
                    let fixed_sum = if show_ping { 814.0 } else { 746.0 };
                    let n_prev = if show_ping { 9 } else { 8 };
                    let rem_w = (table_w - fixed_sum - (n_prev as f32) * ui.spacing().item_spacing.x - 18.0)
                        .max(64.0);
                    let mut table = TableBuilder::new(ui)
                        .id_salt(("sg_role_table_v2", role_idx))
                        .striped(false)
                        .resizable(true)
                        .sense(egui::Sense::click())
                        .auto_shrink([false, true])
                        .max_scroll_height(360.0)
                        .cell_layout(egui::Layout::left_to_right(egui::Align::Center));
                    for (ci, c) in [
                        Column::initial(44.0).at_least(30.0),
                        Column::initial(96.0).at_least(60.0),
                        Column::initial(140.0).at_least(70.0),
                        Column::initial(122.0).at_least(80.0),
                        Column::initial(84.0).at_least(56.0),
                        Column::initial(100.0).at_least(70.0),
                        Column::initial(68.0).at_least(48.0),
                        Column::initial(84.0).at_least(60.0),
                        Column::initial(76.0).at_least(56.0),
                        Column::initial(rem_w).at_least(64.0).clip(true).resizable(false),
                    ]
                    .into_iter()
                    .enumerate()
                    {
                        if ci != 6 || show_ping {
                            table = table.column(c);
                        }
                    }
                    table
                        .header(24.0, |mut h| {
                            for (ci, (key, tip)) in cols.iter().enumerate() {
                                if ci == 6 && !show_ping {
                                    continue;
                                }
                                h.col(|ui| {
                                    let ci = ci as u8;
                                    let arrow = match sort {
                                        Some((c, asc)) if c == ci => if asc { " ▲" } else { " ▼" },
                                        _ => "",
                                    };
                                    let active = sort.is_some_and(|(c, _)| c == ci);
                                    let r = ui
                                        .add(
                                            egui::Label::new(
                                                RichText::new(format!("{}{arrow}", crate::i18n::tr(key)))
                                                    .size(12.5)
                                                    .strong()
                                                    .color(if active { palette.accent } else { palette.text_primary }),
                                            )
                                            .sense(egui::Sense::click()),
                                        )
                                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                                        .on_hover_text(crate::i18n::tr(tip));
                                    if r.clicked() {
                                        // Text columns ascending first, numbers largest first.
                                        let next = match sort {
                                            Some((c, asc)) if c == ci => Some((ci, !asc)),
                                            _ => Some((ci, matches!(ci, 0 | 1 | 2 | 3 | 5 | 6 | 7))),
                                        };
                                        ui.ctx().data_mut(|d| d.insert_temp(sort_id, next));
                                    }
                                });
                            }
                        })
                        .body(|mut body| {
                            // New recommendations, search and sorting: rows move to their
                            // new places.
                            let reco_keys: Vec<u64> = order.iter().map(|&i| crate::list_anim::key(&fps[i])).collect();
                            let mut anim = crate::list_anim::ListAnim::begin(
                                body.ui_mut().ctx(),
                                Id::new(("sg_role_table", role_idx)),
                                crate::list_anim::key(&(&reco_q, sort, fps)),
                                0,
                                0,
                                24.0,
                                || reco_keys.clone(),
                            );
                            anim.set_viewport(body.ui_mut());
                            body.rows(24.0, fps.len(), |mut row| {
                                let row_pos = row.index();
                                let row_i = order[row_pos];
                                let raw_fp = &fps[row_i];
                                let clean = raw_fp.trim_start_matches('$');
                                let hex_key = fingerprint_to_hex40(clean)
                                    .unwrap_or_else(|| clean.to_ascii_uppercase());
                                let r_opt = router_by_fp.get(&hex_key).copied();
                                let fp_full = r_opt
                                    .map(|r| r.fingerprint.clone())
                                    .unwrap_or_else(|| hex_key.clone());
                                let is_sel = selected_fp.as_deref().is_some_and(|s| {
                                    s.trim_start_matches('$')
                                        .eq_ignore_ascii_case(fp_full.trim_start_matches('$'))
                                });
                                row.set_selected(is_sel);
                                let intel = match p.onionoo_cache.get(&hex_key) {
                                    Some(OnionooFetchState::Loaded(i)) => Some(i),
                                    _ => None,
                                };
                                row.col(|ui| { anim.paint(ui, row_pos, reco_keys[row_pos], |ui| {
                                    ui.label(
                                        RichText::new(format!("#{}", row_i + 1))
                                            .size(12.0)
                                            .strong()
                                            .color(palette.accent),
                                    );
                                });
});
                                row.col(|ui| { anim.paint(ui, row_pos, reco_keys[row_pos], |ui| {
                                    if let Some(r) = r_opt.filter(|r| !r.country_code.is_empty()) {
                                        ui.spacing_mut().item_spacing.x = 5.0;
                                        draw_country_flag(ui, &r.country_code);
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(country_name(&r.country_code))
                                                    .size(12.5),
                                            )
                                            .truncate(),
                                        );
                                    }
                                });
});
                                row.col(|ui| { anim.paint(ui, row_pos, reco_keys[row_pos], |ui| {
                                    let name = r_opt
                                        .map(|r| r.nickname.clone())
                                        .unwrap_or_else(|| clean.to_string());
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(name)
                                                .strong()
                                                .size(12.5)
                                                .color(palette.text_primary),
                                        )
                                        .truncate(),
                                    );
                                });
});
                                row.col(|ui| { anim.paint(ui, row_pos, reco_keys[row_pos], |ui| {
                                    let ip_s = r_opt
                                        .and_then(|r| r.ipv4)
                                        .map(|ip| ip.to_string())
                                        .unwrap_or_else(|| "-".into());
                                    ui.label(RichText::new(ip_s).monospace().size(11.5).color(tc));
                                });
});
                                row.col(|ui| { anim.paint(ui, row_pos, reco_keys[row_pos], |ui| {
                                    let w = r_opt
                                        .map(|r| {
                                            format!("{:.1} MB/s", r.bandwidth_kb as f64 / 1024.0)
                                        })
                                        .unwrap_or_else(|| "-".into());
                                    ui.label(small(w));
                                });
});
                                row.col(|ui| { anim.paint(ui, row_pos, reco_keys[row_pos], |ui| {
                                    ui.add(
                                        egui::Label::new(small(
                                            r_opt
                                                .map(|r| r.version.clone())
                                                .unwrap_or_else(|| "-".into()),
                                        ))
                                        .truncate(),
                                    );
                                });
});
                                if show_ping {
                                    row.col(|ui| { anim.paint(ui, row_pos, reco_keys[row_pos], |ui| {
                                        let ping = r_opt
                                            .and_then(|r| r.ping_ms)
                                            .map(|ms| format!("{ms} ms"))
                                            .unwrap_or_else(|| "-".into());
                                        ui.label(small(ping));
                                    });
});
                                }
                                let asn = intel.and_then(|i| i.as_number.clone());
                                let share = asn.as_deref().and_then(|a| as_cell_rk.as_rank(a)).map(|(_, r)| r.weight);
                                row.col(|ui| { anim.paint(ui, row_pos, reco_keys[row_pos], |ui| {
                                    let r = ui.add(egui::Label::new(small(asn.clone().unwrap_or_else(|| "-".into()))).truncate());
                                    if let Some(name) = intel.and_then(|i| i.as_name.as_deref()) {
                                        r.on_hover_text(name);
                                    }
                                });
});
                                row.col(|ui| { anim.paint(ui, row_pos, reco_keys[row_pos], |ui| {
                                    let as_s = share.map_or_else(|| "-".to_string(), |w| format!("{:.2}%", w * 100.0));
                                    // Providers above the picks' AS cap (or 5% without one)
                                    // stand out.
                                    let warn_at = if p.scanner.safe_group_max_as_weight_pct > 0.0 {
                                        f64::from(p.scanner.safe_group_max_as_weight_pct)
                                    } else {
                                        5.0
                                    };
                                    let mut txt = small(as_s);
                                    if share.is_some_and(|w| w * 100.0 >= warn_at) {
                                        txt = txt.color(palette.status_warn);
                                    }
                                    let r = ui.label(txt);
                                    if let (Some(name), Some(w)) = (intel.and_then(|i| i.as_name.as_deref()), share) {
                                        r.on_hover_text(crate::trf!("monitor.relays.as_cell_tip", name = name, pct = format!("{:.2}", w * 100.0)));
                                    }
                                });
});
                                row.col(|ui| { anim.paint(ui, row_pos, reco_keys[row_pos], |ui| {
                                    let up_s = match intel {
                                        Some(i) if !i.uptime_1_month.is_empty() => {
                                            let avg = i.uptime_1_month.iter().copied().sum::<f32>()
                                                / i.uptime_1_month.len() as f32
                                                * 100.0;
                                            format!("{avg:.1}%")
                                        }
                                        _ => "-".into(),
                                    };
                                    ui.label(small(up_s));
                                });
});
                                if row
                                    .response()
                                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                                    .on_hover_text(crate::i18n::tr(
                                        "monitor.relays.click_show_relay_s_details_onionoo",
                                    ))
                                    .clicked()
                                {
                                    clicked = Some(fp_full);
                                }
                            });
                        });
                        });
                    if let Some(fp) = clicked {
                        *p.inspected_relay = Some(fp);
                    }
                }
            });
            ui.add_space(8.0);
        }
        mode_slide.end(ui);
        return;
    }

    fluent_card(ui, palette, |ui| {
        let mut countries_set: BTreeSet<String> = BTreeSet::new();
        for r in p.routers {
            if !r.country_code.is_empty() {
                countries_set.insert(r.country_code.to_ascii_uppercase());
            }
        }
        crate::reflow::wrapped(ui, |ui| {
            ui.spacing_mut().interact_size.y = 28.0;
            let green_dot = Color32::from_rgb(34, 197, 94);
            let blue_dot = Color32::from_rgb(59, 130, 246);
            let mut country_items: Vec<(String, Option<Color32>, Option<String>, String)> = vec![
                (
                    "ALL".to_string(),
                    None,
                    None,
                    p.t.lbl_all_countries.to_string(),
                ),
                (
                    "GRP:5EYES".to_string(),
                    Some(green_dot),
                    None,
                    p.t.grp_5eyes.to_string(),
                ),
                (
                    "GRP:9EYES".to_string(),
                    Some(green_dot),
                    None,
                    p.t.grp_9eyes.to_string(),
                ),
                (
                    "GRP:14EYES".to_string(),
                    Some(green_dot),
                    None,
                    p.t.grp_14eyes.to_string(),
                ),
                (
                    "GRP:EU".to_string(),
                    Some(green_dot),
                    None,
                    p.t.grp_eu.to_string(),
                ),
                (
                    "GRP:NA".to_string(),
                    Some(blue_dot),
                    None,
                    p.t.grp_na.to_string(),
                ),
                (
                    "GRP:EU_GEO".to_string(),
                    Some(blue_dot),
                    None,
                    p.t.grp_eu_geo.to_string(),
                ),
                (
                    "GRP:AS".to_string(),
                    Some(blue_dot),
                    None,
                    p.t.grp_as.to_string(),
                ),
                (
                    "GRP:OC".to_string(),
                    Some(blue_dot),
                    None,
                    p.t.grp_oc.to_string(),
                ),
                (
                    "GRP:SA".to_string(),
                    Some(blue_dot),
                    None,
                    p.t.grp_sa.to_string(),
                ),
                (
                    "GRP:AF".to_string(),
                    Some(blue_dot),
                    None,
                    p.t.grp_af.to_string(),
                ),
            ];
            for cc in &countries_set {
                let name = country_name(cc);
                country_items.push((cc.clone(), None, Some(cc.clone()), name));
            }
            let sel_item = country_items
                .iter()
                .find(|(v, _, _, _)| v == p.country_filter)
                .unwrap_or(&country_items[0]);
            let cc_dd_id = Id::new("relay_country_cb");
            let cc_popup_id = cc_dd_id.with("popup");
            let label_galley = ui.painter().layout_no_wrap(
                sel_item.3.clone(),
                egui::FontId::proportional(14.0),
                palette.text_primary,
            );
            let prefix_w = if sel_item.1.is_some() {
                16.0
            } else if sel_item.2.is_some() {
                23.0
            } else {
                0.0
            };
            let dd_w = (16.0 + prefix_w + label_galley.size().x + 22.0).clamp(94.0, 216.0);
            let (dd_rect, dd_resp) =
                ui.allocate_exact_size(egui::vec2(dd_w, 28.0), egui::Sense::click());
            if dd_resp.clicked() {
                ui.memory_mut(|m| m.toggle_popup(cc_popup_id));
            }
            let is_cc_open = ui.memory(|m| m.is_popup_open(cc_popup_id));
            let cc_open_t =
                crate::motion::spring_bool(ui.ctx(), cc_dd_id.with("open"), is_cc_open);
            let cc_hov_t = crate::motion::animate_bool_ease_in_out(
                ui.ctx(),
                cc_dd_id.with("hov"),
                is_cc_open
                    || (!crate::widgets::hover_blocked_by_popup(ui)
                        && ui.rect_contains_pointer(dd_rect)),
            );
            if ui.is_rect_visible(dd_rect) {
                let painter = ui.painter();
                let bg = if cc_hov_t > 0.01 {
                    crate::theme_win11::rgba(255, 255, 255, (18.0 * cc_hov_t) as u8)
                } else {
                    Color32::TRANSPARENT
                };
                if bg != Color32::TRANSPARENT {
                    painter.rect_filled(dd_rect, egui::CornerRadius::same(5), bg);
                }
                let mut text_x = dd_rect.left() + 16.0;
                if let Some(dot_col) = sel_item.1 {
                    painter.circle_filled(
                        egui::pos2(text_x + 5.0, dd_rect.center().y),
                        4.5,
                        dot_col,
                    );
                    text_x += 16.0;
                } else if let Some(ref cc) = sel_item.2 {
                    let flag_rect = egui::Rect::from_min_size(
                        egui::pos2(text_x, dd_rect.center().y - 6.0),
                        egui::vec2(18.0, 12.0),
                    );
                    paint_country_flag(painter, flag_rect, cc);
                    text_x += 23.0;
                }
                painter.galley(
                    egui::pos2(text_x, dd_rect.center().y - label_galley.size().y * 0.5),
                    label_galley,
                    palette.text_primary,
                );
                crate::motion::paint_morph_chevron(
                    painter,
                    egui::pos2(dd_rect.right() - 12.0, dd_rect.center().y),
                    3.5,
                    1.8,
                    cc_open_t,
                    palette.text_secondary,
                );
            }
            let _ = dd_resp
                .clone()
                .on_hover_cursor(egui::CursorIcon::PointingHand);
            let sel_idx = country_items
                .iter()
                .position(|(v, _, _, _)| v == p.country_filter)
                .unwrap_or(0);
            if let Some(pop) = fluent_combobox_popup_area(
                ui.ctx(),
                palette,
                cc_popup_id,
                dd_rect,
                is_cc_open,
                dd_rect.width().max(216.0),
                country_items.len(),
                sel_idx,
                28.0,
                320.0,
                |ui, init_scroll| {
                    let mut sa = egui::ScrollArea::vertical()
                        .id_salt(cc_popup_id.with("scroll"))
                        .max_height(320.0)
                        .auto_shrink([false, true]);
                    if let Some(off) = init_scroll {
                        sa = sa.vertical_scroll_offset(off);
                    }
                    sa.show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        for (idx, (val, dot, flag_cc, lbl)) in
                            country_items.iter().enumerate()
                        {
                            let is_sel = val == p.country_filter;
                            let item_rect = ui
                                .allocate_space(egui::vec2(ui.available_width().max(180.0), 28.0))
                                .1;
                            let item_resp = ui.interact(
                                item_rect,
                                cc_dd_id.with(("item", idx)),
                                egui::Sense::click(),
                            );
                            let ih = crate::motion::animate_bool_ease_in_out(
                                ui.ctx(),
                                cc_dd_id.with(("ih", idx)),
                                item_resp.hovered(),
                            );
                            let paint_rect = item_rect.shrink2(egui::vec2(0.0, 1.0));
                            let item_bg = if is_sel {
                                crate::theme_win11::rgba(
                                    palette.accent.r(),
                                    palette.accent.g(),
                                    palette.accent.b(),
                                    45,
                                )
                            } else if ih > 0.01 {
                                palette.bg_control_hover
                            } else {
                                Color32::TRANSPARENT
                            };
                            ui.painter().rect_filled(
                                paint_rect,
                                egui::CornerRadius::same(5),
                                item_bg,
                            );
                            if is_sel {
                                let bar = egui::Rect::from_min_size(
                                    egui::pos2(paint_rect.left() + 2.0, paint_rect.top() + 5.0),
                                    egui::vec2(3.0, paint_rect.height() - 10.0),
                                );
                                ui.painter().rect_filled(
                                    bar,
                                    egui::CornerRadius::same(2),
                                    palette.accent,
                                );
                            }
                            let content_rect = egui::Rect::from_min_max(
                                egui::pos2(paint_rect.left() + 12.0, paint_rect.top()),
                                egui::pos2(paint_rect.right() - 4.0, paint_rect.bottom()),
                            );
                            ui.allocate_new_ui(
                                egui::UiBuilder::new().max_rect(content_rect).layout(
                                    egui::Layout::left_to_right(egui::Align::Center),
                                ),
                                |ui| {
                                    ui.style_mut().interaction.selectable_labels = false;
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    if let Some(dc) = dot {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new("●")
                                                    .size(11.0)
                                                    .color(*dc),
                                            )
                                            .selectable(false),
                                        );
                                    } else if let Some(ref cc) = flag_cc {
                                        draw_country_flag(ui, cc);
                                    }
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(lbl)
                                                .size(13.5)
                                                .color(palette.text_primary),
                                        )
                                        .selectable(false)
                                        .truncate(),
                                    );
                                },
                            );
                            if item_resp.clicked() {
                                *p.country_filter = val.clone();
                                ui.memory_mut(|m| m.close_popup());
                            }
                        }
                    });
                },
            ) {
                if is_cc_open
                    && ((pop.clicked_elsewhere && !dd_resp.clicked())
                        || ui.ctx().input(|i| i.key_pressed(egui::Key::Escape)))
                {
                    ui.memory_mut(|m| m.close_popup());
                }
            }

            // Role: one choice. The few flags worth filtering by are in the menu beside
            // it; anything else is found with the search field in the title bar.
            let roles = [
                (RelayRoleFilter::All, crate::i18n::tr("monitor.relays.role_all")),
                (RelayRoleFilter::Guard, p.t.flag_guard),
                (RelayRoleFilter::Middle, crate::i18n::tr("monitor.circuit_map_card.middle")),
                (RelayRoleFilter::Exit, p.t.flag_exit),
            ];
            fluent_dropdown(ui, palette, Id::new("relay_role_dd"), p.role, &roles, 110.0);
            let type_popup_id = Id::new("relay_type_popup");
            let n_flags = [*p.flag_fast, *p.flag_stable, *p.flag_conflux].iter().filter(|v| **v).count();
            let type_btn_label = if n_flags > 0 {
                format!("{} ({n_flags})", crate::i18n::tr("monitor.relays.conditions"))
            } else {
                crate::i18n::tr("monitor.relays.conditions").to_string()
            };
            let type_btn_resp = draw_flat_menu_button(
                ui,
                palette,
                Id::new("relay_type_menu_btn"),
                ToolIcon::Shield,
                &type_btn_label,
                14.5,
                ui.memory(|m| m.is_popup_open(type_popup_id)),
            );
            if type_btn_resp.clicked() {
                ui.memory_mut(|m| m.toggle_popup(type_popup_id));
            }
            fluent_popup_below(ui, palette, type_popup_id, &type_btn_resp, 210.0, |ui| {
                let mut flag_row =
                    |checked: &mut bool, icon: &str, col: Color32, text: &str, tip: &str| {
                        ui.horizontal(|ui| {
                            fluent_checkbox(ui, palette, checked, "");
                            ui.label(colored_icon_text(icon, col, text, palette.text_primary)).on_hover_text(tip);
                        });
                    };
                flag_row(p.flag_fast, "⚡", palette.status_warn, p.t.flag_fast, p.t.tip_fast);
                flag_row(p.flag_stable, "🔒", crate::views::icons::COL_STABLE, p.t.flag_stable, p.t.tip_stable);
                flag_row(p.flag_conflux, "🔀", crate::views::icons::COL_CONFLUX, p.t.flag_conflux, p.t.tip_conflux);
            });

            crate::widgets::row_group(ui, Id::new("relay_min_bw_grp"), |ui| {
                centered_row_widget(ui, 28.0, |ui| {
                    row_label_sized(ui, palette, p.t.lbl_min_weight, 14.5);
                });
                ui.allocate_ui_with_layout(
                    egui::vec2(82.0, 28.0),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                        ui.spacing_mut().interact_size.y = 26.0;
                        ui.add(
                            egui::DragValue::new(p.min_bw_mb)
                                .range(0..=5000)
                                .suffix(" MB/s"),
                        );
                    },
                );
            });


            let grp_by_id = Id::new("relay_group_by");
            let mut group_by_ui = ui.ctx().data(|d| {
                d.get_temp::<RelayGroupBy>(grp_by_id)
                    .unwrap_or(RelayGroupBy::None)
            });
            let before_grp = group_by_ui;
            crate::widgets::row_group(ui, Id::new("relay_group_by_grp"), |ui| {
                centered_row_widget(ui, 28.0, |ui| {
                    row_label_sized(ui, palette, crate::i18n::tr("monitor.relays.group"), 14.5);
                });
                let grp_opts = [
                    (RelayGroupBy::None, crate::i18n::tr("monitor.relays.none")),
                    (
                        RelayGroupBy::Country,
                        crate::i18n::tr("monitor.relays.country"),
                    ),
                    (
                        RelayGroupBy::IpSubnet,
                        crate::i18n::tr("monitor.relays.ip_16"),
                    ),
                    (RelayGroupBy::Role, crate::i18n::tr("monitor.relays.role")),
                    (RelayGroupBy::As, crate::i18n::tr("monitor.relays.group_as")),
                ];
                fluent_dropdown(ui, palette, Id::new("relay_group_by_dd"),
                    &mut group_by_ui,
                    &grp_opts,
                    118.0,
                );
            });
            // AS groups need the relay data: without it, ask for the download first.
            if group_by_ui == RelayGroupBy::As
                && before_grp != RelayGroupBy::As
                && onionoo_state(ui.ctx()) == OnionooDataState::Missing
            {
                group_by_ui = before_grp;
                ui.ctx().data_mut(|d| {
                    d.insert_temp(Id::new(ONIONOO_GATE_REQ_ID), Some(crate::views::strategy::OnionooGate::AsGroups))
                });
            }
            ui.ctx().data_mut(|d| d.insert_temp(grp_by_id, group_by_ui));

            if draw_flat_tool_button(
                ui,
                palette,
                Id::new("relay_reset_filter_btn"),
                ToolIcon::Refresh,
                p.t.btn_reset_filter,
                true,
                14.5,
            )
            .clicked()
            {
                *p.role = RelayRoleFilter::All;
                *p.country_filter = "ALL".to_string();
                *p.min_bw_mb = 0;
                p.search_query.clear();
                *p.flag_fast = false;
                *p.flag_stable = false;
                *p.flag_conflux = false;
                ui.ctx().data_mut(|d| {
                    d.insert_temp::<(Option<RelaySortCol>, bool)>(
                        Id::new("relay_sort_state"),
                        (None, true),
                    );
                });
            }
        });

        ui.add_space(6.0);

        let q = p.search_query.trim().to_lowercase();
        let min_kb = (*p.min_bw_mb as u64) * 1024;
        let filtered: Vec<&RouterInfo> = p
            .routers
            .iter()
            .filter(|r| {
                let mut matched = true;
                let (g, e) = (r.flags.contains(RouterFlags::GUARD), r.flags.contains(RouterFlags::EXIT));
                if !match *p.role {
                    RelayRoleFilter::All => true,
                    RelayRoleFilter::Guard => g,
                    RelayRoleFilter::Exit => e,
                    RelayRoleFilter::Middle => !g && !e && !r.is_bridge,
                } {
                    matched = false;
                }
                if *p.flag_fast && !r.flags.contains(RouterFlags::FAST) {
                    matched = false;
                }
                if *p.flag_stable && !r.flags.contains(RouterFlags::STABLE) {
                    matched = false;
                }
                if *p.flag_conflux && !r.flags.contains(RouterFlags::CONFLUX) {
                    matched = false;
                }
                if p.country_filter != "ALL" {
                    if p.country_filter.starts_with("GRP:") {
                        if !country_group_contains(p.country_filter, &r.country_code) {
                            matched = false;
                        }
                    } else if !r.country_code.eq_ignore_ascii_case(p.country_filter) {
                        matched = false;
                    }
                }
                if r.bandwidth_kb < min_kb {
                    matched = false;
                }
                if !q.is_empty() {
                    // Every word must match: name, fingerprint, address, port, version
                    // or country.
                    let hay = format!(
                        "{} {} {} {} {} {} {} {}",
                        r.nickname,
                        r.fingerprint,
                        r.version,
                        r.ipv4.map(|ip| ip.to_string()).unwrap_or_default(),
                        r.ipv6.map(|ip| ip.to_string()).unwrap_or_default(),
                        r.or_port_v4,
                        r.country_code,
                        country_name(&r.country_code)
                    )
                    .to_lowercase();
                    let text_match = q.split_whitespace().all(|w| hay.contains(w));
                    if !text_match {
                        matched = false;
                    }
                }
                matched
            })
            .collect();

        #[derive(Clone, Copy)]
        struct RelayColsVis {
            country: bool,
            nickname: bool,
            ip: bool,
            bw: bool,
            port: bool,
            version: bool,
            ping: bool,
            flags: bool,
            assign: bool,
        }
        impl Default for RelayColsVis {
            fn default() -> Self {
                Self {
                    country: true,
                    nickname: true,
                    ip: true,
                    bw: true,
                    port: true,
                    version: true,
                    ping: true,
                    flags: true,
                    assign: true,
                }
            }
        }
        let cols_vis_id = Id::new("relay_cols_vis");
        let mut cols_vis = ui
            .ctx()
            .data(|d| d.get_temp::<RelayColsVis>(cols_vis_id))
            .unwrap_or_default();

        // Beside the count, or on a line of its own when there is no room.
        let lists_note = crate::trf!(
            "monitor.default.lists_entry_middle_exit_exclude",
            a0 = p.lists.entry_nodes.len(),
            a1 = p.lists.middle_nodes.len(),
            a2 = p.lists.exit_nodes.len(),
            a3 = p.lists.exclude_nodes.len()
        );
        let mut lists_note_shown = true;
        ui.allocate_ui_with_layout(
            egui::vec2(ui.available_width(), 28.0),
            egui::Layout::left_to_right(egui::Align::Center),
            |ui| {
                ui.spacing_mut().interact_size.y = 28.0;
                ui.label(
                    RichText::new(crate::trf!(
                        "monitor.default.showing_relays",
                        a0 = filtered.len(),
                        a1 = p.routers.len()
                    ))
                    .size(12.0)
                    .color(palette.text_secondary),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let col_menu_id = Id::new("relay_cols_menu_popup");
                    let col_btn =
                        draw_ellipsis_button(ui, palette, Id::new("relay_cols_ellipsis_btn"))
                            .on_hover_text(crate::i18n::tr("monitor.default.choose_columns"));
                    if col_btn.clicked() {
                        ui.memory_mut(|m| m.toggle_popup(col_menu_id));
                    }
                    fluent_popup_below(
                        ui,
                        palette,
                        col_menu_id,
                        &col_btn,
                        160.0,
                        |ui| {
                            ui.style_mut().interaction.selectable_labels = false;
                            ui.set_min_width(150.0);
                            ui.label(
                                RichText::new(crate::i18n::tr("monitor.default.columns"))
                                    .strong()
                                    .size(12.5),
                            );
                            ui.separator();
                            fluent_checkbox(
                                ui,
                                palette,
                                &mut cols_vis.country,
                                crate::i18n::tr("monitor.circuits.country"),
                            );
                            fluent_checkbox(
                                ui,
                                palette,
                                &mut cols_vis.nickname,
                                crate::i18n::tr("monitor.circuits.nickname"),
                            );
                            fluent_checkbox(
                                ui,
                                palette,
                                &mut cols_vis.ip,
                                crate::i18n::tr("monitor.default.ip_address"),
                            );
                            fluent_checkbox(
                                ui,
                                palette,
                                &mut cols_vis.bw,
                                crate::i18n::tr("monitor.circuits.weight"),
                            );
                            fluent_checkbox(
                                ui,
                                palette,
                                &mut cols_vis.port,
                                crate::i18n::tr("monitor.default.port"),
                            );
                            fluent_checkbox(
                                ui,
                                palette,
                                &mut cols_vis.version,
                                crate::i18n::tr("monitor.default.version"),
                            );
                            fluent_checkbox(ui, palette, &mut cols_vis.ping, "Ping");
                            fluent_checkbox(
                                ui,
                                palette,
                                &mut cols_vis.flags,
                                crate::i18n::tr("monitor.default.flags"),
                            );
                            fluent_checkbox(
                                ui,
                                palette,
                                &mut cols_vis.assign,
                                crate::i18n::tr("monitor.default.list_assignment"),
                            );
                            if !(cols_vis.country
                                || cols_vis.nickname
                                || cols_vis.ip
                                || cols_vis.bw
                                || cols_vis.port
                                || cols_vis.version
                                || cols_vis.ping
                                || cols_vis.flags
                                || cols_vis.assign)
                            {
                                cols_vis.nickname = true;
                            }
                            ui.ctx().data_mut(|d| d.insert_temp(cols_vis_id, cols_vis));
                            ui.separator();
                            let grp_def_col_id = Id::new("relay_groups_default_collapsed");
                            let mut grp_default_collapsed = ui
                                .ctx()
                                .data(|d| d.get_temp::<bool>(grp_def_col_id).unwrap_or(false));
                            fluent_checkbox(
                                ui,
                                palette,
                                &mut grp_default_collapsed,
                                crate::i18n::tr("monitor.default.collapse_groups_by_default"),
                            );
                            ui.ctx()
                                .data_mut(|d| d.insert_temp(grp_def_col_id, grp_default_collapsed));
                            ui.separator();
                            let sel_id = Id::new("relay_selected_fps");
                            if fluent_flat_text_button_sized(
                                ui,
                                palette,
                                col_menu_id.with("sel_all"),
                                Some("✓"),
                                crate::i18n::tr("monitor.default.select_all_filtered"),
                                12.5,
                            )
                            .clicked()
                            {
                                let all: BTreeSet<String> =
                                    filtered.iter().map(|r| r.fingerprint.clone()).collect();
                                ui.ctx().data_mut(|d| d.insert_temp(sel_id, all));
                                ui.memory_mut(|m| m.close_popup());
                            }
                            if fluent_flat_text_button_sized(
                                ui,
                                palette,
                                col_menu_id.with("sel_none"),
                                Some("✕"),
                                crate::i18n::tr("monitor.default.deselect"),
                                12.5,
                            )
                            .clicked()
                            {
                                ui.ctx()
                                    .data_mut(|d| d.insert_temp(sel_id, BTreeSet::<String>::new()));
                                ui.memory_mut(|m| m.close_popup());
                            }
                            ui.separator();
                            if fluent_flat_text_button_sized(
                                ui,
                                palette,
                                col_menu_id.with("agg_cc"),
                                Some("🏆"),
                                crate::i18n::tr("monitor.default.country_weight_ranking_metrics"),
                                12.5,
                            )
                            .clicked()
                            {
                                crate::widgets::open_link(ui.ctx(), aggregate_country_url());
                                ui.memory_mut(|m| m.close_popup());
                            }
                            if fluent_flat_text_button_sized(
                                ui,
                                palette,
                                col_menu_id.with("agg_as"),
                                Some("🏢"),
                                crate::i18n::tr(
                                    "monitor.default.asn_concentration_ranking_metrics",
                                ),
                                12.5,
                            )
                            .clicked()
                            {
                                crate::widgets::open_link(ui.ctx(), aggregate_as_url());
                                ui.memory_mut(|m| m.close_popup());
                            }
                        },
                    );
                    let clear_popup_id = Id::new("relay_clear_menu_popup");
                    let clear_lbl = crate::i18n::tr("monitor.default.clear");
                    let clear_btn = draw_flat_menu_button(
                        ui,
                        palette,
                        Id::new("relay_clear_menu_btn"),
                        ToolIcon::Clear,
                        clear_lbl,
                        14.5,
                        ui.memory(|m| m.is_popup_open(clear_popup_id)),
                    );
                    if clear_btn.clicked() {
                        ui.memory_mut(|m| m.toggle_popup(clear_popup_id));
                    }
                    fluent_popup_below(ui, palette, clear_popup_id, &clear_btn, 150.0, |ui| {
                        let tc = palette.text_primary;
                        // An empty list has nothing to clear: its item is disabled, and
                        // "all" only appears when more than one list has entries.
                        let filled = [
                            !p.lists.entry_nodes.is_empty(),
                            !p.lists.middle_nodes.is_empty(),
                            !p.lists.exit_nodes.is_empty(),
                            !p.lists.exclude_nodes.is_empty(),
                        ];
                        let items = [
                            ("g", "🛡", palette.accent, p.t.lbl_guard, p.t.tip_clear_guard),
                            ("m", "🔗", COL_MIDDLE, p.t.lbl_middle, p.t.tip_clear_middle),
                            ("e", "🚪", palette.status_ok, p.t.lbl_exit, p.t.tip_clear_exit),
                            ("x", "🚫", palette.status_err, p.t.lbl_exclude, p.t.tip_clear_exclude),
                        ];
                        let mut picked: Option<usize> = None;
                        for (i, (id, icon, col, label, tip)) in items.into_iter().enumerate() {
                            let r = ui
                                .add_enabled_ui(filled[i], |ui| {
                                    fluent_menu_item(ui, palette, clear_popup_id.with(id), colored_icon_text(icon, col, label, tc))
                                })
                                .inner
                                .on_hover_text(tip);
                            if r.clicked() {
                                picked = Some(i);
                            }
                        }
                        if filled.iter().filter(|f| **f).count() > 1 {
                            ui.separator();
                            if fluent_menu_item(
                                ui,
                                palette,
                                clear_popup_id.with("all"),
                                colored_icon_text("🗑", palette.status_err, p.t.lbl_all, tc),
                            )
                            .clicked()
                            {
                                picked = Some(4);
                            }
                        }
                        if let Some(i) = picked {
                            match i {
                                0 => p.lists.entry_nodes.clear(),
                                1 => p.lists.middle_nodes.clear(),
                                2 => p.lists.exit_nodes.clear(),
                                3 => p.lists.exclude_nodes.clear(),
                                _ => {
                                    p.lists.entry_nodes.clear();
                                    p.lists.middle_nodes.clear();
                                    p.lists.exit_nodes.clear();
                                    p.lists.exclude_nodes.clear();
                                }
                            }
                            *p.on_lists_changed = true;
                            ui.memory_mut(|m| m.close_popup());
                        }
                    });
                    lists_note_shown = crate::widgets::note_if_it_fits(ui, palette, &lists_note);
                });
            },
        );
        if !lists_note_shown {
            ui.label(RichText::new(lists_note).size(12.0).color(palette.text_secondary));
        }
        ui.add_space(4.0);

        let sort_state_id = Id::new("relay_sort_state");
        let (mut sort_col, mut sort_asc) = ui
            .ctx()
            .data(|d| d.get_temp::<(Option<RelaySortCol>, bool)>(sort_state_id))
            .unwrap_or((None, true));

        let parse_ver_tuple = |v: &str| -> (u32, u32, u32, u32) {
            let clean = v.trim_start_matches("Tor ").trim();
            let mut parts = clean.split('.').map(|s| {
                s.chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect::<String>()
                    .parse::<u32>()
                    .unwrap_or(0)
            });
            (
                parts.next().unwrap_or(0),
                parts.next().unwrap_or(0),
                parts.next().unwrap_or(0),
                parts.next().unwrap_or(0),
            )
        };

        let mut filtered = filtered;
        if let Some(col) = sort_col {
            filtered.sort_by(|a, b| {
                let ord = match col {
                    RelaySortCol::Country => {
                        let ca = if a.country_code.is_empty() {
                            String::new()
                        } else {
                            country_name(&a.country_code)
                        };
                        let cb = if b.country_code.is_empty() {
                            String::new()
                        } else {
                            country_name(&b.country_code)
                        };
                        ca.cmp(&cb)
                    }
                    RelaySortCol::Ip => a.ipv4.cmp(&b.ipv4),
                    RelaySortCol::Bandwidth => a.bandwidth_kb.cmp(&b.bandwidth_kb),
                    RelaySortCol::Port => a.or_port_v4.cmp(&b.or_port_v4),
                    RelaySortCol::Version => {
                        parse_ver_tuple(&a.version).cmp(&parse_ver_tuple(&b.version))
                    }
                    RelaySortCol::Ping => {
                        let pa = a.ping_ms.unwrap_or(u32::MAX);
                        let pb = b.ping_ms.unwrap_or(u32::MAX);
                        pa.cmp(&pb)
                    }
                };
                if sort_asc {
                    ord
                } else {
                    ord.reverse()
                }
            });
        }

        let sort_active = sort_col.is_some();
        let mut sort_header = |ui: &mut Ui, label: &str, col: RelaySortCol| {
            let is_active = sort_col == Some(col);
            let text = if is_active {
                format!("{label} {}", if sort_asc { "▲" } else { "▼" })
            } else {
                label.to_string()
            };
            let rt = RichText::new(text).strong().color(if is_active {
                palette.accent
            } else {
                palette.text_primary
            });
            let resp = ui
                .add(egui::Button::new(rt).frame(false))
                .on_hover_cursor(egui::CursorIcon::PointingHand);
            if resp.clicked() {
                if sort_col == Some(col) {
                    sort_asc = !sort_asc;
                } else {
                    sort_col = Some(col);
                    sort_asc = col != RelaySortCol::Bandwidth;
                }
                ui.ctx()
                    .data_mut(|d| d.insert_temp(sort_state_id, (sort_col, sort_asc)));
            }
        };

        let grp_def_col_id = Id::new("relay_groups_default_collapsed");
        let default_collapsed = ui
            .ctx()
            .data(|d| d.get_temp::<bool>(grp_def_col_id).unwrap_or(false));
        let group_by = ui.ctx().data(|d| {
            d.get_temp::<RelayGroupBy>(Id::new("relay_group_by"))
                .unwrap_or(RelayGroupBy::None)
        });
        // List height: by default the page viewport minus the pinned relay card and the
        // list's own header rows, so scrolling down leaves only the relay card and a
        // full list on screen. Dragging the handle under the list sets it by hand
        // (double-click: back to automatic).
        let list_h_id = Id::new("relays_list_height");
        let user_h: Option<f32> = ui.ctx().data_mut(|d| d.get_persisted::<f32>(list_h_id));
        let auto_h = {
            let vp = crate::widgets::page_viewport_height(ui.ctx())
                .unwrap_or_else(|| remaining_viewport_height(ui, 84.0, 260.0) + 200.0);
            let pin = ui
                .ctx()
                .data(|d| d.get_temp::<(f32, bool)>(Id::new("relays_inspector_pin")))
                .map_or(0.0, |v| v.0);
            (vp - pin - 150.0).max(260.0)
        };
        let table_h = user_h.map_or(auto_h, |h| h.clamp(200.0, 4000.0));
        let min_table_w = (if cols_vis.country {
            if group_by != RelayGroupBy::None {
                106.0
            } else {
                88.0
            }
        } else {
            0.0
        }) + (if cols_vis.nickname { 129.0 } else { 0.0 })
            + (if cols_vis.ip { 116.0 } else { 0.0 })
            + (if cols_vis.bw { 78.0 } else { 0.0 })
            + (if cols_vis.port { 59.0 } else { 0.0 })
            + (if cols_vis.version { 78.0 } else { 0.0 })
            + (if cols_vis.ping { 80.0 } else { 0.0 })
            + (if cols_vis.flags || cols_vis.assign {
                262.0
            } else {
                0.0
            })
            + 20.0;
        let avail_w = ui.available_width().max(240.0);
        let table_w = avail_w.max(min_table_w);
        egui::ScrollArea::horizontal()
            .id_salt("relays_h_scroll")
            .max_width(avail_w)
            .auto_shrink([false, true])
            .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
            .show(ui, |ui| {
                ui.set_min_width(table_w);
                ui.set_max_width(table_w);
        let last_grp_cfg_id = Id::new("relay_group_last_cfg");
        let prev_grp_cfg = ui.ctx().data(|d| d.get_temp::<(RelayGroupBy, bool)>(last_grp_cfg_id));
        let toggled_groups_id = Id::new("relay_group_toggled_set");
        if prev_grp_cfg != Some((group_by, default_collapsed)) {
            ui.ctx().data_mut(|d| {
                d.insert_temp(last_grp_cfg_id, (group_by, default_collapsed));
                d.insert_temp(toggled_groups_id, BTreeSet::<String>::new());
            });
        }
        let mut toggled_groups = ui
            .ctx()
            .data(|d| d.get_temp::<BTreeSet<String>>(toggled_groups_id))
            .unwrap_or_default();

        let as_rank_rk = ui
            .ctx()
            .data(|d| d.get_temp::<std::sync::Arc<tcp_core::ranking::RelayRanking>>(Id::new(RANKING_DATA_ID)))
            .unwrap_or_default();
        let relay_group_info = |r: &RouterInfo| -> (String, String, Option<String>) {
            match group_by {
                RelayGroupBy::None => (String::new(), String::new(), None),
                RelayGroupBy::Country => {
                    let cc = if r.country_code.is_empty() {
                        "--".to_string()
                    } else {
                        r.country_code.to_ascii_lowercase()
                    };
                    let title = if cc == "--" {
                        crate::i18n::tr("monitor.default.unknown_region").to_string()
                    } else {
                        format!("{} ({})", country_name(&cc), cc.to_ascii_uppercase())
                    };
                    let flag_cc = (cc != "--").then_some(cc.clone());
                    (cc, title, flag_cc)
                }
                RelayGroupBy::IpSubnet => {
                    if let Some(std::net::IpAddr::V4(v4)) = r.ipv4 {
                        let [a, b, _, _] = v4.octets();
                        let sub = format!("{a:03}.{b:03}.0.0/16");
                        let disp = format!("{a}.{b}.0.0/16");
                        (sub, disp, None)
                    } else {
                        ("zzz_unknown".to_string(), crate::i18n::tr("monitor.default.ipv6_unknown_subnet").to_string(), None)
                    }
                }
                RelayGroupBy::As => {
                    let asn = fingerprint_to_hex40(&r.fingerprint).and_then(|h| match p.onionoo_cache.get(&h) {
                        Some(OnionooFetchState::Loaded(i)) => i.as_number.clone().map(|a| (a, i.as_name.clone().unwrap_or_default())),
                        _ => None,
                    });
                    match asn {
                        Some((a, name)) => match as_rank_rk.as_rank(&a) {
                            // Key: rank, so the groups list the largest share first.
                            Some((i, row)) => (
                                format!("{i:06}_{a}"),
                                crate::trf!(
                                    "monitor.relays.as_group_title",
                                    asn = a,
                                    name = if name.is_empty() { row.name.clone() } else { name },
                                    pct = format!("{:.2}", row.weight * 100.0),
                                    rank = i + 1,
                                    total = as_rank_rk.by_as.len()
                                ),
                                None,
                            ),
                            None => (format!("999998_{a}"), format!("{a} · {name}"), None),
                        },
                        None => ("999999_unknown".to_string(), crate::i18n::tr("monitor.relays.as_group_unknown").to_string(), None),
                    }
                }
                RelayGroupBy::Role => {
                    if r.is_bridge || r.flags.contains(RouterFlags::BRIDGE) {
                        ("5_bridge".to_string(), crate::i18n::tr("monitor.default.bridge_relays").to_string(), None)
                    } else if r.flags.contains(RouterFlags::AUTHORITY) {
                        ("0_auth".to_string(), crate::i18n::tr("monitor.default.directory_authority").to_string(), None)
                    } else if r.flags.contains(RouterFlags::GUARD) && r.flags.contains(RouterFlags::EXIT) {
                        ("1_guard_exit".to_string(), crate::i18n::tr("monitor.default.guard_exit").to_string(), None)
                    } else if r.flags.contains(RouterFlags::EXIT) {
                        ("2_exit".to_string(), crate::i18n::tr("monitor.default.exit").to_string(), None)
                    } else if r.flags.contains(RouterFlags::GUARD) {
                        ("3_guard".to_string(), crate::i18n::tr("monitor.default.guard").to_string(), None)
                    } else {
                        ("4_middle".to_string(), crate::i18n::tr("monitor.default.middle_relays").to_string(), None)
                    }
                }
            }
        };

        let jump_target_fp_resolved = p.jump_target_fp.take().and_then(|target_fp| {
            let clean = target_fp.trim_start_matches('$');
            let target_hex = fingerprint_to_hex40(clean);
            let idx = filtered.iter().position(|r| {
                let rfp = r.fingerprint.trim_start_matches('$');
                rfp.eq_ignore_ascii_case(clean)
                    || (target_hex.is_some() && fingerprint_to_hex40(rfp) == target_hex)
                    || r.ipv4.is_some_and(|ip| ip.to_string() == clean)
            })?;
            let matched = filtered[idx];
            let mut sel_set = BTreeSet::new();
            sel_set.insert(matched.fingerprint.clone());
            ui.ctx().data_mut(|d| d.insert_temp(Id::new("relay_selected_fps"), sel_set));
            *p.inspected_relay = Some(matched.fingerprint.clone());
            if group_by != RelayGroupBy::None {
                let (gkey, _, _) = relay_group_info(matched);
                let gkey = group_toggle_key(&gkey).to_string();
                if default_collapsed {
                    toggled_groups.clear();
                    toggled_groups.insert(gkey);
                } else {
                    toggled_groups.remove(&gkey);
                }
                ui.ctx().data_mut(|d| d.insert_temp(toggled_groups_id, toggled_groups.clone()));
            }
            Some(matched.fingerprint.clone())
        });

        enum RelayDisplayRow<'a> {
            Group {
                key: String,
                title: String,
                cc: Option<String>,
                count: usize,
                expanded: bool,
            },
            Relay(&'a RouterInfo),
        }

        let display_rows: Vec<RelayDisplayRow<'_>> = if group_by == RelayGroupBy::None {
            filtered.iter().map(|&r| RelayDisplayRow::Relay(r)).collect()
        } else {
            // Groups keep the order in which they first appear in the sorted list, so a
            // column sort (ascending / descending) also orders the groups; members stay
            // sorted inside each group. Without a sort column, groups are ordered by key.
            type RelayGroup<'r> = (String, (String, Option<String>, Vec<&'r RouterInfo>));
            let mut groups: Vec<RelayGroup<'_>> = Vec::new();
            let mut group_idx: HashMap<String, usize> = HashMap::new();
            for &r in &filtered {
                let (key, title, flag_cc) = relay_group_info(r);
                let i = *group_idx.entry(key.clone()).or_insert_with(|| {
                    groups.push((key, (title, flag_cc, Vec::new())));
                    groups.len() - 1
                });
                groups[i].1 .2.push(r);
            }
            if !sort_active {
                groups.sort_by(|a, b| a.0.cmp(&b.0));
            }
            let mut out = Vec::with_capacity(filtered.len() + groups.len());
            for (key, (title, cc, members)) in groups {
                let expanded = if default_collapsed {
                    toggled_groups.contains(group_toggle_key(&key))
                } else {
                    !toggled_groups.contains(group_toggle_key(&key))
                };
                out.push(RelayDisplayRow::Group {
                    key,
                    title,
                    cc,
                    count: members.len(),
                    expanded,
                });
                if expanded {
                    out.extend(members.into_iter().map(RelayDisplayRow::Relay));
                }
            }
            out
        };

        let jump_row_idx = jump_target_fp_resolved.and_then(|fp| {
            display_rows
                .iter()
                .position(|row| matches!(row, RelayDisplayRow::Relay(r) if r.fingerprint == fp))
        });
        let pending_scroll_id = Id::new("relay_pending_scroll_row");
        if let Some(vidx) = jump_row_idx {
            ui.ctx().data_mut(|d| d.insert_temp(pending_scroll_id, Some((vidx, 2u8))));
            ui.ctx().request_repaint();
        }
        let active_scroll = ui
            .ctx()
            .data(|d| d.get_temp::<Option<(usize, u8)>>(pending_scroll_id).flatten());
        let scroll_to_idx = if let Some((idx, rem)) = active_scroll {
            if rem > 1 {
                ui.ctx().data_mut(|d| d.insert_temp(pending_scroll_id, Some((idx, rem - 1))));
            } else {
                ui.ctx().data_mut(|d| d.insert_temp::<Option<(usize, u8)>>(pending_scroll_id, None));
            }
            ui.ctx().request_repaint();
            Some(idx)
        } else {
            None
        };

        let has_any_col = cols_vis.country
            || cols_vis.nickname
            || cols_vis.ip
            || cols_vis.bw
            || cols_vis.port
            || cols_vis.version
            || cols_vis.ping
            || cols_vis.flags
            || cols_vis.assign;
        let tbl_top = ui.cursor().top() + 24.0;
        let tbl_left = ui.cursor().left();
        let tbl_avail_w = table_w;
        let tbl_ctx = ui.ctx().clone();
        let outer_clip = ui.clip_rect();
        let table_layer_id = ui.layer_id();
        let hover_pos = ui.ctx().input(|i| i.pointer.hover_pos());
        let pointer_over_table = hover_pos.is_some_and(|pos| tbl_ctx.layer_id_at(pos) == Some(table_layer_id));
        let pointer_dragging = ui.ctx().input(|i| i.pointer.any_down()) || ui.ctx().dragged_id().is_some();
        let any_popup_open = ui.memory(|m| m.any_popup_open()) || !pointer_over_table;
        let hover_row_id = Id::new("relays_hovered_row_idx");
        let prev_hovered_idx = if any_popup_open || pointer_dragging {
            None
        } else {
            ui.ctx().data(|d| d.get_temp::<Option<usize>>(hover_row_id)).flatten()
        };
        let mut next_hovered_idx: Option<usize> = None;
        let sel_id = Id::new("relay_selected_fps");
        let sel_fps_snapshot = ui
            .ctx()
            .data(|d| d.get_temp::<BTreeSet<String>>(sel_id))
            .unwrap_or_default();
        let body_clip = outer_clip.intersect(egui::Rect::from_min_max(
            egui::pos2(tbl_left - 4.0, tbl_top),
            egui::pos2(tbl_left + tbl_avail_w + 4.0, tbl_top + table_h),
        ));
        let row_pitch = 26.0 + ui.spacing().item_spacing.y;
        // Filter, sort and grouping changes: rows move to their new places.
        let relay_keys: Vec<u64> = display_rows
            .iter()
            .map(|row| match row {
                RelayDisplayRow::Group { key, .. } => crate::list_anim::key(&("group", key)),
                RelayDisplayRow::Relay(r) => crate::list_anim::key(&r.fingerprint),
            })
            .collect();
        let mut anim = crate::list_anim::ListAnim::begin(
            ui.ctx(),
            Id::new("relays_main_table_v2"),
            crate::list_anim::key(&format!(
                "{:?}|{:?}|{}|{}|{}|{}|{}|{q}|{:?}|{default_collapsed}|{:?}",
                p.role, ui.ctx().data(|d| d.get_temp::<(Option<RelaySortCol>, bool)>(sort_state_id)), p.flag_fast, p.flag_stable, p.flag_conflux, p.country_filter, p.min_bw_mb, group_by, toggled_groups
            )),
            country_filter_order(p.country_filter) * 10 + *p.role as i32,
            crate::list_anim::key(&relay_keys),
            row_pitch,
            || relay_keys.clone(),
        );
        ui.style_mut().interaction.selectable_labels = false;
        let spacing_x = ui.spacing().item_spacing.x;
        let headings_id = Id::new("relay_heading_rects");
        cover_dividers(ui, &ui.data(|d| d.get_temp::<Vec<egui::Rect>>(headings_id)).unwrap_or_default());
        let mut tb = TableBuilder::new(ui)
            .id_salt("relays_main_table_v2")
            .striped(false)
            .resizable(true)
            .sense(egui::Sense::click())
            .auto_shrink([false, true])
            .min_scrolled_height(table_h.min(260.0))
            .max_scroll_height(table_h)
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center));
        let mut fixed_sum = 0.0_f32;
        let mut cols: Vec<Column> = Vec::with_capacity(8);
        if cols_vis.country {
            if group_by != RelayGroupBy::None {
                cols.push(Column::initial(102.0).at_least(76.0));
                fixed_sum += 102.0;
            } else {
                cols.push(Column::initial(84.0).at_least(68.0));
                fixed_sum += 84.0;
            }
        }
        if cols_vis.nickname {
            cols.push(Column::initial(125.0).at_least(95.0));
            fixed_sum += 125.0;
        }
        if cols_vis.ip {
            cols.push(Column::initial(112.0).at_least(95.0));
            fixed_sum += 112.0;
        }
        if cols_vis.bw {
            cols.push(Column::initial(74.0));
            fixed_sum += 74.0;
        }
        if cols_vis.port {
            cols.push(Column::initial(55.0));
            fixed_sum += 55.0;
        }
        if cols_vis.version {
            cols.push(Column::initial(74.0).at_least(66.0));
            fixed_sum += 74.0;
        }
        if cols_vis.ping {
            cols.push(Column::initial(76.0));
            fixed_sum += 76.0;
        }
        if cols_vis.flags || cols_vis.assign {
            let gaps = (cols.len() as f32) * spacing_x;
            let last_w = (table_w - fixed_sum - gaps - 18.0).max(242.0);
            cols.push(Column::initial(last_w).at_least(242.0).clip(true));
        }
        if let Some(last) = cols.pop() {
            for col in cols {
                tb = tb.column(col);
            }
            tb = tb.column(last.resizable(false));
        }
        if let Some(idx) = scroll_to_idx {
            let target_y = ((idx as f32 + 0.5) * row_pitch - table_h * 0.5).max(0.0);
            tb = tb.vertical_scroll_offset(target_y);
        }
        struct PendingGroupHeader {
            row_idx: usize,
            top: f32,
            bottom: f32,
            is_hov: bool,
            expanded: bool,
            cc: Option<String>,
            key: String,
            title: String,
            count: usize,
        }
        let mut pending_group_headers: Vec<PendingGroupHeader> = Vec::new();
        let scroll_out = tb.header(24.0, |mut h| {
                let mut hdr_pad = false;
                let mut add_hdr_pad = |ui: &mut Ui| {
                    if !hdr_pad {
                        hdr_pad = true;
                        ui.add_space(6.0);
                    }
                };
                if cols_vis.country {
                    h.col(|ui| {
                        add_hdr_pad(ui);
                        sort_header(ui, crate::i18n::tr("monitor.circuits.country"), RelaySortCol::Country);
                    });
                }
                if cols_vis.nickname {
                    h.col(|ui| {
                        add_hdr_pad(ui);
                        ui.strong(crate::i18n::tr("monitor.circuits.nickname"));
                    });
                }
                if cols_vis.ip {
                    h.col(|ui| {
                        add_hdr_pad(ui);
                        sort_header(ui, crate::i18n::tr("monitor.default.ip_address"), RelaySortCol::Ip);
                    });
                }
                if cols_vis.bw {
                    h.col(|ui| {
                        add_hdr_pad(ui);
                        sort_header(ui, crate::i18n::tr("monitor.circuits.weight"), RelaySortCol::Bandwidth);
                    });
                }
                if cols_vis.port {
                    h.col(|ui| {
                        add_hdr_pad(ui);
                        sort_header(ui, crate::i18n::tr("monitor.default.port"), RelaySortCol::Port);
                    });
                }
                if cols_vis.version {
                    h.col(|ui| {
                        add_hdr_pad(ui);
                        sort_header(ui, crate::i18n::tr("monitor.default.version"), RelaySortCol::Version);
                    });
                }
                if cols_vis.ping {
                    h.col(|ui| {
                        add_hdr_pad(ui);
                        sort_header(ui, "Ping", RelaySortCol::Ping);
                    });
                }
                if cols_vis.flags || cols_vis.assign {
                    h.col(|ui| {
                        add_hdr_pad(ui);
                        ui.strong(crate::i18n::tr("monitor.default.flags_assign"));
                    });
                }
            })
            .body(|mut body| {
                anim.set_viewport(body.ui_mut());
                body.rows(26.0, display_rows.len(), |mut row| {
                    row.set_hovered(false);
                    row.set_selected(false);
                    let row_idx = row.index();
                    let row_key = relay_keys[row_idx];
                    match &display_rows[row_idx] {
                        RelayDisplayRow::Group {
                            key,
                            title,
                            cc,
                            count,
                            expanded,
                        } => {
                            let is_hov = prev_hovered_idx == Some(row_idx);
                            let mut recorded_grp = false;
                            for show in [
                                cols_vis.country,
                                cols_vis.nickname,
                                cols_vis.ip,
                                cols_vis.bw,
                                cols_vis.port,
                                cols_vis.version,
                                cols_vis.ping,
                                cols_vis.flags || cols_vis.assign,
                            ] {
                                if show {
                                    row.col(|ui| {
                                        if !recorded_grp {
                                            recorded_grp = true;
                                            let dy = anim.motion(row_idx, row_key).map_or(0.0, |(o, _)| o.y);
                                            let cell_r = ui.max_rect().translate(egui::vec2(0.0, dy));
                                            pending_group_headers.push(PendingGroupHeader {
                                                row_idx,
                                                top: cell_r.top() + 1.0,
                                                bottom: cell_r.bottom() - 1.0,
                                                is_hov,
                                                expanded: *expanded,
                                                cc: cc.clone(),
                                                key: key.clone(),
                                                title: title.clone(),
                                                count: *count,
                                            });
                                        }
                                    });
                                }
                            }
                            if has_any_col {
                                let r_resp = row.response();
                                if !any_popup_open
                                    && !pointer_dragging
                                    && hover_pos.is_some_and(|pos| pos.x < body_clip.right() - 16.0 && r_resp.rect.contains(pos))
                                {
                                    next_hovered_idx = Some(row_idx);
                                }
                                if !any_popup_open && r_resp.clicked() {
                                    let tk = group_toggle_key(key);
                                    if !toggled_groups.remove(tk) {
                                        toggled_groups.insert(tk.to_string());
                                    }
                                    tbl_ctx.data_mut(|d| {
                                        d.insert_temp(toggled_groups_id, toggled_groups.clone());
                                    });
                                    tbl_ctx.request_repaint();
                                }
                            }
                        }
                        RelayDisplayRow::Relay(r) => {
                    let is_sel = sel_fps_snapshot.contains(&r.fingerprint);
                    let is_hov = !is_sel && prev_hovered_idx == Some(row_idx);
                    let group_indent = if group_by != RelayGroupBy::None {
                        18.0_f32
                    } else {
                        0.0_f32
                    };
                    let mut painted_row_bg = false;
                    let paint_row_bg = |ui: &mut Ui, painted: &mut bool| {
                        if *painted {
                            return;
                        }
                        *painted = true;
                        ui.add_space(6.0 + group_indent);
                        let cell_r = ui.max_rect();
                        let row_r = egui::Rect::from_min_max(
                            egui::pos2(tbl_left + group_indent, cell_r.top() + 1.0),
                            egui::pos2(tbl_left + tbl_avail_w, cell_r.bottom() - 1.0),
                        );
                        let p = ui.painter().with_clip_rect(body_clip);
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
                        } else if is_hov {
                            let hl = if palette.dark {
                                crate::theme_win11::rgba(255, 255, 255, 24)
                            } else {
                                crate::theme_win11::rgba(0, 0, 0, 14)
                            };
                            p.rect_filled(row_r, egui::CornerRadius::same(6), hl);
                        }
                    };
                    let ip_str = r.ipv4.map(|ip| ip.to_string()).unwrap_or_else(|| "-".into());
                    if cols_vis.country {
                        row.col(|ui| { anim.paint(ui, row_idx, row_key, |ui| {
                            paint_row_bg(ui, &mut painted_row_bg);
                            let cell_rect = ui.max_rect();
                            if !r.country_code.is_empty() {
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 5.0;
                                    draw_country_flag(ui, &r.country_code);
                                    ui.add(egui::Label::new(country_name(&r.country_code)).truncate());
                                })
                                .response
                                .outer_tip(crate::i18n::tr("monitor.default.double_click_open_country_filter_country"));
                                if !any_popup_open
                                    && tbl_ctx.input(|i| {
                                        i.pointer.button_double_clicked(egui::PointerButton::Primary)
                                            && i.pointer
                                                .interact_pos()
                                                .is_some_and(|pos| cell_rect.contains(pos))
                                    })
                                {
                                    *p.jump_to_country = Some(r.country_code.to_ascii_lowercase());
                                }
                            } else {
                                ui.label("--");
                            }
                        });
});
                    }
                    if cols_vis.nickname {
                        row.col(|ui| { anim.paint(ui, row_idx, row_key, |ui| {
                            paint_row_bg(ui, &mut painted_row_bg);
                            let nick_rt = if is_sel {
                                RichText::new(&r.nickname).strong().color(palette.accent)
                            } else {
                                RichText::new(&r.nickname)
                            };
                            ui.add(egui::Label::new(nick_rt).truncate());
                        });
});
                    }
                    if cols_vis.ip {
                        row.col(|ui| { anim.paint(ui, row_idx, row_key, |ui| {
                            paint_row_bg(ui, &mut painted_row_bg);
                            ui.label(&ip_str);
                        });
});
                    }
                    if cols_vis.bw {
                        row.col(|ui| { anim.paint(ui, row_idx, row_key, |ui| {
                            paint_row_bg(ui, &mut painted_row_bg);
                            ui.label(format!("{:.1} MB/s", r.bandwidth_kb as f64 / 1024.0));
                        });
});
                    }
                    if cols_vis.port {
                        row.col(|ui| { anim.paint(ui, row_idx, row_key, |ui| {
                            paint_row_bg(ui, &mut painted_row_bg);
                            ui.label(if r.or_port_v4 > 0 {
                                r.or_port_v4.to_string()
                            } else {
                                "-".into()
                            });
                        });
});
                    }
                    if cols_vis.version {
                        row.col(|ui| { anim.paint(ui, row_idx, row_key, |ui| {
                            paint_row_bg(ui, &mut painted_row_bg);
                            let ver = r.version.trim_start_matches("Tor ").trim();
                            ui.add(egui::Label::new(if ver.is_empty() { "-" } else { ver }).truncate());
                        });
});
                    }
                    if cols_vis.ping {
                        row.col(|ui| { anim.paint(ui, row_idx, row_key, |ui| {
                            paint_row_bg(ui, &mut painted_row_bg);
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 4.0;
                                if r.port_alive == Some(true) {
                                    ui.label(
                                        RichText::new("♥")
                                            .size(13.0)
                                            .color(Color32::from_rgb(244, 63, 94)),
                                    )
                                    .on_hover_text(crate::i18n::tr("monitor.default.live_relay_port_reachable"));
                                }
                                // Measured for entry (guard) relays only.
                                if !r.flags.contains(RouterFlags::GUARD) {
                                    ui.label(RichText::new("—").color(palette.text_secondary))
                                        .on_hover_text(crate::i18n::tr("monitor.relays.ping_entry_only"));
                                    return;
                                }
                                match (r.ping_ms, r.port_alive) {
                                    (Some(ms), _) => {
                                        ui.label(format!("{ms} ms"));
                                    }
                                    (None, Some(false)) => {
                                        ui.label("∞");
                                    }
                                    (None, Some(true)) => {}
                                    (None, None) => {
                                        ui.label("-");
                                    }
                                }
                            });
                        });
});
                    }
                    if cols_vis.flags || cols_vis.assign {
                        row.col(|ui| { anim.paint(ui, row_idx, row_key, |ui| {
                            paint_row_bg(ui, &mut painted_row_bg);
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 3.0;
                                let is_exc = has_list_fp(&p.lists.exclude_nodes, &r.fingerprint);
                                let is_en = has_list_fp(&p.lists.entry_nodes, &r.fingerprint);
                                let is_mid = has_list_fp(&p.lists.middle_nodes, &r.fingerprint);
                                let is_ex = has_list_fp(&p.lists.exit_nodes, &r.fingerprint);
                                let can_guard = r.flags.contains(RouterFlags::GUARD);
                                let can_mid = !r.is_bridge && !r.flags.contains(RouterFlags::BRIDGE);
                                let can_exit = r.flags.contains(RouterFlags::EXIT);
                                let row_id = Id::new(("relay_assign", &r.fingerprint));

                                if draw_list_assign_chip(ui, palette, row_id.with(0), 0, is_exc, true)
                                    .on_hover_text(crate::i18n::tr("monitor.default.exclude_list_excludenodes_tor_never_uses"))
                                    .clicked()
                                {
                                    toggle_list_fp(&mut p.lists.exclude_nodes, &r.fingerprint);
                                }
                                if ui
                                    .add_enabled_ui(guard_allowed && !is_exc && (can_guard || is_en), |ui| {
                                        if !guard_allowed {
                                            ui.multiply_opacity(0.45);
                                        }
                                        draw_list_assign_chip(
                                            ui,
                                            palette,
                                            row_id.with(1),
                                            1,
                                            !is_exc && is_en,
                                            guard_allowed && !is_exc && can_guard,
                                        )
                                        .on_hover_text(if !lists_mode_active {
                                            crate::i18n::tr("monitor.default.entry_list_assignment_unavailable")
                                        } else if p.use_bridges {
                                            crate::i18n::tr("monitor.default.bridges_enabled_entry_hop_always_bridge")
                                        } else if is_exc {
                                            crate::i18n::tr("monitor.default.exclude_list_other_assignments_disabled")
                                        } else if can_guard || is_en {
                                            crate::i18n::tr("monitor.default.entry_list_entrynodes_use_as_hop")
                                        } else {
                                            crate::i18n::tr("monitor.default.relay_cannot_guard")
                                        })
                                    })
                                    .inner
                                    .clicked()
                                {
                                    toggle_list_fp(&mut p.lists.entry_nodes, &r.fingerprint);
                                }
                                if ui
                                    .add_enabled_ui(lists_mode_active && !is_exc && (can_mid || is_mid), |ui| {
                                        if !lists_mode_active {
                                            ui.multiply_opacity(0.45);
                                        }
                                        draw_list_assign_chip(
                                            ui,
                                            palette,
                                            row_id.with(2),
                                            2,
                                            !is_exc && is_mid,
                                            lists_mode_active && !is_exc && can_mid,
                                        )
                                        .on_hover_text(if !lists_mode_active {
                                            crate::i18n::tr("monitor.default.middle_list_assignment_unavailable")
                                        } else if is_exc {
                                            crate::i18n::tr("monitor.default.exclude_list_other_assignments_disabled")
                                        } else if can_mid || is_mid {
                                            crate::i18n::tr("monitor.default.middle_list_middlenodes_use_as_hop")
                                        } else {
                                            crate::i18n::tr("monitor.default.bridge_relays_cannot_middle_relays")
                                        })
                                    })
                                    .inner
                                    .clicked()
                                {
                                    toggle_list_fp(&mut p.lists.middle_nodes, &r.fingerprint);
                                }
                                if ui
                                    .add_enabled_ui(lists_mode_active && !is_exc && (can_exit || is_ex), |ui| {
                                        if !lists_mode_active {
                                            ui.multiply_opacity(0.45);
                                        }
                                        draw_list_assign_chip(
                                            ui,
                                            palette,
                                            row_id.with(3),
                                            3,
                                            !is_exc && is_ex,
                                            lists_mode_active && !is_exc && can_exit,
                                        )
                                        .on_hover_text(if !lists_mode_active {
                                            crate::i18n::tr("monitor.default.exit_list_assignment_unavailable")
                                        } else if is_exc {
                                            crate::i18n::tr("monitor.default.exclude_list_other_assignments_disabled")
                                        } else if can_exit || is_ex {
                                            crate::i18n::tr("monitor.default.exit_list_exitnodes_use_as_last")
                                        } else {
                                            crate::i18n::tr("monitor.default.relay_cannot_exit")
                                        })
                                    })
                                    .inner
                                    .clicked()
                                {
                                    toggle_list_fp(&mut p.lists.exit_nodes, &r.fingerprint);
                                }

                                ui.add_space(4.0);
                                ui.add_enabled_ui(!is_exc, |ui| {
                                    draw_router_flag_badges(
                                        ui,
                                        palette,
                                        RouterFlags(r.flags.0 & !(RouterFlags::GUARD.0 | RouterFlags::EXIT.0)),
                                        r.ipv6.is_some(),
                                        r.is_bridge,
                                        r.port_alive == Some(true),
                                    );
                                });
                            });
                        });
});
                    }
                    if has_any_col {
                        let r_resp = row.response();
                        if !any_popup_open
                            && !pointer_dragging
                            && hover_pos.is_some_and(|pos| pos.x < body_clip.right() - 16.0 && r_resp.rect.contains(pos))
                        {
                            next_hovered_idx = Some(row_idx);
                        }
                        if !any_popup_open && jump_row_idx.is_none() && r_resp.clicked() {
                            let ctrl = tbl_ctx.input(|i| i.modifiers.ctrl || i.modifiers.command);
                            let mut sel_set = sel_fps_snapshot.clone();
                            if ctrl {
                                if is_sel {
                                    sel_set.remove(&r.fingerprint);
                                } else {
                                    sel_set.insert(r.fingerprint.clone());
                                }
                            } else {
                                sel_set.clear();
                                if !is_sel {
                                    sel_set.insert(r.fingerprint.clone());
                                }
                            }
                            if sel_set.contains(&r.fingerprint) {
                                *p.inspected_relay = Some(r.fingerprint.clone());
                            }
                            tbl_ctx.data_mut(|d| d.insert_temp(sel_id, sel_set));
                            tbl_ctx.request_repaint();
                        }
                        r_resp.context_menu(|ui| {
                            let target_routers: Vec<&RouterInfo> =
                                if sel_fps_snapshot.len() > 1 && sel_fps_snapshot.contains(&r.fingerprint) {
                                    filtered
                                        .iter()
                                        .copied()
                                        .filter(|x| sel_fps_snapshot.contains(&x.fingerprint))
                                        .collect()
                                } else {
                                    vec![r]
                                };
                            if ui.button(crate::i18n::tr("monitor.default.reset_filters")).clicked() {
                                *p.role = RelayRoleFilter::All;
                                *p.country_filter = "ALL".to_string();
                                *p.min_bw_mb = 0;
                                p.search_query.clear();
                                *p.flag_fast = false;
                                *p.flag_stable = false;
                                *p.flag_conflux = false;
                                tbl_ctx.data_mut(|d| {
                                    d.insert_temp::<(Option<RelaySortCol>, bool)>(
                                        Id::new("relay_sort_state"),
                                        (None, true),
                                    );
                                });
                                ui.close_menu();
                            }
                            ui.separator();
                            render_change_node_list_submenu(
                                ui,
                                r,
                                p.lists,
                                lists_mode_active,
                                guard_allowed,
                                p.on_lists_changed,
                            );
                            ui.separator();
                            render_relay_ops_submenu(
                                ui,
                                &target_routers,
                                p.on_scan_fps,
                            );
                        });
                    }
                        }
                    }
                });
            });
        let mut heading_rects: Vec<egui::Rect> = Vec::new();
        // Paint group headers after Table::body returns so vertical column dividers never cut through them.
        if !pending_group_headers.is_empty() {
            // AS groups: the number columns follow the name column, sized for most names
            // (85th percentile); the few longer names are shortened rather than pushing
            // every row's numbers far to the right.
            let as_name_w: Option<f32> = {
                let font = egui::FontId::proportional(13.5);
                let mut ws: Vec<f32> = display_rows
                    .iter()
                    .filter_map(|row| match row {
                        RelayDisplayRow::Group { title, .. } => title.split_once('\t').map(|(n, _)| n),
                        _ => None,
                    })
                    .map(|n| ui.fonts(|f| f.layout_no_wrap(n.to_string(), font.clone(), Color32::WHITE).size().x))
                    .collect();
                ws.sort_by(f32::total_cmp);
                (!ws.is_empty()).then(|| ws[(ws.len() * 85 / 100).min(ws.len() - 1)])
            };
            let grp_clip = body_clip.intersect(scroll_out.inner_rect);
            // A list wider than the window scrolls sideways: the headings keep to the part
            // in sight, with their arrow and numbers.
            let edge = ui.visuals().clip_rect_margin;
            let tbl_left = tbl_left.max(outer_clip.left() + edge);
            let row_right = (tbl_left + tbl_avail_w)
                .min(scroll_out.inner_rect.right() - 2.0)
                .min(outer_clip.right() - edge);
            // Behind them the list goes on to the very edge.
            let mask_right = (row_right + edge).min(scroll_out.inner_rect.right() - 2.0);
            let half_gap = ui.spacing().item_spacing.y * 0.5 + 1.0;
            if row_right > tbl_left + 16.0 {
                let p = ui.painter().with_clip_rect(grp_clip);
                // Mask gaps between adjacent collapsed group headers so no column divider ticks peek out
                for pair in pending_group_headers.windows(2) {
                    if pair[1].row_idx == pair[0].row_idx + 1 {
                        let gap_r = egui::Rect::from_min_max(
                            egui::pos2(tbl_left, pair[0].bottom - 1.0),
                            egui::pos2(mask_right, pair[1].top + 1.0),
                        );
                        p.rect_filled(gap_r, egui::CornerRadius::ZERO, palette.bg_card);
                    }
                }
                for g in pending_group_headers {
                    let mask_r = egui::Rect::from_min_max(
                        egui::pos2(tbl_left, g.top - 1.5),
                        egui::pos2(mask_right, g.bottom + 1.5),
                    );
                    p.rect_filled(mask_r, egui::CornerRadius::ZERO, palette.bg_card);
                    let row_r = egui::Rect::from_min_max(
                        egui::pos2(tbl_left, g.top),
                        egui::pos2(row_right, g.bottom),
                    );
                    let bg = if g.is_hov {
                        palette.bg_control_hover
                    } else {
                        palette.bg_control
                    };
                    p.rect_filled(row_r, egui::CornerRadius::same(6), bg);
                    let mut x = tbl_left + 12.0;
                    let cy = row_r.center().y;
                    if let Some(ref ccode) = g.cc {
                        let f_rect = egui::Rect::from_min_size(
                            egui::pos2(x, cy - 6.0),
                            egui::vec2(18.0, 12.0),
                        );
                        paint_country_flag(&p, f_rect, ccode);
                        x += 24.0;
                    }
                    // A click toggles it; the column dividers behind it are switched off by
                    // `cover_dividers`.
                    heading_rects.push(row_r.expand2(egui::vec2(0.0, half_gap)).intersect(grp_clip));
                    let hdr_resp = ui.interact(row_r, Id::new(("relay_group_hdr", &g.key)), egui::Sense::click_and_drag());
                    if hdr_resp.clicked() {
                        let mut set = ui
                            .ctx()
                            .data(|d| d.get_temp::<BTreeSet<String>>(toggled_groups_id))
                            .unwrap_or_default();
                        let tk = group_toggle_key(&g.key);
                        if !set.remove(tk) {
                            set.insert(tk.to_string());
                        }
                        ui.ctx().data_mut(|d| d.insert_temp(toggled_groups_id, set));
                        ui.ctx().request_repaint();
                    }
                    let font = egui::FontId::proportional(13.5);
                    if g.title.contains('\t') {
                        // Columns (AS groups): name, share, rank, relay count, the numbers
                        // right-aligned in their columns. The name column is as wide as
                        // most names; longer ones end in "…" (full name on hover).
                        let parts: Vec<&str> = g.title.split('\t').collect();
                        let count = format!("({})", g.count);
                        let mut cells: Vec<(&str, Color32)> =
                            parts[1..].iter().map(|t| (*t, palette.text_primary)).collect();
                        cells.push((count.as_str(), palette.text_secondary));
                        let col_ws = [140.0_f32, 120.0, 60.0];
                        let cols_w: f32 = (0..cells.len()).map(|i| col_ws.get(i).copied().unwrap_or(60.0)).sum();
                        let max_name = (row_right - 34.0 - cols_w - x).max(40.0);
                        let name_w = as_name_w.map_or(max_name, |w| (w + 16.0).min(max_name).max(160.0_f32.min(max_name)));
                        let mut right = x + name_w;
                        for (i, (cell, col)) in cells.iter().enumerate() {
                            right += col_ws.get(i).copied().unwrap_or(60.0);
                            let gal = p.layout_no_wrap((*cell).to_string(), font.clone(), *col);
                            p.galley(egui::pos2(right - gal.size().x, cy - gal.size().y * 0.5), gal, *col);
                        }
                        let mut job = egui::text::LayoutJob::single_section(
                            parts[0].to_string(),
                            egui::TextFormat::simple(font.clone(), palette.text_primary),
                        );
                        job.wrap = egui::text::TextWrapping {
                            max_width: name_w - 12.0,
                            max_rows: 1,
                            break_anywhere: true,
                            overflow_character: Some('…'),
                        };
                        let name_g = p.fonts(|f| f.layout_job(job));
                        let full_w = p.layout_no_wrap(parts[0].to_string(), font.clone(), palette.text_primary).size().x;
                        p.galley(egui::pos2(x, cy - name_g.size().y * 0.5), name_g, palette.text_primary);
                        if full_w > name_w - 12.0 + 0.5 {
                            hdr_resp.outer_tip(parts[0]);
                        }
                    } else {
                        let g_galley = p.layout_no_wrap(
                            format!("{}  ({})", g.title, g.count),
                            font,
                            palette.text_primary,
                        );
                        p.galley(
                            egui::pos2(x, cy - g_galley.size().y * 0.5),
                            g_galley,
                            palette.text_primary,
                        );
                    }
                    let g_exp_t = crate::motion::spring_bool(
                        ui.ctx(),
                        Id::new(("sg_grp_exp", g.title)),
                        g.expanded,
                    );
                    crate::motion::paint_morph_chevron(
                        &p,
                        egui::pos2(row_right - 14.0, cy),
                        4.0,
                        2.0,
                        g_exp_t,
                        palette.text_secondary,
                    );
                }
            }
        }
        ui.data_mut(|d| d.insert_temp(headings_id, heading_rects));
        if next_hovered_idx != prev_hovered_idx {
            ui.ctx().data_mut(|d| d.insert_temp(hover_row_id, next_hovered_idx));
            ui.ctx().request_repaint();
        }
        });
        // Resize handle: drag to make the list taller or shorter.
        let resp = resize_grip(ui, palette).on_hover_text(crate::i18n::tr("monitor.relays.list_resize_tip"));
        if resp.dragged() {
            let h = (table_h + resp.drag_delta().y).clamp(200.0, 4000.0);
            ui.ctx().data_mut(|d| d.insert_persisted(list_h_id, h));
        }
        if resp.double_clicked() {
            ui.ctx().data_mut(|d| d.remove::<f32>(list_h_id));
        }
    });
    mode_slide.end(ui);
}

/// Recommendation criteria (thresholds dialog + toggles), shared by the Relays page and
/// the Node selection strategy page. Returns true when something changed.
/// `show_country_toggle` is false where the strategy decides the countries itself.
pub fn render_recommend_criteria(
    ui: &mut Ui,
    palette: &FluentPalette,
    t: &Texts,
    scanner: &mut ScannerConfig,
    lists: &ListsConfig,
    show_country_toggle: bool,
) -> bool {
    let mut changed_any = false;
    ui.label(
        RichText::new(crate::i18n::tr(
            "monitor.relays.how_relays_picked_start_from_every",
        ))
        .size(12.0)
        .color(palette.text_secondary),
    );
    ui.add_space(4.0);
    let prio_lbl = match scanner.auto_select_priority {
        AutoSelectPriority::Balanced => crate::i18n::tr("monitor.relays.balanced_weight_latency"),
        AutoSelectPriority::Weight => crate::i18n::tr("monitor.relays.high_bandwidth_first"),
        AutoSelectPriority::Ping => crate::i18n::tr("monitor.relays.low_latency_first"),
        AutoSelectPriority::Random => crate::i18n::tr("monitor.relays.random_spread"),
    };
    let pick_lbl = if scanner.auto_select_percent > 0 {
        crate::trf!(
            "monitor.relays.pick_percent",
            pct = scanner.auto_select_percent,
            min = scanner.auto_select_count
        )
    } else {
        crate::trf!("monitor.relays.pick_fixed", n = scanner.auto_select_count)
    };
    let dlg_open = Id::new("relay_sg_dlg_open");
    let dlg_draft = Id::new("relay_sg_dlg_draft");
    let as_lbl = if scanner.safe_group_max_as_weight_pct > 0.0 {
        crate::trf!("monitor.relays.as_cap_on", p = format!("{:.1}", scanner.safe_group_max_as_weight_pct))
    } else {
        crate::i18n::tr("monitor.relays.as_cap_off").to_string()
    };
    let summary = format!(
        "{} · {as_lbl}",
        crate::trf!(
            "monitor.relays.weight_kb_s_ping_ms_min",
            a0 = scanner.auto_select_min_weight_kb,
            a1 = scanner.auto_select_max_ping_ms,
            a2 = scanner.safe_group_min_version,
            a3 = scanner.safe_group_min_uptime_pct,
            a4 = pick_lbl,
            prio_lbl = prio_lbl
        )
    );
    if fluent_setting_edit_row(
        ui,
        palette,
        Id::new("relay_sg_edit_btn"),
        crate::i18n::tr("monitor.relays.recommendation_thresholds"),
        &summary,
        crate::i18n::tr("monitor.relays.edit"),
    ) {
        ui.ctx().data_mut(|d| {
            d.insert_temp(dlg_open, true);
            d.insert_temp(
                dlg_draft,
                (
                    scanner.auto_select_min_weight_kb.to_string(),
                    scanner.auto_select_max_ping_ms.to_string(),
                    scanner.auto_select_count.to_string(),
                    scanner.auto_select_priority,
                    scanner.safe_group_min_version.clone(),
                    scanner.safe_group_min_uptime_pct.to_string(),
                    scanner.auto_select_percent.to_string(),
                    format!("{}", scanner.safe_group_max_as_weight_pct),
                ),
            );
        });
    }
    if ui
        .ctx()
        .data(|d| d.get_temp::<bool>(dlg_open))
        .unwrap_or(false)
    {
        let mut draft = ui.ctx().data(|d| {
            d.get_temp::<CriteriaDraft>(dlg_draft)
                .unwrap_or_else(|| {
                    (
                        scanner.auto_select_min_weight_kb.to_string(),
                        scanner.auto_select_max_ping_ms.to_string(),
                        scanner.auto_select_count.to_string(),
                        scanner.auto_select_priority,
                        scanner.safe_group_min_version.clone(),
                        scanner.safe_group_min_uptime_pct.to_string(),
                        scanner.auto_select_percent.to_string(),
                        format!("{}", scanner.safe_group_max_as_weight_pct),
                    )
                })
        });
        let mut close = false;
        let mut commit = false;
        fluent_content_dialog(
            ui.ctx(),
            palette,
            Id::new("relay_sg_edit_dlg"),
            crate::i18n::tr("monitor.relays.edit_recommendation_thresholds"),
            460.0,
            |ui| {
                ui.label(RichText::new(t.lbl_min_weight_kb).size(13.0));
                fluent_text_edit(
                    ui,
                    palette,
                    &mut draft.0,
                    "1000",
                    false,
                    ui.available_width(),
                );
                ui.add_space(8.0);
                ui.label(RichText::new(t.lbl_max_ping).size(13.0));
                fluent_text_edit(
                    ui,
                    palette,
                    &mut draft.1,
                    "800",
                    false,
                    ui.available_width(),
                );
                ui.add_space(8.0);
                ui.label(
                    RichText::new(crate::i18n::tr("monitor.relays.minimum_tor_version_e_g_0"))
                        .size(13.0),
                );
                fluent_text_edit(
                    ui,
                    palette,
                    &mut draft.4,
                    "0.4.8.0",
                    false,
                    ui.available_width(),
                );
                ui.add_space(8.0);
                ui.label(
                    RichText::new(crate::i18n::tr(
                        "monitor.relays.minimum_1_month_uptime_onionoo_0",
                    ))
                    .size(13.0),
                );
                fluent_text_edit(ui, palette, &mut draft.5, "85", false, ui.available_width());
                ui.add_space(8.0);
                ui.label(RichText::new(crate::i18n::tr("monitor.relays.as_cap_label")).size(13.0))
                    .on_hover_text(crate::i18n::tr("monitor.relays.as_cap_tip"));
                fluent_text_edit(ui, palette, &mut draft.7, "0", false, ui.available_width());
                ui.add_space(8.0);
                ui.label(
                    RichText::new(crate::i18n::tr("monitor.relays.pick_percent_label")).size(13.0),
                );
                fluent_text_edit(ui, palette, &mut draft.6, "20", false, ui.available_width());
                ui.add_space(8.0);
                ui.label(
                    RichText::new(crate::i18n::tr("monitor.relays.pick_min_label")).size(13.0),
                );
                fluent_text_edit(ui, palette, &mut draft.2, "10", false, ui.available_width());
                ui.add_space(8.0);
                ui.label(RichText::new(t.lbl_priority).size(13.0));
                let ap = [
                    (AutoSelectPriority::Balanced, t.ap_balanced),
                    (AutoSelectPriority::Weight, t.ap_weight),
                    (AutoSelectPriority::Ping, t.ap_ping),
                    (AutoSelectPriority::Random, t.ap_random),
                ];
                fluent_dropdown(
                    ui,
                    palette,
                    Id::new("relay_sg_prio_dd"),
                    &mut draft.3,
                    &ap,
                    ui.available_width(),
                );
            },
            |ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if fluent_button(
                        ui,
                        palette,
                        Id::new("relay_sg_dlg_cancel"),
                        t.btn_cancel,
                        120.0,
                    )
                    .clicked()
                    {
                        close = true;
                    }
                    if fluent_primary_button(
                        ui,
                        palette,
                        Id::new("relay_sg_dlg_save"),
                        t.btn_save,
                        120.0,
                    )
                    .clicked()
                    {
                        commit = true;
                        close = true;
                    }
                });
            },
        );
        ui.ctx().data_mut(|d| {
            d.insert_temp(dlg_draft, draft.clone());
            if close {
                d.insert_temp(dlg_open, false);
            }
        });
        if commit {
            if let Ok(v) = draft.0.trim().parse::<u32>() {
                scanner.auto_select_min_weight_kb = v.min(500_000);
            }
            if let Ok(v) = draft.1.trim().parse::<u32>() {
                scanner.auto_select_max_ping_ms = v.clamp(50, 10_000);
            }
            if let Ok(v) = draft.2.trim().parse::<usize>() {
                scanner.auto_select_count = v.clamp(1, 50);
            }
            if let Ok(v) = draft.6.trim().parse::<u8>() {
                scanner.auto_select_percent = v.min(100);
            }
            scanner.auto_select_priority = draft.3;
            scanner.safe_group_min_version = draft.4.trim().to_string();
            if let Ok(v) = draft.5.trim().parse::<u8>() {
                scanner.safe_group_min_uptime_pct = v.min(100);
            }
            if let Ok(v) = draft.7.trim().trim_end_matches('%').parse::<f32>() {
                scanner.safe_group_max_as_weight_pct = if v.is_finite() { v.clamp(0.0, 100.0) } else { 0.0 };
            }
            changed_any = true;
        }
    }

    let mut changed = false;
    changed |= fluent_setting_toggle_row(
        ui,
        palette,
        &mut scanner.auto_select_stable_only,
        t.tog_as_stable,
    )
    .help(crate::i18n::tr(
        "monitor.relays.only_recommend_relays_stable_flag_long",
    ))
    .changed();
    if show_country_toggle {
        let any_cc = !ListsConfig::countries_in(&lists.entry_nodes).is_empty()
            || !ListsConfig::countries_in(&lists.middle_nodes).is_empty()
            || !ListsConfig::countries_in(&lists.exit_nodes).is_empty();
        changed |= fluent_setting_toggle_row(
            ui,
            palette,
            &mut scanner.auto_select_filter_countries_only,
            crate::i18n::tr("monitor.relays.pick_only_from_countries_each_list"),
        )
        .help(if any_cc {
            crate::i18n::tr("monitor.relays.entry_middle_exit_recommendations_come_only")
        } else {
            crate::i18n::tr("monitor.relays.lists_contain_no_entries_so_relays")
        })
        .changed();
    }
    changed |= fluent_setting_toggle_row(
        ui,
        palette,
        &mut scanner.auto_select_unique_only,
        crate::i18n::tr("monitor.relays.spread_across_16_subnets_as_families"),
    )
    .help(crate::i18n::tr(
        "monitor.relays.group_never_contains_two_relays_same",
    ))
    .changed();
    changed |= fluent_setting_toggle_row(
        ui,
        palette,
        &mut scanner.auto_select_with_ping_only,
        t.tog_as_with_ping,
    )
    .help(crate::i18n::tr(
        "monitor.relays.only_recommend_relays_whose_latency_has",
    ))
    .changed();
    changed |= fluent_setting_toggle_row(
        ui,
        palette,
        &mut scanner.auto_select_middle_without_dir,
        t.tog_as_mid_nodir,
    )
    .help(crate::i18n::tr(
        "monitor.relays.pick_middle_relays_without_directory_service",
    ))
    .changed();
    changed |= fluent_setting_toggle_row(
        ui,
        palette,
        &mut scanner.auto_select_conflux_only,
        t.tog_as_conflux,
    )
    .help(crate::i18n::tr(
        "monitor.relays.only_recommend_relays_support_conflux",
    ))
    .changed();
    if changed {
        changed_any = true;
    }
    changed_any
}

/// What the node data card asked for; handled by the app after drawing.
#[derive(Default, Clone, Debug)]
pub struct NodeMeasureActions {
    pub scan_mode: Option<ScanMode>,
    pub ping_now: bool,
    pub alive_now: bool,
    pub stop_scan: bool,
    pub clear_dns: bool,
    pub clear_ping_cache: bool,
    pub drop_guards: bool,
    /// `DROPTIMEOUTS`: forget the learned circuit build timeout.
    pub drop_timeouts: bool,
    pub reset_guards_kind: Option<GuardResetKind>,
}

pub struct NodeMeasureParams<'a> {
    pub t: &'a Texts,
    pub scan_in_progress: bool,
    pub scan_done: usize,
    pub scan_total: usize,
    pub scan_label: &'a str,
    /// False while bridges are used and direct relay scans are not allowed.
    pub scan_allowed: bool,
    pub actions: &'a mut NodeMeasureActions,
}

/// Relay scan menu button (or progress bar + stop button while scanning),
/// embedded directly into the Relays header card beside the view switcher.
fn render_scan_menu_controls(
    ui: &mut Ui,
    palette: &FluentPalette,
    p: &mut NodeMeasureParams<'_>,
) {
    if p.scan_in_progress {
        let frac = if p.scan_total > 0 {
            (p.scan_done as f32 / p.scan_total as f32).clamp(0.0, 1.0)
        } else {
            0.0
        };
        ui.label(
            RichText::new(p.scan_label)
                .size(12.5)
                .color(palette.text_secondary),
        );
        ui.add(
            egui::ProgressBar::new(frac)
                .desired_width(180.0)
                .text(format!(
                    "{}% ({}/{})",
                    (frac * 100.0).round() as u32,
                    p.scan_done,
                    p.scan_total
                )),
        );
        if draw_flat_tool_button(
            ui,
            palette,
            Id::new("relay_stop_scan_btn"),
            ToolIcon::RedX,
            p.t.btn_stop_scan,
            true,
            13.5,
        )
        .clicked()
        {
            p.actions.stop_scan = true;
        }
    } else {
        let scan_popup_id = Id::new("relay_scan_popup");
        let scan_resp = ui
            .add_enabled_ui(p.scan_allowed, |ui| {
                draw_flat_menu_button(
                    ui,
                    palette,
                    Id::new("relay_scan_menu_btn"),
                    ToolIcon::Scan,
                    crate::i18n::tr("monitor.relays.start_scan"),
                    13.5,
                    ui.memory(|m| m.is_popup_open(scan_popup_id)),
                )
            })
            .inner;
        let scan_resp = if p.scan_allowed {
            scan_resp
        } else {
            scan_resp.on_disabled_hover_text(crate::i18n::tr(
                "monitor.relays.bridges_enabled_scanning_public_relays_would",
            ))
        };
        if scan_resp.clicked() {
            ui.memory_mut(|m| m.toggle_popup(scan_popup_id));
        }
        fluent_popup_below(ui, palette, scan_popup_id, &scan_resp, 300.0, |ui| {
            type ScanItem<'a> = (&'a str, &'a str, u8);
            let groups: [(&str, &str, Vec<ScanItem>); 2] = [
                (
                    crate::i18n::tr("monitor.relays.scan_group_full"),
                    crate::i18n::tr("monitor.relays.scan_group_full_tip"),
                    vec![("🛡", crate::i18n::tr("monitor.relays.scan_full_guards"), 1)],
                ),
                (
                    crate::i18n::tr("monitor.relays.scan_group_in_use"),
                    crate::i18n::tr("monitor.relays.scan_group_in_use_tip"),
                    vec![
                        ("✔", crate::i18n::tr("monitor.relays.scan_in_use_alive"), 3),
                        ("⏱", crate::i18n::tr("monitor.relays.scan_in_use_ping"), 4),
                        ("📶", crate::i18n::tr("monitor.relays.scan_in_use_both"), 5),
                    ],
                ),
            ];
            for (gi, (title, tip, items)) in groups.into_iter().enumerate() {
                if gi > 0 {
                    ui.add_space(4.0);
                    ui.separator();
                }
                ui.add_space(2.0);
                crate::widgets::title_hint(ui, palette, title, 12.0, true, tip);
                ui.add_space(2.0);
                for (icon, label, kind) in items {
                    if fluent_menu_item(
                        ui,
                        palette,
                        scan_popup_id.with(kind),
                        colored_icon_text(
                            icon,
                            palette.text_secondary,
                            label,
                            palette.text_primary,
                        ),
                    )
                    .clicked()
                    {
                        match kind {
                            1 => p.actions.scan_mode = Some(ScanMode::Guards),
                            3 => p.actions.alive_now = true,
                            4 => p.actions.ping_now = true,
                            _ => p.actions.scan_mode = Some(ScanMode::InUse),
                        }
                        ui.memory_mut(|m| m.close_popup());
                    }
                }
            }
        });
    }
}

/// Onionoo relay data: state of the complete relay list, manual update and the
/// automatic update setting (Network › Relay scanning).
#[derive(Debug, Clone, Default)]
pub struct OnionooView {
    pub enable: bool,
    pub running: bool,
    pub via_tor: bool,
    /// Last complete list (unix time, 0 = never).
    pub last_update_unix: u64,
    /// Relays with data that the recommendations use.
    pub enriched: usize,
    pub list_count: usize,
    pub bytes: u64,
    pub error: Option<String>,
    /// The uptime part of the last download failed (details still loaded).
    pub uptime_error: Option<String>,
    pub auto_update: bool,
    pub update_hours: u32,
    pub new_unix: u64,
    pub new_count: usize,
    /// Bytes received by the last incremental update.
    pub new_wire_bytes: u64,
    /// Unpacked size of the last incremental update.
    pub new_bytes: u64,
    /// Days between automatic complete downloads.
    pub full_refresh_days: u32,
    /// The running download is the uptime starting data.
    pub running_uptime: bool,
    /// Uptime starting data: automatic refresh, bytes received / unpacked, and the
    /// observed hours that make a refresh unnecessary.
    pub uptime_auto: bool,
    pub uptime_wire_bytes: u64,
    pub uptime_bytes: u64,
    pub uptime_min_hours: usize,
    /// Live progress of the running download.
    pub progress: Option<tcp_core::metrics::OnionooProgressSnapshot>,
    /// Seconds since the running download started.
    pub elapsed_secs: u64,
    /// Bytes received on the network for the last complete list (compressed).
    pub wire_bytes: u64,
    /// Last complete uptime download (0 = never) and days between uptime downloads.
    pub uptime_unix: u64,
    /// Hours of the last 30 days with a recorded consensus.
    pub uptime_observed_hours: usize,
    /// Picks or the advanced pages are in use (only then the list is downloaded
    /// automatically).
    pub in_use: bool,
    /// Families come from Tor's own directory data (relays covered).
    pub family_from_tor: Option<usize>,
}

#[derive(Debug, Default)]
pub struct OnionooActions {
    /// Download the complete relay list now.
    pub sync: bool,
    /// Download the relays first seen since the last update now (incremental).
    pub sync_incr: bool,
    /// Relay data: automatic updates on/off and the incremental interval (hours).
    pub auto: Option<(bool, u32)>,
    /// Days between complete list downloads.
    pub full_days: Option<u32>,
    /// Download the uptime starting data now.
    pub sync_uptime: bool,
    /// Uptime starting data: automatic monthly refresh on/off.
    pub uptime_auto: Option<bool>,
}

pub fn render_onionoo_manager(
    ui: &mut Ui,
    palette: &FluentPalette,
    v: &OnionooView,
    a: &mut OnionooActions,
) {
    // Three parts: overview / relay data (incremental + complete list) / uptime
    // starting data; each update has its own switch, schedule, state and button.
    let fmt = |t: u64| tcp_core::clock::format_local_unix(t as i64, "%Y-%m-%d %H:%M").unwrap_or_default();
    let fmt_short = |t: u64| tcp_core::clock::format_local_unix(t as i64, "%m-%d %H:%M").unwrap_or_default();
    let key_w = [
        "strategy.data.k_state",
        "strategy.data.k_content",
        "strategy.data.k_family",
        "strategy.data.k_full",
        "strategy.data.k_incr",
        "strategy.data.k_base",
    ]
    .iter()
    .map(|k| {
        ui.painter()
            .layout_no_wrap(
                crate::i18n::tr(k).to_string(),
                egui::FontId::proportional(12.5),
                palette.text_secondary,
            )
            .size()
            .x
    })
    .fold(0.0_f32, f32::max)
    .ceil()
        + 6.0;
    let kv = |ui: &mut Ui, k: &str, val: String, c: egui::Color32| {
        ui.horizontal_top(|ui| {
            ui.allocate_ui_with_layout(
                egui::vec2(key_w, 18.0),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.set_min_width(key_w);
                    ui.label(RichText::new(k).size(12.5).color(palette.text_secondary));
                },
            );
            ui.add(egui::Label::new(RichText::new(val).size(12.5).color(c)).wrap());
        });
    };
    // Toggle only as wide as its label, so the "?" mark sits right after the text.
    let compact_toggle = |ui: &mut Ui, on: &mut bool, label: &str| -> egui::Response {
        let lw = ui.painter().layout_no_wrap(label.to_string(), egui::FontId::proportional(14.0), palette.text_primary).size().x;
        ui.allocate_ui(egui::vec2(50.0 + lw + 4.0, 26.0), |ui| crate::widgets::fluent_toggle(ui, palette, on, label)).inner
    };
    // Section title with its own "Update now" button on the right.
    let section = |ui: &mut Ui, title: &str, id: &str, enabled: bool, tip: &str| -> bool {
        let mut clicked = false;
        ui.horizontal(|ui| {
            ui.label(RichText::new(title).strong().size(14.0).color(palette.text_primary));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add_enabled_ui(enabled, |ui| {
                    clicked = fluent_button(ui, palette, Id::new(id), crate::i18n::tr("strategy.data.update_now"), 120.0)
                        .on_hover_text(tip)
                        .clicked();
                });
            });
        });
        clicked
    };
    let divider = |ui: &mut Ui| {
        ui.add_space(6.0);
        fluent_card_divider(ui, palette);
        ui.add_space(6.0);
    };
    let route_tip = if v.via_tor {
        crate::i18n::tr("strategy.data.update_tip_tor")
    } else {
        crate::i18n::tr("strategy.data.update_tip_direct")
    };
    let uptime_stage = v.running && v.running_uptime;

    // ── 1. Overview ────────────────────────────────────────────────────────────────
    crate::widgets::fluent_section_heading(ui, palette, crate::i18n::tr("strategy.data.onionoo"));
    let (state, col) = if !v.enable {
        (crate::i18n::tr("strategy.data.onionoo_off").to_string(), palette.text_secondary)
    } else if v.running {
        ui.ctx().request_repaint_after(std::time::Duration::from_millis(500));
        (crate::i18n::tr("strategy.data.state_running").to_string(), palette.accent)
    } else if v.last_update_unix == 0 {
        (crate::i18n::tr("strategy.data.onionoo_never").to_string(), palette.text_secondary)
    } else {
        (crate::i18n::tr("strategy.data.state_ok").to_string(), palette.status_ok)
    };
    kv(ui, crate::i18n::tr("strategy.data.k_state"), state, col);
    if v.last_update_unix > 0 {
        kv(
            ui,
            crate::i18n::tr("strategy.data.k_content"),
            crate::trf!("strategy.data.v_content", n = v.list_count, used = v.enriched),
            palette.text_primary,
        );
    }
    let (ftxt, fcol) = match v.family_from_tor {
        Some(n) => (crate::trf!("strategy.data.family_tor", n = n), palette.status_ok),
        None => (crate::i18n::tr("strategy.data.family_onionoo").to_string(), palette.text_secondary),
    };
    kv(ui, crate::i18n::tr("strategy.data.k_family"), ftxt, fcol);
    if v.enable && !v.in_use {
        ui.add(
            egui::Label::new(RichText::new(crate::i18n::tr("strategy.data.not_in_use")).size(12.0).color(palette.text_secondary))
                .wrap(),
        );
    }

    // ── 2. Relay data ──────────────────────────────────────────────────────────────
    divider(ui);
    // Title with an "Update now" menu: incremental (needs a complete list) or complete.
    ui.horizontal(|ui| {
        ui.label(RichText::new(crate::i18n::tr("strategy.data.sec_relays")).strong().size(14.0).color(palette.text_primary));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let popup_id = Id::new("sg_sync_onionoo_menu");
            let resp = ui
                .add_enabled_ui(v.enable && !v.running, |ui| {
                    fluent_button(ui, palette, Id::new("sg_sync_onionoo_btn"), crate::i18n::tr("strategy.data.update_menu"), 120.0)
                })
                .inner;
            if ui.is_rect_visible(resp.rect) {
                let open = ui.memory(|m| m.is_popup_open(popup_id));
                let open_t = crate::motion::spring_bool(ui.ctx(), popup_id.with("chev"), open);
                crate::motion::paint_morph_chevron(
                    ui.painter(),
                    egui::pos2(resp.rect.right() - 14.0, resp.rect.center().y),
                    4.0,
                    2.0,
                    open_t,
                    palette.text_secondary,
                );
            }
            if resp.clicked() {
                ui.memory_mut(|m| m.toggle_popup(popup_id));
            }
            crate::widgets::fluent_popup_below(ui, palette, popup_id, &resp, 220.0, |ui| {
                let item = |ui: &mut Ui, key: &'static str, enabled: bool| -> egui::Response {
                    let color = if enabled { palette.text_primary } else { palette.text_secondary.gamma_multiply(0.55) };
                    let mut job = egui::text::LayoutJob::default();
                    job.append(
                        crate::i18n::tr(key),
                        0.0,
                        egui::TextFormat { font_id: egui::FontId::proportional(13.0), color, ..Default::default() },
                    );
                    ui.add_enabled_ui(enabled, |ui| crate::widgets::fluent_menu_item(ui, palette, popup_id.with(key), job)).inner
                };
                let has_full = v.last_update_unix > 0;
                let incr = item(ui, "strategy.data.menu_incr", has_full);
                let incr = if has_full {
                    incr.on_hover_text(crate::trf!("strategy.data.update_incr_tip", route = route_tip))
                } else {
                    incr.on_disabled_hover_text(crate::i18n::tr("strategy.data.incr_needs_full"))
                };
                if incr.clicked() {
                    a.sync_incr = true;
                    ui.memory_mut(|m| m.close_popup());
                }
                let full = item(ui, "strategy.data.menu_full", true)
                    .on_hover_text(crate::trf!("strategy.data.update_full_tip", route = route_tip));
                if full.clicked() {
                    a.sync = true;
                    ui.memory_mut(|m| m.close_popup());
                }
            });
        });
    });
    // This part's own state.
    let (st, sc) = if v.running && !uptime_stage {
        let text = match v.progress {
            Some(pr) => crate::trf!("strategy.data.progress_details", size = format_bytes(pr.wire_bytes), secs = v.elapsed_secs),
            None => crate::i18n::tr("strategy.data.state_running").to_string(),
        };
        (text, palette.accent)
    } else if let Some(e) = v.error.as_deref() {
        (crate::trf!("strategy.data.state_failed", e = e), palette.status_warn)
    } else if v.last_update_unix == 0 {
        (crate::i18n::tr("strategy.data.onionoo_never").to_string(), palette.text_secondary)
    } else {
        (crate::i18n::tr("strategy.data.state_ok").to_string(), palette.status_ok)
    };
    kv(ui, crate::i18n::tr("strategy.data.k_state"), st, sc);
    if v.running && !uptime_stage {
        ui.add(egui::ProgressBar::new(0.0).desired_height(4.0).animate(true));
    }
    let full = if v.last_update_unix > 0 {
        crate::trf!(
            "strategy.data.v_full",
            when = fmt(v.last_update_unix),
            size = format_bytes(if v.bytes > 0 { v.bytes } else { v.wire_bytes })
        )
    } else {
        crate::i18n::tr("strategy.data.v_incr_none").to_string()
    };
    kv(ui, crate::i18n::tr("strategy.data.k_full"), full, palette.text_primary);
    let incr = if v.new_unix > 0 {
        crate::trf!(
            "strategy.data.v_incr",
            when = fmt(v.new_unix),
            n = v.new_count,
            size = format_bytes(if v.new_bytes > 0 { v.new_bytes } else { v.new_wire_bytes })
        )
    } else {
        crate::i18n::tr("strategy.data.v_incr_none").to_string()
    };
    kv(ui, crate::i18n::tr("strategy.data.k_incr"), incr, palette.text_primary);
    ui.add_space(4.0);
    // Automatic updates can be set only once a complete list exists (downloaded by
    // hand, or because the picks or an advanced feature needed it); before that the
    // switch shows off and cannot be changed.
    let can_auto = v.enable && v.last_update_unix > 0;
    crate::reflow::wrapped(ui, |ui| {
        let mut auto = v.auto_update && can_auto;
        let mut hours = v.update_hours;
        let mut days = v.full_refresh_days;
        ui.add_enabled_ui(can_auto, |ui| {
            let resp = compact_toggle(ui, &mut auto, crate::i18n::tr("strategy.data.auto_update"))
                .help(crate::trf!("strategy.data.auto_update_tip", days = v.full_refresh_days))
                .on_disabled_hover_text(crate::i18n::tr("strategy.data.auto_needs_full"));
            if resp.changed() {
                a.auto = Some((auto, hours));
            }
        });
        ui.add_space(28.0);
        const DD_W: f32 = 170.0;
        let wrap_before_dd = |ui: &mut Ui, opts: &[(u32, &str)], current: u32| {
            let text = opts.iter().find(|(v, _)| *v == current).map_or("", |(_, s)| *s);
            let w = crate::widgets::dropdown_width(ui, text, DD_W);
            crate::widgets::wrap_before(ui, w);
        };
        let opts = [
            (6u32, crate::i18n::tr("strategy.data.every_6h")),
            (12u32, crate::i18n::tr("strategy.data.every_12h")),
            (24u32, crate::i18n::tr("strategy.data.every_24h")),
        ];
        wrap_before_dd(ui, &opts, hours);
        ui.add_enabled_ui(can_auto && auto, |ui| {
            if crate::widgets::fluent_dropdown(ui, palette, Id::new("onionoo_hours_dd"), &mut hours, &opts, DD_W) {
                a.auto = Some((auto, hours));
            }
        });
        let dopts = [
            (3u32, crate::i18n::tr("strategy.data.full_every_3d")),
            (7u32, crate::i18n::tr("strategy.data.full_every_7d")),
            (14u32, crate::i18n::tr("strategy.data.full_every_14d")),
            (30u32, crate::i18n::tr("strategy.data.full_every_30d")),
        ];
        wrap_before_dd(ui, &dopts, days);
        ui.add_enabled_ui(can_auto && auto, |ui| {
            if crate::widgets::fluent_dropdown(ui, palette, Id::new("onionoo_full_days_dd"), &mut days, &dopts, DD_W) {
                a.full_days = Some(days);
            }
        });
    });
    if can_auto && v.auto_update {
        let incr_at = v.last_update_unix.max(v.new_unix) + u64::from(v.update_hours) * 3600;
        let full_at = v.last_update_unix + u64::from(v.full_refresh_days) * 86_400;
        let next = crate::trf!("strategy.data.next_both", incr = fmt_short(incr_at.min(full_at)), full = fmt_short(full_at));
        ui.label(RichText::new(next).size(12.0).color(palette.text_secondary));
    }

    // ── 3. Uptime ──────────────────────────────────────────────────────────────────
    divider(ui);
    if section(ui, crate::i18n::tr("strategy.data.sec_uptime"), "sg_sync_uptime_btn", v.enable && !v.running && v.last_update_unix > 0, &crate::trf!("strategy.data.update_uptime_tip", route = route_tip)) {
        a.sync_uptime = true;
    }
    let (ust, usc) = if uptime_stage {
        let text = match v.progress {
            Some(pr) => crate::trf!(
                "strategy.data.progress_uptime",
                page = pr.page,
                pages = pr.pages.max(pr.page),
                size = format_bytes(pr.wire_bytes),
                secs = v.elapsed_secs
            ),
            None => crate::i18n::tr("strategy.data.state_running").to_string(),
        };
        (text, palette.accent)
    } else if let Some(e) = v.uptime_error.as_deref() {
        (crate::trf!("strategy.data.uptime_failed", e = e), palette.status_warn)
    } else if v.uptime_unix == 0 {
        (crate::i18n::tr("strategy.data.uptime_base_none").to_string(), palette.text_secondary)
    } else {
        (crate::i18n::tr("strategy.data.uptime_state_ok").to_string(), palette.status_ok)
    };
    kv(ui, crate::i18n::tr("strategy.data.k_state"), ust, usc);
    if let Some(pr) = v.progress.filter(|_| uptime_stage) {
        let frac = pr.page.saturating_sub(1) as f32 / pr.pages.max(1) as f32;
        ui.add(egui::ProgressBar::new(frac.clamp(0.0, 1.0)).desired_height(4.0).animate(true));
    }
    let base = if v.uptime_unix > 0 && v.uptime_bytes == 0 && v.uptime_wire_bytes == 0 {
        // Downloaded by a version that did not record the sizes.
        crate::trf!("strategy.data.v_base_nosize", when = fmt(v.uptime_unix))
    } else if v.uptime_unix > 0 {
        crate::trf!(
            "strategy.data.v_base",
            when = fmt(v.uptime_unix),
            size = format_bytes(if v.uptime_bytes > 0 { v.uptime_bytes } else { v.uptime_wire_bytes })
        )
    } else {
        crate::i18n::tr("strategy.data.v_incr_none").to_string()
    };
    kv(ui, crate::i18n::tr("strategy.data.k_base"), base, palette.text_primary);
    ui.add_space(4.0);
    let plan = uptime_plan(v.uptime_observed_hours, v.uptime_min_hours, v.enable && v.uptime_auto, v.uptime_unix);
    uptime_progress(ui, palette, v.uptime_observed_hours, v.uptime_min_hours, plan);
    ui.add_space(4.0);
    crate::reflow::wrapped(ui, |ui| {
        // Settable once the starting data has been downloaded (by hand or for a feature).
        let can_auto = v.enable && v.uptime_unix > 0;
        let mut on = v.uptime_auto && can_auto;
        ui.add_enabled_ui(can_auto, |ui| {
            let resp = compact_toggle(ui, &mut on, crate::i18n::tr("strategy.data.uptime_auto"))
                .help(crate::i18n::tr("strategy.data.uptime_auto_tip"))
                .on_disabled_hover_text(crate::i18n::tr("strategy.data.uptime_auto_needs_base"));
            if resp.changed() {
                a.uptime_auto = Some(on);
            }
        });
    });
}

/// What happens to the uptime starting data, shown by the colour and icon of its bar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UptimePlan {
    /// Enough days observed: never downloaded again.
    Enough,
    /// Too few days observed: downloaded again at this time.
    UpdatesAt(u64),
    /// Too few days observed, but the automatic update is off.
    AutoOff,
    /// Too few days observed and nothing downloaded yet, so no update is planned.
    NoBase,
}

fn uptime_plan(observed_hours: usize, min_hours: usize, auto: bool, base_unix: u64) -> UptimePlan {
    if observed_hours >= min_hours {
        UptimePlan::Enough
    } else if base_unix == 0 {
        UptimePlan::NoBase
    } else if auto {
        UptimePlan::UpdatesAt(base_unix + 30 * 86_400)
    } else {
        UptimePlan::AutoOff
    }
}

/// Days with one decimal, rounded down: "7.0" only once seven days are complete.
fn observed_days_text(hours: usize) -> String {
    let tenths = hours * 10 / 24;
    format!("{}.{}", tenths / 10, tenths % 10)
}

/// Observed days as a bar, and below it whether they suffice and when the starting data
/// is updated.
fn uptime_progress(ui: &mut Ui, palette: &FluentPalette, observed_hours: usize, min_hours: usize, plan: UptimePlan) {
    let min = min_hours / 24;
    let grey = palette.text_secondary;
    let (col, icon, left, right) = match plan {
        UptimePlan::Enough => (
            palette.status_ok,
            ToolIcon::Check,
            crate::i18n::tr("strategy.data.uptime_enough").to_string(),
            Some((None, crate::i18n::tr("strategy.data.uptime_not_needed").to_string())),
        ),
        UptimePlan::UpdatesAt(t) => {
            let t = tcp_core::clock::format_local_unix(t as i64, "%m-%d %H:%M").unwrap_or_default();
            (
                palette.status_warn,
                ToolIcon::Refresh,
                crate::trf!("strategy.data.uptime_short_updates", min = min),
                Some((Some(ToolIcon::Calendar), crate::trf!("strategy.data.uptime_next_at", t = t))),
            )
        }
        UptimePlan::AutoOff => (
            grey,
            ToolIcon::Pause,
            crate::trf!("strategy.data.uptime_short_stays", min = min),
            Some((None, crate::i18n::tr("strategy.data.uptime_auto_off").to_string())),
        ),
        UptimePlan::NoBase => (grey, ToolIcon::Pause, crate::trf!("strategy.data.uptime_short", min = min), None),
    };
    const ICON_W: f32 = 20.0;
    let w = ui.available_width();
    let text = |s: String, size: f32, c: Color32| ui.painter().layout(s, egui::FontId::proportional(size), c, w - ICON_W);
    let name = text(crate::i18n::tr("strategy.data.k_observed").to_string(), 12.5, grey);
    let days = crate::trf!("strategy.data.v_observed", days = observed_days_text(observed_hours), min = min);
    let days = text(days, 12.5, palette.text_primary);
    let left = text(left, 12.5, col);
    let right = right.map(|(icon, s)| (icon, text(s, 12.5, grey)));
    let right_w = right.as_ref().map_or(0.0, |(icon, g)| g.size().x + if icon.is_some() { ICON_W } else { 0.0 });
    // Without room beside each other the planned time goes below.
    let below = right.is_some() && ICON_W + left.size().x + 16.0 + right_w > w;
    let bar_y = name.size().y + 6.0;
    let foot_y = bar_y + 4.0 + 7.0;
    let mut h = foot_y + left.size().y;
    let right_y = if below { h + 4.0 } else { foot_y };
    if let Some((_, g)) = &right {
        h = h.max(right_y + g.size().y);
    }
    let (rect, _) = ui.allocate_exact_size(egui::vec2(w, h), egui::Sense::hover());
    let p = ui.painter();
    let at = |x: f32, y: f32| egui::pos2(rect.left() + x, rect.top() + y);
    p.galley(at(0.0, 0.0), name, grey);
    p.galley(at(w - days.size().x, 0.0), days, palette.text_primary);
    let bar = egui::Rect::from_min_size(at(0.0, bar_y), egui::vec2(w, 4.0));
    p.rect_filled(bar, 2.0, palette.bg_control_hover);
    let frac = (observed_hours as f32 / min_hours.max(1) as f32).clamp(0.0, 1.0);
    if frac > 0.0 {
        p.rect_filled(bar.with_max_x(bar.left() + (w * frac).max(4.0)), 2.0, col);
    }
    super::icons::paint_tool_icon(p, icon, at(7.0, foot_y + left.size().y * 0.5), col);
    p.galley(at(ICON_W, foot_y), left, col);
    if let Some((icon, g)) = right {
        let mut x = if below { 0.0 } else { w - right_w };
        if let Some(icon) = icon {
            super::icons::paint_tool_icon(p, icon, at(x + 7.0, right_y + g.size().y * 0.5), grey);
            x += ICON_W;
        } else if below {
            x += ICON_W;
        }
        p.galley(at(x, right_y), g, grey);
    }
}

#[cfg(test)]
mod uptime_plan_tests {
    use super::*;

    #[test]
    fn the_bar_tells_whether_the_starting_data_is_updated() {
        let base = 1_000_000;
        assert_eq!(uptime_plan(50, 168, true, base), UptimePlan::UpdatesAt(base + 30 * 86_400));
        assert_eq!(uptime_plan(50, 168, false, base), UptimePlan::AutoOff);
        assert_eq!(uptime_plan(50, 168, true, 0), UptimePlan::NoBase);
        assert_eq!(uptime_plan(167, 168, true, base), UptimePlan::UpdatesAt(base + 30 * 86_400));
        for (auto, base) in [(true, base), (false, base), (true, 0)] {
            assert_eq!(uptime_plan(168, 168, auto, base), UptimePlan::Enough);
        }
    }

    #[test]
    fn seven_days_are_shown_only_when_complete() {
        assert_eq!(observed_days_text(0), "0.0");
        assert_eq!(observed_days_text(167), "6.9");
        assert_eq!(observed_days_text(168), "7.0");
        assert_eq!(observed_days_text(298), "12.4");
    }
}

const SITE_BM_KEY: &str = "\u{0}address-book";

/// Circuits grouped by the SOCKS user name of their streams (Tor Browser first-party site isolation).
fn collect_site_circuits(
    circuits: &[CircuitInfo],
    streams: &[StreamInfo],
) -> std::collections::BTreeMap<String, (BTreeSet<String>, usize)> {
    let key_of = |user: &str| -> String {
        let is_bm = user.len() == 18
            && user.starts_with("bm")
            && user[2..].chars().all(|c| c.is_ascii_hexdigit());
        if is_bm {
            SITE_BM_KEY.to_string()
        } else {
            user.to_string()
        }
    };
    let mut sites: std::collections::BTreeMap<String, (BTreeSet<String>, usize)> =
        std::collections::BTreeMap::new();
    for c in circuits {
        if !c.socks_username.is_empty() {
            sites
                .entry(key_of(&c.socks_username))
                .or_default()
                .0
                .insert(c.id.clone());
        }
    }
    for s in streams {
        if !s.socks_username.is_empty() {
            let e = sites.entry(key_of(&s.socks_username)).or_default();
            if !s.circuit_id.is_empty() && s.circuit_id != "0" {
                e.0.insert(s.circuit_id.clone());
            }
            e.1 += 1;
        }
    }
    sites
}

/// Whether the Onionoo relay data the picks and rankings need is there (set by the
/// app every frame under [`ONIONOO_STATE_ID`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OnionooDataState {
    Ready,
    Downloading,
    #[default]
    Missing,
}

pub const ONIONOO_STATE_ID: &str = "tcp_onionoo_data_state";
/// Set by a view to ask the app for the download dialog: `Some(gate)`.
pub const ONIONOO_GATE_REQ_ID: &str = "tcp_onionoo_gate_request";

pub fn onionoo_state(ctx: &egui::Context) -> OnionooDataState {
    ctx.data(|d| d.get_temp::<OnionooDataState>(Id::new(ONIONOO_STATE_ID))).unwrap_or_default()
}

/// The palette with secondary text as primary: a control that works but is not
/// available yet (its click asks for the download).
pub fn dimmed(palette: &FluentPalette) -> FluentPalette {
    let mut p = *palette;
    p.text_primary = palette.text_secondary;
    p
}

/// egui data key of the shared [`tcp_core::ranking::RelayRanking`] (set by the app).
pub const RANKING_DATA_ID: &str = "tcp_relay_ranking";

#[cfg(test)]
mod log_level_tests {
    use super::parse_log_line;

    #[test]
    fn tags_sort_into_levels() {
        let r = parse_log_line("Dec 12 00:47:02.578 [notice] Bootstrapped 5% (conn): Connecting");
        assert_eq!((r.date, r.time, r.level, r.kind), ("Dec 12", "00:47:02.578", "notice", None));
        let r = parse_log_line("Dec 12 00:47:02.471 [Onionoo] downloaded");
        assert_eq!((r.level, r.kind, r.message), ("TCP", Some("Onionoo"), "downloaded"));
        let r = parse_log_line("Dec 12 00:47:02.471 [TCP-RS] Tor started");
        assert_eq!((r.level, r.kind), ("TCP", None));
        let r = parse_log_line("Dec 12 00:47:06.081 [NETWORK_LIVENESS] DOWN");
        assert_eq!((r.level, r.kind), ("warn", Some("NETWORK_LIVENESS")));
        let r = parse_log_line("Dec 12 00:47:06.081 [STATUS_CLIENT] WARN DANGEROUS_SOCKS PROTOCOL=SOCKS4");
        assert_eq!((r.level, r.kind, r.message), ("warn", Some("STATUS_CLIENT"), "DANGEROUS_SOCKS PROTOCOL=SOCKS4"));
        let r = parse_log_line("Dec 12 00:47:07.756 [GUARD] lowFog up");
        assert_eq!((r.level, r.kind), ("GUARD", None));
        // An untagged message of the panel (a bracket later in the text is not a tag).
        let r = parse_log_line("Dec 12 00:47:07.756 saved to C:\\x [1]");
        assert_eq!((r.date, r.level, r.message), ("Dec 12", "TCP", "saved to C:\\x [1]"));
    }
}

#[cfg(test)]
mod circuit_view_tests {
    use super::*;
    use tcp_core::models::{CircuitHop, CircuitStatus};

    fn circ(id: &str, purpose: &str, exit_fp: &str) -> CircuitInfo {
        let hop = |fp: &str| CircuitHop { fingerprint: fp.to_string(), nickname: format!("n{fp}") };
        CircuitInfo {
            id: id.to_string(),
            status: CircuitStatus::Built,
            purpose: purpose.to_string(),
            hops: vec![hop("AAAA"), hop("BBBB"), hop(exit_fp)],
            build_flags: Vec::new(),
            bytes_read: 0,
            bytes_written: 0,
            circ_bw_read: 0,
            circ_bw_written: 0,
            delivered_read: 0,
            delivered_written: 0,
            created_at: String::new(),
            socks_username: String::new(),
            reason: String::new(),
        }
    }

    #[test]
    fn a_lock_lasts_until_its_circuit_is_gone() {
        use super::release_lost_selection;
        let run = |sel: Option<&str>, locked: bool, have: &[&str], shown: &[&str]| {
            let (mut sel, mut locked) = (sel.map(str::to_string), locked);
            let dropped = release_lost_selection(&mut sel, &mut locked, |id| have.contains(&id), |id| shown.contains(&id));
            (sel, locked, dropped)
        };
        // Locked and still there, shown or hidden by the view: kept.
        assert_eq!(run(Some("5"), true, &["5", "6"], &["5"]), (Some("5".into()), true, false));
        assert_eq!(run(Some("5"), true, &["5", "6"], &["6"]), (Some("5".into()), true, false));
        // Locked circuit closed: the lock goes.
        assert_eq!(run(Some("5"), true, &["6"], &["6"]), (None, false, true));
        // Picked automatically: dropped when hidden too, so another one is picked.
        assert_eq!(run(Some("5"), false, &["5", "6"], &["6"]), (None, false, true));
        assert_eq!(run(Some("5"), false, &["5"], &["5"]), (Some("5".into()), false, false));
        // Nothing selected: a stray lock flag is cleared.
        assert_eq!(run(None, true, &["5"], &["5"]), (None, false, false));
    }

    #[test]
    fn switching_the_time_window_rearranges_the_old_line_into_the_new_one() {
        use super::{line_on_screen, morph_line};
        let old: Vec<[f64; 2]> = (0..=60).map(|i| [f64::from(i) - 60.0, f64::from(i % 7) * 10.0]).collect();
        let new: Vec<[f64; 2]> = (0..=300).map(|i| [f64::from(i) - 300.0, f64::from(i % 11) * 5.0]).collect();
        let from = line_on_screen(&old, (-60.0, 0.0, 100.0));
        let to = line_on_screen(&new, (-300.0, 0.0, 50.0));
        assert_eq!((from[0], from[60]), ([0.0, 0.0], [1.0, 0.4]));
        let close = |a: &[f64; 2], b: &[f64; 2]| (a[0] - b[0]).abs() < 1e-9 && (a[1] - b[1]).abs() < 1e-9;

        // Starts as the old line (every fifth vertex is one of its points), ends as the new one.
        let start = morph_line(&from, &to, 0.0);
        assert!(from.iter().enumerate().all(|(i, p)| close(p, &start[i * 5])));
        assert!(morph_line(&from, &to, 1.0).iter().zip(&to).all(|(a, b)| close(a, b)));
        // The way back, from many points to few.
        assert!(morph_line(&to, &from, 0.0).iter().zip(&to).all(|(a, b)| close(a, b)));

        // A line that only covers part of the window stretches over, always left to right.
        let part = line_on_screen(&old, (-300.0, 0.0, 100.0));
        let mid = morph_line(&part, &to, 0.5);
        assert!((mid[0][0] - 0.4).abs() < 1e-9);
        assert!(mid.windows(2).all(|w| w[0][0] <= w[1][0]));
    }

    #[test]
    fn rearranging_odd_lines_never_panics_or_leaves_the_range() {
        use super::{line_on_screen, morph_line};
        let one = [[0.5, 0.5]];
        let flat = [[0.0, 0.0], [0.0, 1.0]];
        let dup = [[0.0, 0.2], [0.5, 0.9], [0.5, 0.1], [1.0, 1.0]];
        let cases: [&[[f64; 2]]; 4] = [&[], &one, &flat, &dup];
        for a in cases {
            for b in cases {
                for e in [0.0, 0.3, 1.0] {
                    let m = morph_line(a, b, e);
                    assert!(m.iter().all(|p| p.iter().all(|v| v.is_finite() && (0.0..=1.0).contains(v))));
                }
            }
        }
        assert!(line_on_screen(&[], (-1.0, 0.0, 1.0)).is_empty());
        assert!(line_on_screen(&dup, (0.0, 0.0, 1.0)).is_empty());
        assert!(line_on_screen(&dup, (0.0, 1.0, 0.0)).is_empty());
        assert!(line_on_screen(&dup, (5.0, 6.0, 1.0)).len() <= 1);
    }

    #[test]
    fn chart_data_is_placed_by_time_with_gaps_at_zero() {
        let mut h = tcp_core::models::TrafficHistory::default();
        let now = tcp_core::clock::unix_now_u64();
        for ts in [now - 20, now - 19, now - 5, now - 4] {
            h.push_bw(ts, 100, 10);
        }
        let d = super::TrafficChartData::from_history(&h, 60);
        let xs: Vec<f64> = d.rx.iter().map(|p| p[0]).collect();
        // The gap between -19 and -5 drops to zero at -18 and -6.
        assert_eq!(xs, [-20.0, -19.0, -18.0, -6.0, -5.0, -4.0]);
        assert_eq!(d.rx[2][1], 0.0);
        assert_eq!(d.index_at(-5.2), Some(4));
        assert_eq!(d.index_at(-10.0), None);
        // Older than the window: left out.
        let d = super::TrafficChartData::from_history(&h, 10);
        assert_eq!(d.rx.len(), 2);
    }

    #[test]
    fn moon_outline_is_a_closed_crescent() {
        let c = egui::pos2(50.0, 50.0);
        let pts = super::moon_outline(c, 5.0);
        assert_eq!(pts.len(), 34);
        // The outer arc ends where the inner arc starts, and the inner arc ends where
        // the outer arc started.
        assert!(pts[16].distance(pts[17]) < 0.05, "{:?} {:?}", pts[16], pts[17]);
        assert!(pts[33].distance(pts[0]) < 0.05, "{:?} {:?}", pts[33], pts[0]);
        // Everything within the outer circle.
        assert!(pts.iter().all(|p| p.distance(c) <= 5.01));
    }

    #[test]
    fn hatching_stays_between_the_curve_and_the_axis() {
        // A peak above the axis (screen y grows downwards) and a trough below it.
        for (curve, axis) in [
            (vec![egui::pos2(0.0, 100.0), egui::pos2(20.0, 40.0), egui::pos2(50.0, 100.0)], 100.0_f32),
            (vec![egui::pos2(0.0, 100.0), egui::pos2(30.0, 170.0), egui::pos2(50.0, 100.0)], 100.0_f32),
        ] {
            let segs = super::hatch_segments(&curve, axis, 6.0);
            assert!(segs.len() > 5);
            let curve_y = |x: f32| {
                let w = curve.windows(2).find(|w| x >= w[0].x - 0.01 && x <= w[1].x + 0.01).unwrap();
                w[0].y + (w[1].y - w[0].y) * (x - w[0].x) / (w[1].x - w[0].x)
            };
            for seg in segs {
                for pt in seg {
                    let (top, bottom) = (curve_y(pt.x).min(axis), curve_y(pt.x).max(axis));
                    assert!(pt.y >= top - 0.01 && pt.y <= bottom + 0.01, "{pt:?} outside {top}..{bottom}");
                }
            }
        }
    }

    #[test]
    fn exits_group_by_country_most_connections_first() {
        let e = |cc: &str, ip: &str, n: usize| ActiveExit { cc: cc.into(), ip: ip.into(), nickname: format!("n{ip}"), streams: n };
        let g = group_exits_by_country(&[e("de", "1.1.1.1", 2), e("nl", "2.2.2.2", 3), e("DE", "3.3.3.3", 4)]);
        assert_eq!(g.len(), 2);
        assert_eq!((g[0].cc.as_str(), g[0].exits.len(), g[0].streams), ("de", 2, 6));
        assert_eq!((g[1].cc.as_str(), g[1].exits.len(), g[1].streams), ("nl", 1, 3));
        // One exit: country name + IP leads the line; several: country + count does.
        assert_eq!(g[1].summary().0, format!("{} 2.2.2.2", g[1].country()));
        assert_ne!(g[0].summary().0, "1.1.1.1");
        assert!(g[0].detail().contains("3.3.3.3"));
    }

    #[test]
    fn circuits_group_by_entry_and_one_hop_circuits_have_none() {
        let mut c = circ("1", "GENERAL", "$22");
        c.hops[0].fingerprint = "$abcd".into();
        assert_eq!(circuit_entry_key(&c), "ABCD");
        assert_eq!(conflux_exit(&c), None);
        c.purpose = "CONFLUX_LINKED".into();
        assert_eq!(conflux_exit(&c), Some("22"));
        c.hops.truncate(1);
        assert_eq!(circuit_entry_key(&c), "");
    }

    #[test]
    fn active_view_keeps_conflux_sets_together() {
        let circuits = vec![
            circ("1", "CONFLUX_LINKED", "EXIT1"),
            circ("2", "CONFLUX_LINKED", "EXIT1"),
            circ("3", "CONFLUX_UNLINKED", "EXIT2"),
            circ("4", "GENERAL", "EXIT1"),
            circ("5", "HS_CLIENT_REND", "RP"),
        ];
        let stream = |cid: &str| StreamInfo {
            id: format!("s{cid}"),
            circuit_id: cid.to_string(),
            status: String::new(),
            target: String::new(),
            purpose: String::new(),
            source_addr: String::new(),
            protocol: String::new(),
            bytes_read: 0,
            bytes_written: 0,
            socks_username: String::new(),
            reason: String::new(),
            remote_reason: String::new(),
            source_app: String::new(),
        };
        let ids = active_circuit_ids(&circuits, &[stream("1"), stream("5")]);
        // The other leg of circuit 1's set (same exit) comes along; an unrelated
        // Conflux set and an idle general circuit to the same exit do not.
        let mut got: Vec<&str> = ids.into_iter().collect();
        got.sort();
        assert_eq!(got, ["1", "2", "5"]);
        assert!(circuit_is_browsing(&circuits[3]) && circuit_is_onion(&circuits[4]));
        assert!(circuit_matches(&circuits[0], &[], "exit1 #1"));
        assert!(!circuit_matches(&circuits[0], &[], "exit2"));
    }

    #[test]
    fn traffic_x_minute_marks_align_to_minutes_and_avoid_duplicates() {
        let last_ts = 1_700_000_123;
        let offset = 8 * 3600;
        // Fixed fractional screen positions keep X-axis time labels stationary across sub-second shifts.
        let marks_a = traffic_x_minute_marks(
            last_ts,
            offset,
            GridInput {
                bounds: (-300.0, -1.0),
                base_step_size: 3.0,
            },
        );
        let marks_b = traffic_x_minute_marks(
            last_ts,
            offset,
            GridInput {
                bounds: (-299.5, -0.5),
                base_step_size: 3.0,
            },
        );
        assert_eq!(marks_a.len(), 5);
        assert_eq!(marks_b.len(), 5);
        for (a, b) in marks_a.iter().zip(&marks_b) {
            let norm_a = (a.value - (-300.0)) / 299.0;
            let norm_b = (b.value - (-299.5)) / 299.0;
            assert!((norm_a - norm_b).abs() < 1e-9);
        }
        let mut hm: Vec<String> = marks_a
            .iter()
            .map(|m| {
                let ts = last_ts + m.value.round() as i64 + offset;
                format!("{:02}:{:02}", (ts / 3600).rem_euclid(24), (ts / 60).rem_euclid(60))
            })
            .collect();
        let before = hm.len();
        hm.dedup();
        assert_eq!(hm.len(), before);

        // Sub-minute span inside a single minute: produces a single centered mark.
        let base_min = (last_ts / 60) * 60;
        let marks_sub = traffic_x_minute_marks(
            base_min + 45,
            offset,
            GridInput {
                bounds: (-35.0, -5.0),
                base_step_size: 0.3,
            },
        );
        assert_eq!(marks_sub.len(), 1);
    }

    #[test]
    fn live_traffic_bounds_roll_continuously_and_y_damps_smoothly() {
        let take_n = 300;
        let t0 = 1_700_000_000_i64;
        // End of second T (sub_sec = 1.0) equals start of second T + 1 (sub_sec = 0.0) in Unix time!
        let (lo_end, hi_end) = live_traffic_window_bounds(take_n, 10, 1.0);
        let (lo_next, hi_next) = live_traffic_window_bounds(take_n, 10, 0.0);
        assert!(((t0 as f64 + hi_end) - ((t0 + 1) as f64 + hi_next)).abs() < 1e-6);
        assert!(((t0 as f64 + lo_end) - ((t0 + 1) as f64 + lo_next)).abs() < 1e-6);
        assert!((hi_next - lo_next - (take_n as f64 - 1.0)).abs() < 1e-6);

        // Long 1h+ window anchors at 0.0 to avoid sub-pixel CPU work.
        let (_, hi_1h) = live_traffic_window_bounds(3600, 10, 0.4);
        assert!(hi_1h.abs() < 1e-6);

        // Exponential Y damping converges monotonically from 100 -> 1000 without overshoot.
        let mut y = 100.0;
        for _ in 0..40 {
            let (ny, animating) = damp_y_top(y, 1000.0, 0.033);
            assert!(ny >= y && ny <= 1000.0);
            y = ny;
            if !animating {
                break;
            }
        }
        assert!(y > 995.0);
    }

    #[test]
    fn us_centroid_relays_spread_across_continental_hubs() {
        let mut cache = HashMap::new();
        let mut lons = Vec::new();
        for i in 0..16 {
            let fp = format!("{:040X}", (i + 1) * 0x1357_9BDFusize);
            let hex = fp.to_ascii_lowercase();
            // Simulate Onionoo returning generic US national centroid without city.
            let intel = OnionooRelayIntel {
                country: Some("us".into()),
                latitude: Some(37.751),
                longitude: Some(-97.822),
                ..Default::default()
            };
            cache.insert(hex, OnionooFetchState::Loaded(Box::new(intel)));

            let router = RouterInfo {
                fingerprint: fp,
                nickname: format!("us{i}"),
                ipv4: None,
                or_port_v4: 443,
                ipv6: None,
                or_port_v6: 0,
                dir_port: 0,
                flags: RouterFlags::default(),
                version: String::new(),
                bandwidth_kb: 0,
                country_code: "US".into(),
                ping_ms: None,
                port_alive: None,
                transport: String::new(),
                is_bridge: false,
                bridge_line: None,
            };
            let (lon, lat, _) = relay_geo(&cache, &router).expect("US geo");
            assert!(
                (-125.0..=-68.0).contains(&lon) && (25.0..=50.0).contains(&lat),
                "US node out of bounds: ({lon}, {lat})"
            );
            lons.push(lon);
        }
        let min_lon = lons.iter().copied().fold(f32::INFINITY, f32::min);
        let max_lon = lons.iter().copied().fold(f32::NEG_INFINITY, f32::max);
        assert!(
            max_lon - min_lon >= 25.0,
            "expected US relays to spread across hubs, got span {}",
            max_lon - min_lon
        );
    }

    #[test]
    fn spread_map_nodes_declusters_deterministically() {
        let inner = egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(600.0, 220.0));
        let mut a: Vec<(String, String, egui::Pos2)> = (0..8)
            .map(|i| {
                (
                    format!("{:040X}", (i + 1) * 0xDEAD_BEEFusize),
                    "us".to_string(),
                    egui::pos2(200.0, 110.0),
                )
            })
            .collect();
        let mut b = a.clone();
        spread_map_nodes(&mut a, inner);
        spread_map_nodes(&mut b, inner);
        assert_eq!(a, b);
        for i in 0..a.len() {
            assert!(inner.contains(a[i].2));
            for j in (i + 1)..a.len() {
                let dist = a[i].2.distance(a[j].2);
                assert!(dist >= 20.0, "US cluster pair ({i}, {j}) too close: {dist}");
            }
        }
    }

    #[test]
    fn relay_geo_uses_onionoo_when_router_country_is_empty() {
        let fp1 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let fp2 = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
        let mut cache = HashMap::new();
        cache.insert(
            fingerprint_to_hex40(fp1).unwrap(),
            OnionooFetchState::Loaded(Box::new(tcp_core::metrics::OnionooRelayIntel {
                fingerprint: fp1.to_string(),
                nickname: "de1".into(),
                country: Some("de".into()),
                city: Some("Berlin".into()),
                latitude: Some(52.52),
                longitude: Some(13.40),
                ..Default::default()
            })),
        );
        cache.insert(
            fingerprint_to_hex40(fp2).unwrap(),
            OnionooFetchState::Loaded(Box::new(tcp_core::metrics::OnionooRelayIntel {
                fingerprint: fp2.to_string(),
                nickname: "nl1".into(),
                country: Some("nl".into()),
                ..Default::default()
            })),
        );
        let mk = |fp: &str| RouterInfo {
            fingerprint: fp.into(),
            nickname: "r".into(),
            ipv4: None,
            or_port_v4: 443,
            ipv6: None,
            or_port_v6: 0,
            dir_port: 0,
            flags: RouterFlags::default(),
            version: String::new(),
            bandwidth_kb: 0,
            country_code: String::new(),
            ping_ms: None,
            port_alive: None,
            transport: String::new(),
            is_bridge: false,
            bridge_line: None,
        };
        let r1 = mk(fp1);
        let r2 = mk(fp2);
        assert_eq!(effective_router_country(&cache, &r1), "de");
        assert_eq!(
            relay_geo(&cache, &r1),
            Some((13.40, 52.52, Some("Berlin".to_string())))
        );
        assert_eq!(effective_router_country(&cache, &r2), "nl");
        assert!(relay_geo(&cache, &r2).is_some());
    }
}

#[cfg(test)]
mod log_follow_tests {
    use super::{LogFollow, LogScroll};

    #[test]
    fn opening_the_log_jumps_to_the_end_without_animation() {
        let mut f = LogFollow::default();
        assert_eq!(f.step(true, 40, false, 0.0), LogScroll::Jump);
        assert_eq!(f.step(true, 40, true, 0.1), LogScroll::Stay);
    }

    #[test]
    fn new_lines_at_the_bottom_scroll_with_animation() {
        let mut f = LogFollow::default();
        f.step(true, 40, false, 0.0);
        assert_eq!(f.step(true, 42, true, 1.0), LogScroll::Animate(41));
        // Mid-animation the view is not at the bottom yet: still following.
        assert_eq!(f.step(true, 43, false, 1.2), LogScroll::Animate(42));
    }

    #[test]
    fn a_reader_who_scrolled_up_is_left_alone_until_back_at_the_bottom() {
        let mut f = LogFollow::default();
        f.step(true, 40, false, 0.0);
        f.step(true, 40, true, 0.5);
        assert_eq!(f.step(true, 41, false, 5.0), LogScroll::Stay);
        assert_eq!(f.step(true, 45, false, 6.0), LogScroll::Stay);
        assert_eq!(f.step(true, 46, true, 7.0), LogScroll::Animate(45));
    }

    #[test]
    fn without_auto_scroll_nothing_moves_and_turning_it_on_jumps() {
        let mut f = LogFollow::default();
        f.step(true, 40, false, 0.0);
        assert_eq!(f.step(false, 50, true, 1.0), LogScroll::Stay);
        assert_eq!(f.step(true, 50, false, 2.0), LogScroll::Jump);
        // Fewer lines (cleared or filtered) is not new content.
        assert_eq!(f.step(true, 3, true, 3.0), LogScroll::Stay);
        assert_eq!(f.step(true, 0, true, 3.1), LogScroll::Stay);
    }
}

#[cfg(test)]
mod program_label_tests {
    use super::classify_program;

    #[test]
    fn programs_are_named_by_what_they_are() {
        assert_eq!(classify_program(r"C:\Tor Browser\Browser\firefox.exe", true), "Tor Browser");
        assert_eq!(classify_program(r"C:\Program Files\Mozilla Firefox\firefox.exe", false), "Firefox");
        assert_eq!(classify_program(r"C:\Program Files\Mozilla Firefox\FIREFOX.EXE", false), "Firefox");
        assert_eq!(classify_program(r"C:\tools\curl.exe", false), "curl.exe");
        assert_eq!(classify_program("", false), "");
        assert_eq!(classify_program(r"C:\dir\", false), "");
        assert_eq!(classify_program("plain", false), "plain");
    }
}

#[cfg(test)]
mod circ_detail_layout_tests {
    use super::{circ_detail_columns, sel_stream_columns, SEL_STREAM_REST_W};

    fn table_w(w: f32) -> f32 {
        sel_stream_columns(w).iter().sum::<f32>() + SEL_STREAM_REST_W
    }

    #[test]
    fn two_columns_are_used_only_when_the_streams_table_fits() {
        let mut both = 0;
        for w in 420..1700 {
            if let Some((left, right)) = circ_detail_columns(w as f32) {
                both += 1;
                assert!(table_w(left) <= left, "card {w}: table {} in {left}", table_w(left));
                assert!(left + right < w as f32);
            }
        }
        assert!(both > 0);
        assert!(circ_detail_columns(560.0).is_none());
        assert!(circ_detail_columns(840.0).is_some());
    }

    #[test]
    fn the_streams_table_fits_the_smallest_window_on_its_own() {
        let page = crate::shell_layout::page_width(crate::shell_layout::MIN_WINDOW[0]);
        let card = page - 28.0;
        assert!(table_w(card) <= card, "{} in {card}", table_w(card));
    }
}

#[cfg(test)]
mod status_tile_tests {
    use super::{status_tile_width, STATUS_TILE_LABELS};

    #[test]
    fn the_labels_keep_a_margin_and_four_tiles_fit_the_smallest_window() {
        let ctx = egui::Context::default();
        let _ = ctx.run(Default::default(), |_| {});
        let width = |s: &str| {
            ctx.fonts(|f| f.layout_no_wrap(s.to_owned(), egui::FontId::proportional(12.0), egui::Color32::WHITE).size().x)
        };
        let texts = |k: &str| crate::i18n_ui::UI_TEXTS.iter().find(|t| t.0 == k).unwrap();
        let widest = STATUS_TILE_LABELS.iter().map(|k| width(texts(k).2)).fold(0.0, f32::max);
        let tile = status_tile_width(widest);
        assert!(tile >= widest + 12.0, "{tile}: {widest}");
        let smallest = crate::shell_layout::page_width(crate::shell_layout::MIN_WINDOW[0]) - 28.0;
        assert!(4.0 * tile <= smallest, "{tile}: {smallest}");
        // Short labels (Chinese) keep the usual size; long ones of a translation file
        // cannot push the tiles out of the card.
        assert_eq!(status_tile_width(48.0), 66.0);
        assert!(4.0 * status_tile_width(1000.0) <= smallest);
    }
}

#[cfg(test)]
mod all_streams_layout_tests {
    use super::{all_stream_columns, ALL_STREAMS_REST_W};

    #[test]
    fn the_columns_hold_their_numbers_and_fit_the_card() {
        let smallest = crate::shell_layout::page_width(crate::shell_layout::MIN_WINDOW[0]) - 28.0;
        for w in smallest as i32..1700 {
            let cols = all_stream_columns(w as f32, 8.0);
            let total = cols.iter().sum::<f32>() + 4.0 * 8.0 + ALL_STREAMS_REST_W;
            assert!(total <= w as f32 + 0.5, "{w}: {total}");
            // "888.88 MB".
            assert!(cols[3] >= 64.0 && cols[4] >= 64.0, "{w}: {cols:?}");
        }
    }
}

#[cfg(test)]
mod circuit_list_layout_tests {
    use super::{circuit_list_columns, CIRCUIT_ROW_REST_W};

    #[test]
    fn the_columns_hold_their_numbers_and_end_before_the_arrow() {
        let smallest = crate::shell_layout::page_width(crate::shell_layout::MIN_WINDOW[0]) - 28.0;
        for avail in smallest as i32..1700 {
            let cols = circuit_list_columns(avail as f32);
            let total: f32 = cols.iter().sum();
            assert!(total <= avail as f32 - CIRCUIT_ROW_REST_W + 0.5, "{avail}: {total}");
            let [id, _, _, purpose, dl, ul, streams] = cols;
            // "1234", "888.88 MB" and the heading of the streams column.
            assert!(id >= 30.0 && dl >= 62.0 && ul >= 62.0 && streams >= 28.0, "{avail}: {cols:?}");
            assert!(purpose >= 60.0, "{avail}: {cols:?}");
        }
    }
}

//! "Node selection" page: one place to choose how Tor picks relays.
//!
//! Step 1 decides which countries are allowed (scope), step 2 whether relays are
//! narrowed to recommended ones. Applying writes the entry / middle / exit lists in one
//! go, so the order-dependent combination of the country filter, recommendations and
//! node lists is no longer needed for common goals.

use crate::theme_win11::FluentPalette;
use crate::widgets::{fluent_card, fluent_flat_text_button, fluent_primary_button, fluent_toggle};
use egui::{Color32, Id, RichText, Ui};
use std::collections::HashMap;
use std::path::Path;
use tcp_core::config::{
    AppConfig, FilterTemplateStore, ListsConfig, NodeStrategyConfig, ScannerConfig, StrategyRefine, StrategyScope,
};
use tcp_core::models::{RouterFlags, RouterInfo};
use tcp_core::tools::SafeRelayGroupStats;

pub struct StrategyViewParams<'a> {
    pub t: &'a crate::i18n::Texts,
    pub cfg: &'a mut AppConfig,
    pub routers: &'a [RouterInfo],
    pub filter_search: &'a mut String,
    pub only_selected: &'a mut bool,
    pub jump_country: &'a mut Option<String>,
    pub template_store: &'a mut FilterTemplateStore,
    pub template_name_draft: &'a mut String,
    pub selected_template_idx: &'a mut usize,
    pub templates_path: &'a Path,
    /// The first complete Onionoo download is done (picks can be used).
    pub onionoo_ready: bool,
}

/// A choice that needs the Onionoo relay data first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnionooGate {
    Refine(StrategyRefine),
    Advanced,
    /// Weight columns of the country table.
    CountryWeights,
    /// The relay list grouped by AS.
    AsGroups,
}

pub enum StrategyAction {
    /// Settings changed (scope, refine, advanced mode); save.
    Save,
    /// Apply the strategy to the node lists.
    Apply,
    /// The choice needs the relay data: ask before downloading it.
    NeedOnionoo(OnionooGate),
}

/// Entry and exit countries of a template scope.
pub struct PrivacyTemplate {
    pub entry: Vec<String>,
    pub exit: Vec<String>,
}

/// UKUSA intelligence-sharing alliances (publicly documented).
const FIVE_EYES: &[&str] = &["us", "gb", "ca", "au", "nz"];
const NINE_EYES_EXTRA: &[&str] = &["dk", "fr", "nl", "no"];
const FOURTEEN_EYES_EXTRA: &[&str] = &["de", "be", "it", "es", "se"];

/// Templates built from the current consensus: per country, the number and advertised
/// bandwidth of guards and exits decide which countries are picked (up to 8 per side,
/// each with enough relays to keep a reasonable choice).
pub fn privacy_templates(routers: &[RouterInfo]) -> Vec<PrivacyTemplate> {
    #[derive(Default, Clone, Copy)]
    struct Agg {
        guards: usize,
        guard_bw: u64,
        exits: usize,
        exit_bw: u64,
    }
    let mut agg: HashMap<String, Agg> = HashMap::new();
    for r in routers {
        if r.is_bridge || r.country_code.is_empty() {
            continue;
        }
        let a = agg.entry(r.country_code.to_ascii_lowercase()).or_default();
        if r.flags.contains(RouterFlags::GUARD) {
            a.guards += 1;
            a.guard_bw += r.bandwidth_kb;
        }
        if r.flags.contains(RouterFlags::EXIT) && !r.flags.contains(RouterFlags::BAD_EXIT) {
            a.exits += 1;
            a.exit_bw += r.bandwidth_kb;
        }
    }
    let in_list = |cc: &str, l: &[&str]| l.contains(&cc);
    let fourteen = |cc: &str| in_list(cc, FIVE_EYES) || in_list(cc, NINE_EYES_EXTRA) || in_list(cc, FOURTEEN_EYES_EXTRA);
    let pick = |want: &dyn Fn(&str) -> bool, exit: bool| -> Vec<String> {
        let mut c: Vec<(&String, &Agg)> = agg
            .iter()
            .filter(|(cc, a)| want(cc) && if exit { a.exits >= 5 } else { a.guards >= 15 })
            .collect();
        c.sort_by_key(|(_, a)| std::cmp::Reverse(if exit { a.exit_bw } else { a.guard_bw }));
        c.truncate(8);
        let mut ccs: Vec<String> = c.into_iter().map(|(cc, _)| cc.clone()).collect();
        ccs.sort();
        ccs
    };
    let mk = |entry, exit| PrivacyTemplate { entry, exit };
    vec![
        mk(Vec::new(), Vec::new()),
        mk(pick(&|cc| !fourteen(cc), false), pick(&|cc| !fourteen(cc), true)),
        mk(pick(&|cc| !fourteen(cc), false), pick(&|cc| fourteen(cc) && !in_list(cc, FIVE_EYES), true)),
        mk(pick(&|cc| !in_list(cc, FIVE_EYES), false), pick(&|cc| !in_list(cc, FIVE_EYES), true)),
    ]
}

/// Entry and exit countries of a strategy scope (lower-case codes; empty = any).
/// Excluded countries are left out: ExcludeNodes would override them anyway.
pub fn scope_countries(st: &NodeStrategyConfig, routers: &[RouterInfo]) -> (Vec<String>, Vec<String>) {
    let tpl_idx = match st.scope {
        StrategyScope::Any => return (Vec::new(), Vec::new()),
        StrategyScope::Custom => {
            return (without_excluded(st, &st.custom_entry), without_excluded(st, &st.custom_exit));
        }
        StrategyScope::AvoidFourteenEyes => 1,
        StrategyScope::SplitJurisdictions => 2,
        StrategyScope::PerformanceNoFiveEyes => 3,
    };
    let t = privacy_templates(routers).swap_remove(tpl_idx);
    (without_excluded(st, &t.entry), without_excluded(st, &t.exit))
}

fn without_excluded(st: &NodeStrategyConfig, v: &[String]) -> Vec<String> {
    v.iter().filter(|c| !st.exclude_countries.contains(c)).cloned().collect()
}

/// Middle countries (custom scope only; empty = not restricted).
pub fn scope_middle(st: &NodeStrategyConfig) -> Vec<String> {
    if st.scope == StrategyScope::Custom {
        without_excluded(st, &st.custom_middle)
    } else {
        Vec::new()
    }
}

/// The exclude list with its `{cc}` entries replaced by the strategy's excluded countries
/// (fingerprints and addresses added elsewhere stay).
pub fn exclude_list_with_countries(st: &NodeStrategyConfig, list: &[String]) -> Vec<String> {
    let mut out: Vec<String> = list
        .iter()
        .filter(|e| {
            let t = e.trim();
            !(t.starts_with('{') && t.ends_with('}'))
        })
        .cloned()
        .collect();
    out.extend(st.exclude_countries.iter().map(|c| format!("{{{c}}}")));
    out
}

/// Recommender inputs for a refining strategy: the scope countries stand in for the
/// `{cc}` codes ("within scope"), or no country limit at all ("global + scope"). Middle
/// relays are never restricted.
pub fn strategy_reco_inputs(cfg: &AppConfig, routers: &[RouterInfo]) -> (ScannerConfig, ListsConfig) {
    let (e_cc, x_cc) = scope_countries(&cfg.strategy, routers);
    let mut scanner = cfg.scanner.clone();
    let mut lists = cfg.lists.clone();
    let within = cfg.strategy.refine == StrategyRefine::WithinScope;
    scanner.auto_select_filter_countries_only = within;
    let as_cc = |v: &[String]| v.iter().map(|c| format!("{{{c}}}")).collect::<Vec<_>>();
    lists.entry_nodes = if within { as_cc(&e_cc) } else { Vec::new() };
    lists.exit_nodes = if within { as_cc(&x_cc) } else { Vec::new() };
    lists.middle_nodes.clear();
    lists.exclude_nodes = exclude_list_with_countries(&cfg.strategy, &cfg.lists.exclude_nodes);
    lists.use_exclude_nodes = !lists.exclude_nodes.is_empty();
    (scanner, lists)
}

/// What a refining strategy would pick.
#[derive(Clone, Default)]
pub struct RefinePicks {
    pub guards: usize,
    pub exits: usize,
    /// Picks outside the scope countries (what "global + scope" adds to the scope).
    pub guards_outside: usize,
    pub exits_outside: usize,
    pub stats: SafeRelayGroupStats,
}

/// Picks a refining strategy would make, and why relays were left out (cached per settings).
pub fn refine_picks(ctx: &egui::Context, cfg: &AppConfig, routers: &[RouterInfo]) -> RefinePicks {
    let key = format!(
        "{}|{}|{}",
        routers.len(),
        serde_json::to_string(&cfg.scanner).unwrap_or_default(),
        serde_json::to_string(&cfg.strategy).unwrap_or_default()
    );
    let id = Id::new("strategy_pick_counts");
    if let Some((k, v)) = ctx.data(|d| d.get_temp::<(String, RefinePicks)>(id)) {
        if k == key {
            return v;
        }
    }
    let (scanner, lists) = strategy_reco_inputs(cfg, routers);
    let g = tcp_core::tools::build_safe_relay_groups(routers, &scanner, &lists, &HashMap::new());
    let (e_cc, x_cc) = scope_countries(&cfg.strategy, routers);
    let cc_of: HashMap<String, String> = routers
        .iter()
        .map(|r| (r.fingerprint.trim_start_matches('$').to_ascii_uppercase(), r.country_code.to_ascii_lowercase()))
        .collect();
    let outside = |fps: &[String], ccs: &[String]| {
        if ccs.is_empty() {
            return 0;
        }
        fps.iter()
            .filter(|fp| {
                let k = fp.trim_start_matches('$').to_ascii_uppercase();
                cc_of.get(&k).is_none_or(|cc| !ccs.contains(cc))
            })
            .count()
    };
    let v = RefinePicks {
        guards: g.guard_fps.len(),
        exits: g.exit_fps.len(),
        guards_outside: outside(&g.guard_fps, &e_cc),
        exits_outside: outside(&g.exit_fps, &x_cc),
        stats: g.stats,
    };
    ctx.data_mut(|d| d.insert_temp(id, (key, v.clone())));
    v
}

/// What a strategy leaves Tor to choose from.
pub struct StrategyPreview {
    pub entry_total: usize,
    pub entry_avail: usize,
    pub exit_total: usize,
    pub exit_avail: usize,
    /// "Global + scope": relays from the scope countries and picks outside them.
    pub entry_split: Option<(usize, usize)>,
    pub exit_split: Option<(usize, usize)>,
    pub middle_total: usize,
    pub middle_avail: usize,
    /// 0 = highest anonymity … 3 = low.
    pub level: u8,
    pub entry_ccs: Vec<String>,
    pub exit_ccs: Vec<String>,
    pub middle_ccs: Vec<String>,
}

pub fn preview(ctx: &egui::Context, cfg: &AppConfig, routers: &[RouterInfo]) -> StrategyPreview {
    let st = &cfg.strategy;
    let (entry_ccs, exit_ccs) = scope_countries(st, routers);
    let middle_ccs = scope_middle(st);
    let mut guards: HashMap<String, usize> = HashMap::new();
    let mut exits: HashMap<String, usize> = HashMap::new();
    let mut all: HashMap<String, usize> = HashMap::new();
    let (mut g_total, mut x_total, mut m_total) = (0usize, 0usize, 0usize);
    for r in routers {
        if r.is_bridge {
            continue;
        }
        let cc = r.country_code.to_ascii_lowercase();
        m_total += 1;
        *all.entry(cc.clone()).or_default() += 1;
        if r.flags.contains(RouterFlags::GUARD) {
            g_total += 1;
            *guards.entry(cc.clone()).or_default() += 1;
        }
        if r.flags.contains(RouterFlags::EXIT) && !r.flags.contains(RouterFlags::BAD_EXIT) {
            x_total += 1;
            *exits.entry(cc).or_default() += 1;
        }
    }
    let in_scope = |ccs: &[String], m: &HashMap<String, usize>, total: usize| -> usize {
        if ccs.is_empty() {
            let excluded: usize = st.exclude_countries.iter().map(|c| m.get(c).copied().unwrap_or(0)).sum();
            total.saturating_sub(excluded)
        } else {
            ccs.iter().map(|c| m.get(c).copied().unwrap_or(0)).sum()
        }
    };
    let e_scope = in_scope(&entry_ccs, &guards, g_total);
    let x_scope = in_scope(&exit_ccs, &exits, x_total);
    let middle_avail = in_scope(&middle_ccs, &all, m_total);
    let (mut entry_split, mut exit_split) = (None, None);
    let (entry_avail, exit_avail) = match st.refine {
        StrategyRefine::None => (e_scope, x_scope),
        StrategyRefine::WithinScope => {
            let rp = refine_picks(ctx, cfg, routers);
            (rp.guards, rp.exits)
        }
        StrategyRefine::GlobalPlusScope => {
            // Picks inside the scope countries are already allowed with the whole scope,
            // so only the picks outside the scope add to it.
            let rp = refine_picks(ctx, cfg, routers);
            let side = |ccs: &[String], scope: usize, picks: usize, outside: usize, split: &mut Option<(usize, usize)>| {
                if ccs.is_empty() {
                    picks
                } else {
                    *split = Some((scope, outside));
                    scope + outside
                }
            };
            (
                side(&entry_ccs, e_scope, rp.guards, rp.guards_outside, &mut entry_split),
                side(&exit_ccs, x_scope, rp.exits, rp.exits_outside, &mut exit_split),
            )
        }
    };
    let frac = |a: usize, t: usize| if t == 0 { 1.0 } else { a as f32 / t as f32 };
    let mut f = frac(exit_avail, x_total).min(frac(middle_avail, m_total));
    if !cfg.network.use_bridges {
        f = f.min(frac(entry_avail, g_total));
    }
    let level = if f >= 0.95 {
        0
    } else if f >= 0.30 {
        1
    } else if f >= 0.05 {
        2
    } else {
        3
    };
    StrategyPreview {
        entry_total: g_total,
        entry_avail,
        entry_split,
        exit_split,
        exit_total: x_total,
        exit_avail,
        middle_total: m_total,
        middle_avail,
        level,
        entry_ccs,
        exit_ccs,
        middle_ccs,
    }
}

pub fn level_label(level: u8) -> (&'static str, Color32) {
    match level {
        0 => (crate::i18n::tr("strategy.level.highest"), Color32::from_rgb(34, 197, 94)),
        1 => (crate::i18n::tr("strategy.level.high"), Color32::from_rgb(132, 204, 22)),
        2 => (crate::i18n::tr("strategy.level.medium"), Color32::from_rgb(245, 158, 11)),
        _ => (crate::i18n::tr("strategy.level.low"), Color32::from_rgb(239, 68, 68)),
    }
}

/// Radio-style option row: title + description; returns true when clicked.
fn option_row(ui: &mut Ui, palette: &FluentPalette, id: Id, selected: bool, title: &str, desc: &str) -> bool {
    let w = ui.available_width();
    let resp = ui
        .scope(|ui| {
            ui.set_width(w);
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(egui::vec2(22.0, 22.0), egui::Sense::hover());
                let p = ui.painter();
                p.circle_stroke(r.center(), 7.5, egui::Stroke::new(1.5_f32, if selected { palette.accent } else { palette.text_secondary }));
                if selected {
                    p.circle_filled(r.center(), 4.0, palette.accent);
                }
                ui.vertical(|ui| {
                    ui.label(RichText::new(title).size(13.5).color(palette.text_primary));
                    if !desc.is_empty() {
                        ui.add(egui::Label::new(RichText::new(desc).size(12.0).color(palette.text_secondary)).wrap());
                    }
                });
            });
        })
        .response;
    let resp = ui.interact(resp.rect, id, egui::Sense::click());
    if resp.hovered() {
        ui.painter().rect_filled(
            resp.rect.expand(2.0),
            6.0,
            if palette.dark {
                crate::theme_win11::rgba(255, 255, 255, 10)
            } else {
                crate::theme_win11::rgba(0, 0, 0, 8)
            },
        );
    }
    resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked()
}

pub fn render(ui: &mut Ui, palette: &FluentPalette, p: StrategyViewParams<'_>) -> Option<StrategyAction> {
    let StrategyViewParams {
        t,
        cfg,
        routers,
        filter_search,
        only_selected,
        jump_country,
        template_store,
        template_name_draft,
        selected_template_idx,
        templates_path,
        onionoo_ready: p_onionoo_ready,
    } = p;
    let mut action = None;
    ui.heading(RichText::new(crate::i18n::tr("strategy.title")).size(22.0).strong());
    ui.add_space(8.0);
    fluent_card(ui, palette, |ui| {
        ui.label(RichText::new(crate::i18n::tr("strategy.intro")).size(12.5));
    });


    // Step 1: scope
    ui.add_space(10.0);
    fluent_card(ui, palette, |ui| {
        ui.label(RichText::new(crate::i18n::tr("strategy.step1")).strong().size(15.0));
        ui.add_space(4.0);
        let scopes = [
            (StrategyScope::Any, "strategy.scope.any", "strategy.scope.any_desc"),
            (StrategyScope::AvoidFourteenEyes, "settings.privacy_tpl.avoid_14_eyes", "settings.privacy_tpl.avoid_14_eyes_desc"),
            (StrategyScope::SplitJurisdictions, "settings.privacy_tpl.split_jurisdictions", "settings.privacy_tpl.split_jurisdictions_desc"),
            (StrategyScope::PerformanceNoFiveEyes, "settings.privacy_tpl.performance_no_5_eyes", "settings.privacy_tpl.performance_no_5_eyes_desc"),
            (StrategyScope::Custom, "strategy.scope.custom", "strategy.scope.custom_desc"),
        ];
        for (sc, title, desc) in scopes {
            if option_row(ui, palette, Id::new(("strat_scope", sc as u8)), cfg.strategy.scope == sc, crate::i18n::tr(title), crate::i18n::tr(desc))
                && cfg.strategy.scope != sc
            {
                cfg.strategy.scope = sc;
                // A template picks a few countries: show just those; otherwise show all.
                *only_selected = !matches!(sc, StrategyScope::Any | StrategyScope::Custom);
                action = Some(StrategyAction::Save);
            }
            ui.add_space(2.0);
        }
    });
    ui.add_space(6.0);
    // The side a scope change comes from, for the country table's transition.
    ui.ctx().data_mut(|d| d.insert_temp(Id::new("strategy_countries_order"), cfg.strategy.scope as i32));
    if country_table(
        ui,
        palette,
        t,
        cfg,
        routers,
        filter_search,
        only_selected,
        jump_country,
        template_store,
        template_name_draft,
        selected_template_idx,
        templates_path,
    ) {
        action = Some(StrategyAction::Save);
    }

    // Step 2: refine
    ui.add_space(10.0);
    fluent_card(ui, palette, |ui| {
        ui.label(RichText::new(crate::i18n::tr("strategy.step2")).strong().size(15.0));
        ui.add_space(4.0);
        let refines = [
            (StrategyRefine::None, "strategy.refine.none", "strategy.refine.none_desc"),
            (StrategyRefine::WithinScope, "strategy.refine.within", "strategy.refine.within_desc"),
            (StrategyRefine::GlobalPlusScope, "strategy.refine.global_plus", "strategy.refine.global_plus_desc"),
        ];
        for (rf, title, desc) in refines {
            if option_row(ui, palette, Id::new(("strat_refine", rf as u8)), cfg.strategy.refine == rf, crate::i18n::tr(title), crate::i18n::tr(desc))
                && cfg.strategy.refine != rf
            {
                if rf != StrategyRefine::None && !p_onionoo_ready {
                    action = Some(StrategyAction::NeedOnionoo(OnionooGate::Refine(rf)));
                } else {
                    cfg.strategy.refine = rf;
                    action = Some(StrategyAction::Save);
                }
            }
            ui.add_space(2.0);
        }
        // Picks chosen but the relay data not in yet: say so, and offer the download
        // again when it is missing (e.g. it failed).
        if cfg.strategy.refine != StrategyRefine::None {
            match crate::views::monitor::onionoo_state(ui.ctx()) {
                crate::views::monitor::OnionooDataState::Ready => {}
                crate::views::monitor::OnionooDataState::Downloading => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.add(egui::Label::new(RichText::new(crate::i18n::tr("gate.wait_picks")).size(12.5).color(palette.accent)).wrap());
                    });
                    ui.ctx().request_repaint_after(std::time::Duration::from_millis(500));
                }
                crate::views::monitor::OnionooDataState::Missing => {
                    crate::reflow::wrapped_controls(ui, |ui| {
                        ui.label(RichText::new(crate::i18n::tr("gate.missing_picks")).size(12.5).color(palette.status_warn));
                        if fluent_flat_text_button(ui, palette, Id::new("strat_gate_retry"), Some("⬇"), crate::i18n::tr("gate.download")).clicked() {
                            action = Some(StrategyAction::NeedOnionoo(OnionooGate::Refine(cfg.strategy.refine)));
                        }
                    });
                }
            }
        }
        if cfg.strategy.refine != StrategyRefine::None {
            ui.label(
                RichText::new(crate::i18n::tr("strategy.refine.criteria_note"))
                    .size(12.0)
                    .color(palette.text_secondary),
            );
            ui.add_space(4.0);
            let mut crit_changed = false;
            crate::widgets::fluent_setting_expander_row(
                ui,
                palette,
                Id::new("strat_criteria_expander"),
                crate::i18n::tr("strategy.refine.criteria"),
                None,
                |ui| {
                    let lists = cfg.lists.clone();
                    let adv = cfg.strategy.advanced_mode;
                    crit_changed = crate::views::monitor::render_recommend_criteria(ui, palette, t, &mut cfg.scanner, &lists, adv);
                },
            );
            if crit_changed {
                action = Some(StrategyAction::Save);
            }
            if !routers.is_empty() {
                let rp = refine_picks(ui.ctx(), cfg, routers);
                let st = &rp.stats;
                let max = tcp_core::tools::MAX_PICKS_PER_ROLE;
                for (role, name) in [(0usize, crate::i18n::tr("strategy.role.entry")), (2, crate::i18n::tr("strategy.role.exit"))] {
                    if role == 0 && cfg.network.use_bridges {
                        continue;
                    }
                    let pool = st.role_pool[role];
                    let line = if st.role_capped[role] {
                        crate::trf!(
                            "strategy.picks_capped",
                            role = name,
                            pool = pool,
                            picked = st.role_picked[role],
                            max = max,
                            pct = format!("{:.1}", max as f32 * 100.0 / pool.max(1) as f32)
                        )
                    } else {
                        crate::trf!("strategy.picks_line", role = name, pool = pool, picked = st.role_picked[role])
                    };
                    ui.label(
                        RichText::new(line)
                            .size(12.5)
                            .color(if st.role_capped[role] { palette.status_warn } else { palette.text_primary }),
                    );
                }
                ui.label(
                    RichText::new(crate::trf!("monitor.relays.consensus_relays_not_recommended_unsuitable_offline", a0 = st.total_routers, a1 = st.excluded_bad_flags, a2 = st.excluded_low_bw, a3 = st.excluded_high_ping, a4 = st.excluded_low_version, a5 = st.excluded_low_uptime, a6 = st.excluded_country, a7 = st.excluded_duplicate_diversity, a8 = st.onionoo_enriched_count))
                        .size(12.0)
                        .color(palette.text_secondary),
                );
            }
        }
    });

    // Result + apply
    ui.add_space(10.0);
    let pv = preview(ui.ctx(), cfg, routers);
    fluent_card(ui, palette, |ui| {
        ui.label(RichText::new(crate::i18n::tr("strategy.result")).strong().size(15.0));
        ui.add_space(4.0);
        if routers.is_empty() {
            ui.label(RichText::new(crate::i18n::tr("strategy.no_consensus")).size(12.5).color(palette.status_warn));
        }
        let (lvl, col) = level_label(pv.level);
        ui.horizontal(|ui| {
            ui.label(RichText::new(crate::i18n::tr("strategy.anonymity")).size(13.0));
            ui.label(RichText::new(lvl).strong().size(13.0).color(col));
        });
        let names = |ccs: &[String]| -> String {
            ccs.iter().map(|c| crate::views::icons::country_name(c)).collect::<Vec<_>>().join("、")
        };
        if cfg.network.use_bridges {
            ui.label(RichText::new(crate::i18n::tr("strategy.entry_bridges")).size(12.5));
        } else {
            ui.label(
                RichText::new(crate::trf!("strategy.entry_line", avail = pv.entry_avail, total = pv.entry_total))
                    .size(12.5),
            );
            if let Some((scope, outside)) = pv.entry_split {
                ui.label(
                    RichText::new(crate::trf!("strategy.split_line", scope = scope, outside = outside))
                        .size(12.0)
                        .color(palette.text_secondary),
                );
            }
            if !pv.entry_ccs.is_empty() {
                ui.add(egui::Label::new(RichText::new(names(&pv.entry_ccs)).size(12.0).color(palette.text_secondary)).wrap());
            }
        }
        if pv.middle_ccs.is_empty() {
            ui.label(RichText::new(crate::i18n::tr("strategy.middle_line")).size(12.5));
        } else {
            ui.label(
                RichText::new(crate::trf!("strategy.middle_line_limited", avail = pv.middle_avail, total = pv.middle_total))
                    .size(12.5)
                    .color(palette.status_warn),
            );
            ui.add(egui::Label::new(RichText::new(names(&pv.middle_ccs)).size(12.0).color(palette.text_secondary)).wrap());
        }
        ui.label(RichText::new(crate::trf!("strategy.exit_line", avail = pv.exit_avail, total = pv.exit_total)).size(12.5));
        if let Some((scope, outside)) = pv.exit_split {
            ui.label(
                RichText::new(crate::trf!("strategy.split_line", scope = scope, outside = outside))
                    .size(12.0)
                    .color(palette.text_secondary),
            );
        }
        if !pv.exit_ccs.is_empty() {
            ui.add(egui::Label::new(RichText::new(names(&pv.exit_ccs)).size(12.0).color(palette.text_secondary)).wrap());
        }
        if !cfg.strategy.exclude_countries.is_empty() {
            ui.add(
                egui::Label::new(
                    RichText::new(crate::trf!("strategy.exclude_line", list = names(&cfg.strategy.exclude_countries)))
                        .size(12.5),
                )
                .wrap(),
            );
        }
        ui.add_space(6.0);
        let current_sig = cfg.lists.selection_signature();
        let status = if !cfg.strategy.applied {
            (crate::i18n::tr("strategy.status.not_applied"), palette.text_secondary)
        } else if cfg.strategy.applied_sig == current_sig {
            (crate::i18n::tr("strategy.status.applied"), palette.status_ok)
        } else {
            (crate::i18n::tr("strategy.status.modified"), palette.status_warn)
        };
        ui.horizontal(|ui| {
            if fluent_primary_button(ui, palette, Id::new("strat_apply"), crate::i18n::tr("strategy.apply"), 140.0).clicked() {
                action = Some(StrategyAction::Apply);
            }
            ui.add_space(8.0);
            ui.label(RichText::new(status.0).size(12.5).color(status.1));
        });
        ui.label(RichText::new(crate::i18n::tr("strategy.apply_note")).size(11.5).color(palette.text_secondary));
    });

    // Advanced mode
    ui.add_space(10.0);
    fluent_card(ui, palette, |ui| {
        ui.horizontal(|ui| {
            ui.label(RichText::new(crate::i18n::tr("strategy.advanced")).strong().size(14.0));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add_space(12.0);
                let mut adv = cfg.strategy.advanced_mode;
                if fluent_toggle(ui, palette, &mut adv, "").changed() && adv && !p_onionoo_ready {
                    action = Some(StrategyAction::NeedOnionoo(OnionooGate::Advanced));
                } else if adv != cfg.strategy.advanced_mode {
                    cfg.strategy.advanced_mode = adv;
                    // The "exclude as exit" list exists only in advanced mode: it is switched
                    // off with the mode (it is hidden then) and back on with it.
                    cfg.lists.use_exclude_exit_nodes =
                        cfg.strategy.advanced_mode && !cfg.lists.exclude_exit_nodes.is_empty();
                    action = Some(StrategyAction::Save);
                }
            });
        });
        ui.add(
            egui::Label::new(RichText::new(crate::i18n::tr("strategy.advanced_desc")).size(12.0).color(palette.text_secondary))
                .wrap(),
        );
    });
    action
}

/// Country table (former Country Filter page) bound to the strategy: entry / middle /
/// exit are editable for the custom scope and show the scope's countries otherwise;
/// exclude and ★ favorites can be set with any scope. Returns true when the strategy or
/// the favorites changed.
#[allow(clippy::too_many_arguments)]
fn country_table(
    ui: &mut Ui,
    palette: &FluentPalette,
    t: &crate::i18n::Texts,
    cfg: &mut AppConfig,
    routers: &[RouterInfo],
    filter_search: &mut String,
    only_selected: &mut bool,
    jump_country: &mut Option<String>,
    template_store: &mut FilterTemplateStore,
    template_name_draft: &mut String,
    selected_template_idx: &mut usize,
    templates_path: &Path,
) -> bool {
    let st = cfg.strategy.clone();
    let custom = st.scope == StrategyScope::Custom;
    let as_cc = |v: &[String]| v.iter().map(|c| format!("{{{c}}}")).collect::<Vec<_>>();
    let (e, x) = if custom {
        (st.custom_entry.clone(), st.custom_exit.clone())
    } else {
        scope_countries(&st, routers)
    };
    let view = ListsConfig {
        entry_nodes: as_cc(&e),
        middle_nodes: if custom { as_cc(&st.custom_middle) } else { Vec::new() },
        exit_nodes: as_cc(&x),
        exclude_nodes: as_cc(&st.exclude_countries),
        // Not part of the strategy: the manual "exclude as exit" list, edited in place.
        exclude_exit_nodes: cfg.lists.exclude_exit_nodes.clone(),
        use_entry_nodes: true,
        use_middle_nodes: true,
        use_exit_nodes: true,
        use_exclude_nodes: true,
        ..Default::default()
    };
    let real = std::mem::replace(&mut cfg.lists, view);
    let fav_before = cfg.filter.favorite_countries.clone();
    let act = crate::views::settings::render_country_table(
        ui,
        palette,
        t,
        cfg,
        routers,
        filter_search,
        only_selected,
        jump_country,
        template_store,
        template_name_draft,
        selected_template_idx,
        templates_path,
        !custom,
        st.advanced_mode || custom,
        st.advanced_mode,
    );
    let view = std::mem::replace(&mut cfg.lists, real);
    let mut changed = act.is_some() || cfg.filter.favorite_countries != fav_before;
    if view.exclude_exit_nodes != cfg.lists.exclude_exit_nodes {
        cfg.lists.use_exclude_exit_nodes = !view.exclude_exit_nodes.is_empty();
        cfg.lists.exclude_exit_nodes = view.exclude_exit_nodes.clone();
        changed = true;
    }
    let sorted = |v: Vec<String>| {
        let mut v = v;
        v.sort();
        v.dedup();
        v
    };
    let exclude = sorted(ListsConfig::countries_in(&view.exclude_nodes));
    if exclude != cfg.strategy.exclude_countries {
        cfg.strategy.exclude_countries = exclude;
        changed = true;
    }
    if custom {
        let (ne, nm, nx) = (
            sorted(ListsConfig::countries_in(&view.entry_nodes)),
            sorted(ListsConfig::countries_in(&view.middle_nodes)),
            sorted(ListsConfig::countries_in(&view.exit_nodes)),
        );
        if ne != cfg.strategy.custom_entry || nm != cfg.strategy.custom_middle || nx != cfg.strategy.custom_exit {
            cfg.strategy.custom_entry = ne;
            cfg.strategy.custom_middle = nm;
            cfg.strategy.custom_exit = nx;
            changed = true;
        }
    }
    changed
}

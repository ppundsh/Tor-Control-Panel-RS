//! Advanced Tor options (stream isolation, guards, dormant mode, node selection,
//! accounting, Happy Families, exit-policy hardening, DoS fine tuning, onion-service
//! extras), the bridge source / cache card and the custom-translation card.
//!
//! Every label comes from `Texts::x(key)` so custom translation files can override it.
use crate::widgets::HelpHint;
use crate::i18n::Texts;
use crate::theme_win11::FluentPalette;
use crate::views::SettingsSub;
use crate::views::settings::{
    win11_hosts_style_list_row_core, win11_text_setting_row, win11_text_setting_row_ex,
    SettingsAction,
};
use crate::widgets::{
    fluent_button, fluent_card, fluent_card_divider, fluent_dropdown, fluent_flat_text_button, fluent_section_heading,
    fluent_setting_toggle_row, row_label,
};
use egui::{Id, RichText, Ui};
use std::str::FromStr;
use tcp_core::config::{
    AccountingRule, AppConfig, AutoBool, BridgeFileFormat, BridgeSource, LineEnding, ServerMode,
    SocksOnionMode,
};
use tcp_core::models::RouterInfo;

/// Number row where 0 means "tor default", displaying a semantic default string and optional unit.
#[allow(clippy::too_many_arguments)]
fn num_row_ex<T>(
    ui: &mut Ui,
    palette: &FluentPalette,
    t: &Texts,
    key: &'static str,
    value: &mut T,
    hint: &str,
    default_display: &str,
    unit_suffix: Option<&str>,
) where
    T: FromStr + ToString + Copy + PartialEq + Default,
{
    let mut s = if *value == T::default() {
        String::new()
    } else {
        value.to_string()
    };
    let before = s.clone();
    with_hint(ui, t.x_hint(key), |ui| {
        win11_text_setting_row_ex(
            ui,
            palette,
            t,
            Id::new(("adv_num", key)),
            t.x(key),
            &mut s,
            hint,
            Some(default_display),
            unit_suffix,
        );
    });
    if s != before {
        let s = s.trim();
        if s.is_empty() {
            *value = T::default();
        } else if let Ok(v) = s.parse::<T>() {
            *value = v;
        }
    }
}

/// Number row where empty means "consensus / tor default" (`None`), displaying a semantic
/// default label and optional unit suffix.
#[allow(clippy::too_many_arguments)]
fn opt_num_row_ex<T>(
    ui: &mut Ui,
    palette: &FluentPalette,
    t: &Texts,
    key: &'static str,
    value: &mut Option<T>,
    hint: &str,
    default_display: &str,
    unit_suffix: Option<&str>,
) where
    T: FromStr + ToString + Copy,
{
    let mut s = value.map(|v| v.to_string()).unwrap_or_default();
    let before = s.clone();
    with_hint(ui, t.x_hint(key), |ui| {
        win11_text_setting_row_ex(
            ui,
            palette,
            t,
            Id::new(("adv_opt", key)),
            t.x(key),
            &mut s,
            hint,
            Some(default_display),
            unit_suffix,
        );
    });
    if s != before {
        let s = s.trim();
        if s.is_empty() {
            *value = None;
        } else if let Ok(v) = s.parse::<T>() {
            *value = Some(v);
        }
    }
}

fn text_row(
    ui: &mut Ui,
    palette: &FluentPalette,
    t: &Texts,
    key: &'static str,
    value: &mut String,
    hint: &str,
) {
    with_hint(ui, t.x_hint(key), |ui| {
        win11_text_setting_row(ui, palette, t, Id::new(("adv_txt", key)), t.x(key), value, hint, false);
    });
}

fn text_row_ex(
    ui: &mut Ui,
    palette: &FluentPalette,
    t: &Texts,
    key: &'static str,
    value: &mut String,
    hint: &str,
    default_display: Option<&str>,
) {
    with_hint(ui, t.x_hint(key), |ui| {
        win11_text_setting_row_ex(
            ui,
            palette,
            t,
            Id::new(("adv_txt", key)),
            t.x(key),
            value,
            hint,
            default_display,
            None,
        );
    });
}

/// A comma-separated list setting, managed entry by entry.
fn list_row(
    ui: &mut Ui,
    palette: &FluentPalette,
    t: &Texts,
    key: &'static str,
    value: &mut String,
    example: &str,
) {
    with_hint(ui, t.x_hint(key), |ui| {
        crate::views::settings::win11_csv_list_row(ui, palette, t, Id::new(("adv_list", key)), t.x(key), value, example);
    });
}

/// Shows `hint` when hovering anywhere over the row drawn by `add` (if non-empty).
fn with_hint(ui: &mut Ui, hint: &str, add: impl FnOnce(&mut Ui)) {
    let resp = ui.scope(add).response;
    if !hint.is_empty() {
        resp.help(hint);
    }
}

fn toggle(ui: &mut Ui, palette: &FluentPalette, t: &Texts, key: &'static str, value: &mut bool) {
    let r = fluent_setting_toggle_row(ui, palette, value, t.x(key));
    let hint = t.x_hint(key);
    if !hint.is_empty() {
        r.help(hint);
    }
}

fn auto_bool_row(
    ui: &mut Ui,
    palette: &FluentPalette,
    t: &Texts,
    key: &'static str,
    value: &mut AutoBool,
) {
    ui.horizontal(|ui| {
        let hint = t.x_hint(key);
        if hint.is_empty() {
            row_label(ui, palette, t.x(key));
        } else {
            crate::widgets::row_label_hint(ui, palette, t.x(key), hint);
        }
        let ab = [
            (AutoBool::Auto, t.ab_auto),
            (AutoBool::Enabled, t.ab_enabled),
            (AutoBool::Disabled, t.ab_disabled),
        ];
        fluent_dropdown(ui, palette, Id::new(("adv_ab", key)), value, &ab, 130.0);
    });
}

fn defense_type_row(
    ui: &mut Ui,
    palette: &FluentPalette,
    t: &Texts,
    key: &'static str,
    value: &mut Option<u8>,
    allow_close: bool,
) {
    ui.horizontal(|ui| {
        row_label(ui, palette, t.x(key));
        let mut opts = vec![
            (None, t.x("adv.dos.type_default")),
            (Some(1u8), t.x("adv.dos.type_none")),
            (Some(2u8), t.x("adv.dos.type_refuse")),
        ];
        if allow_close {
            opts.push((Some(3u8), t.x("adv.dos.type_close")));
        }
        fluent_dropdown(ui, palette, Id::new(("adv_dt", key)), value, &opts, 200.0);
    });
}

fn section(ui: &mut Ui, palette: &FluentPalette, title: &str) {
    if !crate::widgets::directly_after_section_heading(ui) {
        ui.add_space(6.0);
        fluent_card_divider(ui, palette);
        ui.add_space(2.0);
    }
    ui.label(
        RichText::new(title)
            .size(13.0)
            .strong()
            .color(palette.text_secondary),
    );
}

/// Network page: stream isolation, SOCKS hardening, guards, dormant mode. Returns
/// true when a setting applied at once (and saved at once) changed.
pub fn render_client_advanced(
    ui: &mut Ui,
    palette: &FluentPalette,
    t: &Texts,
    cfg: &mut AppConfig,
) -> bool {
    let server_on = cfg.server.mode != tcp_core::config::ServerMode::None;
    let iso_before = cfg.network.isolate_by_app;
    fluent_card(ui, palette, |ui| {
        let n = &mut cfg.network;
        fluent_section_heading(ui, palette, t.x("adv.client.isolation"));
        toggle(ui, palette, t, "adv.client.iso_by_app", &mut n.isolate_by_app);
        toggle(
            ui,
            palette,
            t,
            "adv.client.iso_dest_addr",
            &mut n.socks_isolate_dest_addr,
        );
        toggle(
            ui,
            palette,
            t,
            "adv.client.iso_dest_port",
            &mut n.socks_isolate_dest_port,
        );
        toggle(
            ui,
            palette,
            t,
            "adv.client.iso_socks_auth",
            &mut n.socks_isolate_socks_auth,
        );
        toggle(
            ui,
            palette,
            t,
            "adv.client.keepalive_iso",
            &mut n.socks_keepalive_isolate_socks_auth,
        );
        toggle(
            ui,
            palette,
            t,
            "adv.client.iso_client_addr",
            &mut n.socks_isolate_client_addr,
        );
        toggle(
            ui,
            palette,
            t,
            "adv.client.iso_client_proto",
            &mut n.socks_isolate_client_protocol,
        );

    });
    ui.add_space(10.0);
    fluent_card(ui, palette, |ui| {
        let n = &mut cfg.network;
        fluent_section_heading(ui, palette, t.x("adv.client.dest"));
        ui.horizontal(|ui| {
            row_label(ui, palette, t.x("adv.client.onion_mode"));
            let modes = [
                (SocksOnionMode::Allow, t.x("adv.client.onion_allow")),
                (SocksOnionMode::Block, t.x("adv.client.onion_block")),
                (SocksOnionMode::Only, t.x("adv.client.onion_only")),
            ];
            fluent_dropdown(
                ui,
                palette,
                Id::new("adv_onion_mode"),
                &mut n.socks_onion_mode,
                &modes,
                260.0,
            );
        });
        ui.add_enabled_ui(n.socks_onion_mode != SocksOnionMode::Only, |ui| {
            toggle(
                ui,
                palette,
                t,
                "adv.client.no_dns",
                &mut n.socks_no_dns_request,
            );
            toggle(
                ui,
                palette,
                t,
                "adv.client.ipv4_traffic",
                &mut n.socks_ipv4_traffic,
            );
            toggle(
                ui,
                palette,
                t,
                "adv.client.ipv6_traffic",
                &mut n.socks_ipv6_traffic,
            );
            toggle(
                ui,
                palette,
                t,
                "adv.client.prefer_ipv6",
                &mut n.socks_prefer_ipv6,
            );
        });
        if n.socks_onion_mode != SocksOnionMode::Only
            && !n.socks_ipv4_traffic
            && !n.socks_ipv6_traffic
        {
            ui.label(
                RichText::new(t.x("adv.client.no_ip_warn"))
                    .size(12.0)
                    .color(palette.status_warn),
            );
        }
        toggle(
            ui,
            palette,
            t,
            "adv.client.no_prefer_v6_automap",
            &mut n.socks_no_prefer_ipv6_automap,
        );
        toggle(
            ui,
            palette,
            t,
            "adv.client.prefer_noauth",
            &mut n.socks_prefer_socks_no_auth,
        );
        toggle(
            ui,
            palette,
            t,
            "adv.client.extended_errors",
            &mut n.socks_extended_errors,
        );

    });
    ui.add_space(10.0);
    fluent_card(ui, palette, |ui| {
        let n = &mut cfg.network;
        fluent_section_heading(ui, palette, t.x("adv.client.socks"));
        toggle(ui, palette, t, "adv.client.safe_socks", &mut n.safe_socks);
        toggle(ui, palette, t, "adv.client.test_socks", &mut n.test_socks);
        list_row(ui, palette, t, "adv.client.warn_plain", &mut n.warn_plaintext_ports, "23");
        list_row(ui, palette, t, "adv.client.reject_plain", &mut n.reject_plaintext_ports, "23");
        list_row(ui, palette, t, "adv.client.socks_policy", &mut n.socks_policy, "accept 127.0.0.1");
        // ClientOnly is not written while this computer runs as a relay or bridge (the
        // server mode takes precedence), so the switch is shown as not applying then.
        ui.add_enabled_ui(!server_on, |ui| {
            if server_on {
                ui.multiply_opacity(0.45);
            }
            toggle(ui, palette, t, "adv.client.client_only", &mut n.client_only);
        });
        if server_on && n.client_only {
            ui.label(
                RichText::new(crate::i18n::tr("adv.client.client_only_server"))
                    .size(12.0)
                    .color(palette.status_warn),
            );
        }
        let def_32 = crate::trf!("settings.val.default_v", val = "32");
        num_row_ex(
            ui,
            palette,
            t,
            "adv.client.max_pending",
            &mut n.max_client_circuits_pending,
            "32",
            &def_32,
            None,
        );
        toggle(
            ui,
            palette,
            t,
            "adv.client.disable_network",
            &mut n.disable_network,
        );

    });
    ui.add_space(10.0);
    fluent_card(ui, palette, |ui| {
        let n = &mut cfg.network;
        fluent_section_heading(ui, palette, t.x("adv.client.guards"));
        let def_1 = crate::trf!("settings.val.default_v", val = "1");
        let day_unit = if t.is_en { "days" } else { "天" };
        num_row_ex(
            ui,
            palette,
            t,
            "adv.client.num_entry_guards",
            &mut n.num_entry_guards,
            "1",
            &def_1,
            None,
        );
        num_row_ex(
            ui,
            palette,
            t,
            "adv.client.guard_lifetime",
            &mut n.guard_lifetime_days,
            "30 - 1800",
            crate::i18n::tr("settings.val.default_consensus"),
            Some(day_unit),
        );

    });
    ui.add_space(10.0);
    fluent_card(ui, palette, |ui| {
        let n = &mut cfg.network;
        fluent_section_heading(ui, palette, t.x("adv.client.dormant"));
        toggle(
            ui,
            palette,
            t,
            "adv.client.dormant_first",
            &mut n.dormant_on_first_startup,
        );
        toggle(
            ui,
            palette,
            t,
            "adv.client.dormant_enabled",
            &mut n.dormant_timeout_enabled,
        );
        // The timeout and its exception only matter while the idle timeout is on.
        if n.dormant_timeout_enabled {
            let min_unit = if t.is_en { "min" } else { "分" };
            let def_dorm = crate::trf!(
                "settings.val.default_v",
                val = format!("1440 {min_unit}")
            );
            opt_num_row_ex(
                ui,
                palette,
                t,
                "adv.client.dormant_timeout",
                &mut n.dormant_client_timeout,
                "1440",
                &def_dorm,
                Some(min_unit),
            );
            toggle(
                ui,
                palette,
                t,
                "adv.client.dormant_idle",
                &mut n.dormant_timeout_disabled_by_idle_streams,
            );
        }
        toggle(ui, palette, t, "adv.client.dormant_cancel", &mut n.dormant_canceled_by_startup);
    });
    cfg.network.isolate_by_app != iso_before
}

/// Lists page: ExcludeExitNodes, GeoIPExcludeUnknown, MapAddress, LongLivedPorts.
pub fn render_nodes_advanced(
    ui: &mut Ui,
    palette: &FluentPalette,
    t: &Texts,
    cfg: &mut AppConfig,
    routers: &[RouterInfo],
) -> Option<SettingsAction> {
    let mut action = None;
    ui.add_space(10.0);
    fluent_card(ui, palette, |ui| {
        fluent_section_heading(ui, palette, t.x("adv.nodes.title"));
        let l = &mut cfg.lists;
        // ExcludeExitNodes only removes exits; "Excluded nodes" on the lists above removes
        // relays from every position. Edited by hand in advanced selection mode only.
        let node_adv = crate::widgets::node_advanced(ui.ctx());
        if node_adv {
        let row = ui.scope(|ui| {
            crate::views::settings::win11_hosts_style_list_row_core_ex(
                ui,
                palette,
                t,
                Id::new("adv_exclude_exit"),
                t.x("adv.nodes.exclude_exit"),
                &mut l.exclude_exit_nodes,
                Some(&mut l.use_exclude_exit_nodes),
                routers,
                t.x("adv.nodes.entry_label"),
                "{cn}, $FINGERPRINT, 1.2.3.0/24",
                t.x("adv.nodes.entry_invalid"),
                true,
                true,
                None,
                "exclude_exit",
            )
        });
        row.response.help(t.x_hint("adv.nodes.exclude_exit"));
        if row.inner {
            action = Some(SettingsAction::SaveConfig);
        }
        }
        auto_bool_row(
            ui,
            palette,
            t,
            "adv.nodes.geoip_unknown",
            &mut l.geoip_exclude_unknown,
        );
        if win11_hosts_style_list_row_core(
            ui,
            palette,
            t,
            Id::new("adv_map_address"),
            t.x("adv.nodes.map_address"),
            &mut l.map_address,
            Some(&mut l.use_map_address),
            &[],
            t.x("adv.nodes.map_label"),
            "www.example.com www.example.com.$FINGERPRINT.exit",
            t.x("adv.nodes.entry_invalid"),
            false,
        ) {
            action = Some(SettingsAction::SaveConfig);
        }
        list_row(ui, palette, t, "adv.nodes.long_lived", &mut l.long_lived_ports, "22");
    });
    action
}

/// Server page: accounting, Happy Families, exit-policy hardening, IPv6, outbound
/// binding, keys, statistics and DoS fine tuning.
pub fn render_server_advanced(
    ui: &mut Ui,
    palette: &FluentPalette,
    t: &Texts,
    cfg: &mut AppConfig,
    key_dir: &std::path::Path,
    which: SettingsSub,
) -> Option<SettingsAction> {
    let mut action = None;
    if which == SettingsSub::ServerAdvanced {
        let mode = cfg.server.preferred_mode;
        let happy_families =
            crate::widgets::tor_supports(ui.ctx(), tcp_core::models::TorVersion::HAPPY_FAMILIES);
        fluent_card(ui, palette, |ui| {
            let s = &mut cfg.server;
            fluent_section_heading(ui, palette, t.x("adv.server.accounting"));
            num_row_ex(
                ui,
                palette,
                t,
                "adv.server.acct_max",
                &mut s.accounting_max_gb,
                "500",
                crate::i18n::tr("settings.val.unlimited"),
                Some("GB"),
            );
            ui.add_enabled_ui(s.accounting_max_gb > 0, |ui| {
                ui.horizontal(|ui| {
                    row_label(ui, palette, t.x("adv.server.acct_rule"));
                    let rules = [
                        (AccountingRule::Sum, crate::i18n::tr("settings.acct_rule.sum")),
                        (AccountingRule::Max, crate::i18n::tr("settings.acct_rule.max")),
                        (AccountingRule::In, crate::i18n::tr("settings.acct_rule.in")),
                        (AccountingRule::Out, crate::i18n::tr("settings.acct_rule.out")),
                    ];
                    fluent_dropdown(
                        ui,
                        palette,
                        Id::new("adv_acct_rule"),
                        &mut s.accounting_rule,
                        &rules,
                        175.0,
                    );
                });
                let def_acct_start = crate::trf!(
                    "settings.val.default_v",
                    val = if t.is_en { "month 1 00:00" } else { "每月 1 日 00:00" }
                );
                text_row_ex(
                    ui,
                    palette,
                    t,
                    "adv.server.acct_start",
                    &mut s.accounting_start,
                    "month 1 00:00",
                    Some(&def_acct_start),
                );
            });

        });
        if mode != ServerMode::Bridge && happy_families {
            ui.add_space(10.0);
            fluent_card(ui, palette, |ui| {
                let s = &mut cfg.server;
                fluent_section_heading(ui, palette, t.x("adv.server.family"));
                text_row(
                    ui,
                    palette,
                    t,
                    "adv.server.family_id",
                    &mut s.family_id,
                    "*",
                );
                crate::reflow::wrapped(ui, |ui| {
                    ui.add_space(4.0);
                    if fluent_flat_text_button(
                        ui,
                        palette,
                        Id::new("adv_family_keygen"),
                        Some("🔑"),
                        crate::i18n::tr("adv_tools.family.generate_key"),
                    )
                    .on_hover_text(crate::i18n::tr("adv_tools.family.generate_key_hint"))
                    .clicked()
                    {
                        action = Some(SettingsAction::GenerateFamilyKey);
                    }
                    let dir = key_dir.display().to_string();
                    if fluent_flat_text_button(
                        ui,
                        palette,
                        Id::new("adv_family_keydir"),
                        Some("📋"),
                        crate::i18n::tr("adv_tools.family.copy_key_folder"),
                    )
                    .on_hover_text(&dir)
                    .clicked()
                    {
                        ui.ctx().copy_text(dir);
                    }
                });

            });
        }
        if mode == ServerMode::Exit {
            ui.add_space(10.0);
            fluent_card(ui, palette, |ui| {
                let s = &mut cfg.server;
                fluent_section_heading(ui, palette, t.x("adv.server.exit_policy"));
                toggle(
                    ui,
                    palette,
                    t,
                    "adv.server.reject_private",
                    &mut s.exit_policy_reject_private,
                );
                toggle(
                    ui,
                    palette,
                    t,
                    "adv.server.reject_local_if",
                    &mut s.exit_policy_reject_local_interfaces,
                );
                if happy_families {
                    toggle(
                        ui,
                        palette,
                        t,
                        "adv.server.reevaluate",
                        &mut s.reevaluate_exit_policy,
                    );
                }

            });
        }
        ui.add_space(10.0);
        fluent_card(ui, palette, |ui| {
            let s = &mut cfg.server;
            fluent_section_heading(ui, palette, t.x("adv.server.network"));
            toggle(
                ui,
                palette,
                t,
                "adv.server.addr_disable_v6",
                &mut s.address_disable_ipv6,
            );
            auto_bool_row(
                ui,
                palette,
                t,
                "adv.server.assume_reach_v6",
                &mut s.assume_reachable_ipv6,
            );
            text_row(
                ui,
                palette,
                t,
                "adv.server.outbound",
                &mut s.outbound_bind_address,
                "203.0.113.10",
            );
            text_row(
                ui,
                palette,
                t,
                "adv.server.outbound_or",
                &mut s.outbound_bind_address_or,
                "",
            );
            if mode == ServerMode::Exit {
                text_row(
                    ui,
                    palette,
                    t,
                    "adv.server.outbound_exit",
                    &mut s.outbound_bind_address_exit,
                    "",
                );
            }
            text_row(
                ui,
                palette,
                t,
                "adv.server.outbound_pt",
                &mut s.outbound_bind_address_pt,
                "",
            );

        });
        ui.add_space(10.0);
        fluent_card(ui, palette, |ui| {
            let s = &mut cfg.server;
            fluent_section_heading(ui, palette, t.x("adv.server.keys"));
            toggle(
                ui,
                palette,
                t,
                "adv.server.offline_key",
                &mut s.offline_master_key,
            );
            let day_unit = if t.is_en { "days" } else { "天" };
            let def_sign = crate::trf!("settings.val.default_v", val = format!("30 {day_unit}"));
            num_row_ex(
                ui,
                palette,
                t,
                "adv.server.signing_days",
                &mut s.signing_key_lifetime_days,
                "30",
                &def_sign,
                Some(day_unit),
            );
            let min_unit = if t.is_en { "min" } else { "分" };
            let def_hb = crate::trf!(
                "settings.val.default_v",
                val = format!("360 {min_unit}")
            );
            if s.heartbeat_period_min == Some(0) {
                let mut hb_str = crate::i18n::tr("settings.val.disabled").to_string();
                let before = hb_str.clone();
                with_hint(ui, t.x_hint("adv.server.heartbeat"), |ui| {
                    win11_text_setting_row_ex(
                        ui,
                        palette,
                        t,
                        Id::new(("adv_opt", "adv.server.heartbeat")),
                        t.x("adv.server.heartbeat"),
                        &mut hb_str,
                        "360",
                        Some(&def_hb),
                        Some(min_unit),
                    );
                });
                if hb_str != before {
                    let trm = hb_str.trim();
                    if trm.is_empty() {
                        s.heartbeat_period_min = None;
                    } else if let Ok(v) = trm.parse::<u32>() {
                        s.heartbeat_period_min = Some(v);
                    }
                }
            } else {
                opt_num_row_ex(
                    ui,
                    palette,
                    t,
                    "adv.server.heartbeat",
                    &mut s.heartbeat_period_min,
                    "360",
                    &def_hb,
                    Some(min_unit),
                );
            }
            toggle(
                ui,
                palette,
                t,
                "adv.server.extra_info",
                &mut s.extra_info_statistics,
            );
            toggle(
                ui,
                palette,
                t,
                "adv.server.overload",
                &mut s.overload_statistics,
            );

        });
        ui.add_space(10.0);
        fluent_card(ui, palette, |ui| {
            let s = &mut cfg.server;
            fluent_section_heading(ui, palette, t.x("adv.server.stats"));
            ui.label(
                RichText::new(t.x_hint("adv.server.stats"))
                    .size(12.0)
                    .color(palette.text_secondary),
            );
            toggle(
                ui,
                palette,
                t,
                "adv.server.cell_stats",
                &mut s.cell_statistics,
            );
            toggle(
                ui,
                palette,
                t,
                "adv.server.conn_dir_stats",
                &mut s.conn_direction_statistics,
            );
            if mode != ServerMode::Bridge {
                toggle(
                    ui,
                    palette,
                    t,
                    "adv.server.entry_stats",
                    &mut s.entry_statistics,
                );
            }
            if mode == ServerMode::Exit {
                toggle(
                    ui,
                    palette,
                    t,
                    "adv.server.exit_port_stats",
                    &mut s.exit_port_statistics,
                );
            }
            toggle(
                ui,
                palette,
                t,
                "adv.server.padding_stats",
                &mut s.padding_statistics,
            );
            if mode == ServerMode::Bridge {
                toggle(
                    ui,
                    palette,
                    t,
                    "adv.server.bridge_usage_cc",
                    &mut s.bridge_record_usage_by_country,
                );
            }

        });
        ui.add_space(10.0);
        fluent_card(ui, palette, |ui| {
            let s = &mut cfg.server;
            fluent_section_heading(ui, palette, t.x("adv.server.perf"));
            let sec_unit = if t.is_en { "s" } else { "秒" };
            let def_wait = crate::trf!("settings.val.default_v", val = format!("30 {sec_unit}"));
            let def_oq = crate::trf!("settings.val.default_v", val = "1750 ms");
            opt_num_row_ex(
                ui,
                palette,
                t,
                "adv.server.shutdown_wait",
                &mut s.shutdown_wait_length_secs,
                "30",
                &def_wait,
                Some(sec_unit),
            );
            opt_num_row_ex(
                ui,
                palette,
                t,
                "adv.server.onion_queue_delay",
                &mut s.max_onion_queue_delay_ms,
                "1750",
                &def_oq,
                Some("ms"),
            );

        });
        if mode == ServerMode::Exit {
            ui.add_space(10.0);
            fluent_card(ui, palette, |ui| {
                let s = &mut cfg.server;
                fluent_section_heading(ui, palette, t.x("adv.server.dns"));
                text_row(
                    ui,
                    palette,
                    t,
                    "adv.server.dns_resolv",
                    &mut s.server_dns_resolv_conf_file,
                    r"C:\Tor\resolv.conf",
                );
                toggle(
                    ui,
                    palette,
                    t,
                    "adv.server.dns_hijack",
                    &mut s.server_dns_detect_hijacking,
                );
                list_row(ui, palette, t, "adv.server.dns_test", &mut s.server_dns_test_addresses, "www.mit.edu");
                toggle(
                    ui,
                    palette,
                    t,
                    "adv.server.dns_randomize",
                    &mut s.server_dns_randomize_case,
                );
                toggle(
                    ui,
                    palette,
                    t,
                    "adv.server.dns_search",
                    &mut s.server_dns_search_domains,
                );
                toggle(
                    ui,
                    palette,
                    t,
                    "adv.server.dns_non_rfc953",
                    &mut s.server_dns_allow_non_rfc953_hostnames,
                );
                toggle(
                    ui,
                    palette,
                    t,
                    "adv.server.dns_broken",
                    &mut s.server_dns_allow_broken_config,
                );
            });
        }
    }
    if which == SettingsSub::ServerDos {
        let rate_unit = if t.is_en { "/s" } else { "/秒" };
        let sec_unit = if t.is_en { "s" } else { "秒" };
        let def_dos = |v: &str| crate::trf!("settings.val.default_v", val = v);
        fluent_card(ui, palette, |ui| {
            let s = &mut cfg.server;
            fluent_section_heading(ui, palette, t.x("adv.dos.circuit"));
            ui.label(
                RichText::new(t.x("adv.dos.note"))
                    .size(12.0)
                    .color(palette.text_secondary),
            );
            auto_bool_row(ui, palette, t, "adv.dos.circ_enabled", &mut s.dos_circuit_creation_enabled);
            opt_num_row_ex(
                ui,
                palette,
                t,
                "adv.dos.circ_rate",
                &mut s.dos_circuit_creation_rate,
                "3",
                &def_dos(&format!("3 {rate_unit}")),
                Some(rate_unit),
            );
            opt_num_row_ex(
                ui,
                palette,
                t,
                "adv.dos.circ_burst",
                &mut s.dos_circuit_creation_burst,
                "90",
                &def_dos("90"),
                None,
            );
            opt_num_row_ex(
                ui,
                palette,
                t,
                "adv.dos.circ_min_conn",
                &mut s.dos_circuit_creation_min_connections,
                "3",
                &def_dos("3"),
                None,
            );
            defense_type_row(
                ui,
                palette,
                t,
                "adv.dos.circ_type",
                &mut s.dos_circuit_creation_defense_type,
                false,
            );
            opt_num_row_ex(
                ui,
                palette,
                t,
                "adv.dos.circ_period",
                &mut s.dos_circuit_creation_defense_time_period_secs,
                "3600",
                &def_dos(&format!("3600 {sec_unit}")),
                Some(sec_unit),
            );
        });
        ui.add_space(10.0);
        fluent_card(ui, palette, |ui| {
            let s = &mut cfg.server;
            fluent_section_heading(ui, palette, t.x("adv.dos.connection"));
            auto_bool_row(ui, palette, t, "adv.dos.conn_enabled", &mut s.dos_connection_enabled);
            opt_num_row_ex(
                ui,
                palette,
                t,
                "adv.dos.conn_max",
                &mut s.dos_connection_max_concurrent_count,
                "100",
                &def_dos("100"),
                None,
            );
            defense_type_row(
                ui,
                palette,
                t,
                "adv.dos.conn_type",
                &mut s.dos_connection_defense_type,
                false,
            );
            opt_num_row_ex(
                ui,
                palette,
                t,
                "adv.dos.conn_rate",
                &mut s.dos_connection_connect_rate,
                "20",
                &def_dos(&format!("20 {rate_unit}")),
                Some(rate_unit),
            );
            opt_num_row_ex(
                ui,
                palette,
                t,
                "adv.dos.conn_burst",
                &mut s.dos_connection_connect_burst,
                "40",
                &def_dos("40"),
                None,
            );
            opt_num_row_ex(
                ui,
                palette,
                t,
                "adv.dos.conn_period",
                &mut s.dos_connection_connect_defense_time_period_secs,
                "86400",
                &def_dos(&format!("86400 {sec_unit}")),
                Some(sec_unit),
            );
        });
        ui.add_space(10.0);
        fluent_card(ui, palette, |ui| {
            let s = &mut cfg.server;
            fluent_section_heading(ui, palette, t.x("adv.dos.stream"));
            auto_bool_row(ui, palette, t, "adv.dos.stream_enabled", &mut s.dos_stream_creation_enabled);
            opt_num_row_ex(
                ui,
                palette,
                t,
                "adv.dos.stream_rate",
                &mut s.dos_stream_creation_rate,
                "100",
                &def_dos(&format!("100 {rate_unit}")),
                Some(rate_unit),
            );
            opt_num_row_ex(
                ui,
                palette,
                t,
                "adv.dos.stream_burst",
                &mut s.dos_stream_creation_burst,
                "300",
                &def_dos("300"),
                None,
            );
            defense_type_row(
                ui,
                palette,
                t,
                "adv.dos.stream_type",
                &mut s.dos_stream_creation_defense_type,
                true,
            );
            auto_bool_row(
                ui,
                palette,
                t,
                "adv.dos.refuse_single_hop",
                &mut s.dos_refuse_single_hop_client_rendezvous,
            );
        });
    }
    action
}

/// Hidden services page: PublishHidServDescriptors and OnionBalance backends.
pub fn render_hs_advanced(ui: &mut Ui, palette: &FluentPalette, t: &Texts, cfg: &mut AppConfig) -> Option<SettingsAction> {
    let mut action = None;
    ui.add_space(10.0);
    fluent_card(ui, palette, |ui| {
        fluent_section_heading(ui, palette, t.x("adv.hs.title"));
        action = crate::views::settings::metrics_port_row(ui, palette, t, cfg);
        ui.add_space(2.0);
        fluent_card_divider(ui, palette);
        ui.add_space(2.0);
        toggle(
            ui,
            palette,
            t,
            "adv.hs.publish",
            &mut cfg.hidden_services.publish_descriptors,
        );
        if !cfg.hidden_services.services.is_empty() {
            section(ui, palette, t.x("adv.hs.onionbalance"));
        }
        for (i, hs) in cfg.hidden_services.services.iter_mut().enumerate() {
            let name = if hs.name.trim().is_empty() {
                format!("#{}", i + 1)
            } else {
                hs.name.clone()
            };
            ui.push_id(("adv_ob", i), |ui| {
                fluent_setting_toggle_row(ui, palette, &mut hs.onion_balance_instance, &name)
                    .help(t.x_hint("adv.hs.onionbalance"));
            });
        }
    });
    action
}

/// Bridges page: bridge source (settings / external file), file format, read-only
/// mode and the cache queue.
pub fn render_bridge_source_card(
    ui: &mut Ui,
    palette: &FluentPalette,
    t: &Texts,
    cfg: &mut AppConfig,
    cache_len: usize,
    queue_lines: &[String],
    file_status: &str,
) -> Option<SettingsAction> {
    let mut action = None;
    ui.add_space(10.0);
    fluent_card(ui, palette, |ui| {
        let open = crate::widgets::fold_card_header(
            ui,
            palette,
            Id::new("adv_bridge_source_card"),
            false,
            RichText::new(t.x("adv.br.title"))
                .size(16.5)
                .strong()
                .color(palette.text_primary),
            |_| {},
        );
        crate::widgets::animated_fold_body(ui, Id::new("adv_bridge_source_card"), open, |ui| {
        ui.add_space(2.0);
        let n = &mut cfg.network;
        ui.horizontal(|ui| {
            row_label(ui, palette, t.x("adv.br.source"));
            let mut idx = usize::from(n.bridges_source == BridgeSource::File);
            let labels = [t.x("adv.br.src_inline"), t.x("adv.br.src_file")];
            if crate::widgets::fluent_segmented(ui, palette, Id::new("adv_br_src_seg"), &mut idx, &labels) {
                n.bridges_source = if idx == 0 { BridgeSource::Inline } else { BridgeSource::File };
                action = Some(SettingsAction::SaveConfig);
            }
        });
        let slide = crate::list_anim::SwitchSlide::begin(ui, Id::new("adv_br_src_slide"), i32::from(n.bridges_source == BridgeSource::File));
        if n.bridges_source == BridgeSource::File {
            ui.horizontal(|ui| {
                let mut path = n.bridges_file_path.clone();
                win11_text_setting_row(
                    ui,
                    palette,
                    t,
                    Id::new("adv_br_path"),
                    t.x("adv.br.path"),
                    &mut path,
                    r"D:\Tor\bridges.txt",
                    false,
                );
                if path != n.bridges_file_path {
                    n.bridges_file_path = path;
                    action = Some(SettingsAction::SaveConfig);
                }
            });
            ui.horizontal(|ui| {
                if fluent_button(
                    ui,
                    palette,
                    Id::new("adv_br_browse"),
                    t.x("adv.br.browse"),
                    120.0,
                )
                .clicked()
                {
                    if let Some(p) = rfd::FileDialog::new()
                        .add_filter("Bridges", &["txt", "conf", "torrc"])
                        .pick_file()
                    {
                        n.bridges_file_path = p.display().to_string();
                        action = Some(SettingsAction::ReloadBridgesFile);
                    }
                }
                if fluent_button(
                    ui,
                    palette,
                    Id::new("adv_br_reload"),
                    t.x("adv.br.reload"),
                    120.0,
                )
                .clicked()
                {
                    action = Some(SettingsAction::ReloadBridgesFile);
                }
            });
            if !file_status.is_empty() {
                ui.label(
                    RichText::new(file_status)
                        .size(12.0)
                        .color(palette.text_secondary),
                );
            }
            toggle(
                ui,
                palette,
                t,
                "adv.br.read_only",
                &mut n.bridges_file_read_only,
            );
            ui.add_enabled_ui(!n.bridges_file_read_only, |ui| {
                ui.horizontal(|ui| {
                    row_label(ui, palette, t.x("adv.br.format"));
                    let f = [
                        (BridgeFileFormat::Plain, t.x("adv.br.fmt_plain")),
                        (BridgeFileFormat::TorrcPrefixed, t.x("adv.br.fmt_prefixed")),
                    ];
                    fluent_dropdown(
                        ui,
                        palette,
                        Id::new("adv_br_fmt"),
                        &mut n.bridges_file_format,
                        &f,
                        220.0,
                    );
                });
                ui.horizontal(|ui| {
                    row_label(ui, palette, t.x("adv.br.eol"));
                    let e = [
                        (LineEnding::CrLf, "CRLF (Windows)"),
                        (LineEnding::Lf, "LF (Unix)"),
                    ];
                    fluent_dropdown(
                        ui,
                        palette,
                        Id::new("adv_br_eol"),
                        &mut n.bridges_file_line_ending,
                        &e,
                        160.0,
                    );
                });
            });
        }
        slide.end(ui);

        section(ui, palette, t.x("adv.br.cache"));
        ui.label(
            RichText::new(t.x_hint("adv.br.cache"))
                .size(12.0)
                .color(palette.text_secondary),
        );
        if let Some(updated) = crate::views::settings::render_bridge_queue_row(
            ui,
            palette,
            t,
            t.x("adv.br.cache"),
            queue_lines,
            n.bridge_queue_size as usize,
        ) {
            action = Some(SettingsAction::SaveBridgeQueue(updated));
        }
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.spacing_mut().interact_size.y = 30.0;
            ui.label(
                RichText::new(format!(
                    "{} {cache_len} / {}",
                    t.x("adv.br.cache_count"),
                    n.bridge_queue_size
                ))
                .size(12.5)
                .color(palette.text_primary),
            );
            ui.add_space(6.0);
            ui.add_enabled_ui(cache_len > 0, |ui| {
                if fluent_button(
                    ui,
                    palette,
                    Id::new("adv_br_cache_clear"),
                    t.x("adv.br.cache_clear"),
                    120.0,
                )
                .clicked()
                {
                    action = Some(SettingsAction::ClearBridgeCache);
                }
            });
        });
        });
    });
    action
}

/// General page: custom translations (load report, template export, reload).
pub fn render_translations_card(
    ui: &mut Ui,
    palette: &FluentPalette,
    t: &Texts,
    dir_display: &str,
    report: &[String],
) -> Option<SettingsAction> {
    let mut action = None;
    ui.add_space(10.0);
    fluent_card(ui, palette, |ui| {
        fluent_section_heading(ui, palette, t.x("adv.tr.title"));
        ui.label(
            RichText::new(t.x_hint("adv.tr.title"))
                .size(12.0)
                .color(palette.text_secondary),
        );
        ui.label(
            RichText::new(format!("{} {dir_display}", t.x("adv.tr.dir")))
                .size(12.0)
                .color(palette.text_primary),
        );
        ui.horizontal(|ui| {
            if fluent_button(
                ui,
                palette,
                Id::new("adv_tr_export"),
                t.x("adv.tr.export"),
                160.0,
            )
            .clicked()
            {
                action = Some(SettingsAction::ExportTranslationTemplate);
            }
            if fluent_button(
                ui,
                palette,
                Id::new("adv_tr_reload"),
                t.x("adv.tr.reload"),
                160.0,
            )
            .clicked()
            {
                action = Some(SettingsAction::ReloadTranslations);
            }
        });
        for line in report.iter().take(12) {
            ui.label(RichText::new(line).size(12.0).color(palette.text_secondary));
        }
    });
    action
}

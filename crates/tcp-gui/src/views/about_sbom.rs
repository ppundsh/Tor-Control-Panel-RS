use crate::sbom::{export_cyclonedx_json, ExternalComponentInfo, SbomPackage};
use crate::theme_win11::FluentPalette;
use crate::widgets::{fluent_card, fluent_flat_text_button, remaining_viewport_height};
use egui::{Id, RichText, Ui};
use egui_extras::{Column, TableBuilder};

pub fn render_about_sbom(
    ui: &mut Ui,
    palette: &FluentPalette,
    crates: &[SbomPackage],
    externals: &[ExternalComponentInfo],
    sbom_search: &mut String,
    export_status: &mut String,
    cfg: &mut tcp_core::config::AppConfig,
) -> Option<crate::views::settings::SettingsAction> {
    ui.heading(RichText::new(crate::i18n::tr("sbom.components_software_bill_materials_sbom")).size(22.0).strong());
    ui.add_space(10.0);
    // Program updates first (version, check, install).
    let action = crate::views::settings::render_app_update_card(ui, palette, cfg);
    ui.add_space(10.0);

    // Project license
    fluent_card(ui, palette, |ui| {
        crate::reflow::wrapped_controls(ui, |ui| {
            ui.label(RichText::new(crate::i18n::tr("sbom.project_license")).strong().size(15.0));
            let size = egui::TextStyle::Body.resolve(ui.style()).size;
            let button_w = crate::widgets::flat_button_width(ui, Some("🌐"), crate::i18n::tr("sbom.view_license_text"));
            let note = format!("{} v{} · {}", crate::APP_NAME, env!("CARGO_PKG_VERSION"), env!("CARGO_PKG_LICENSE"));
            crate::widgets::heading_note(ui, &note, size, palette.text_secondary, button_w);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if fluent_flat_text_button(ui, palette, Id::new("license_open_btn"), Some("🌐"), crate::i18n::tr("sbom.view_license_text"))
                    .clicked()
                {
                    crate::widgets::open_link(ui.ctx(), "https://www.gnu.org/licenses/gpl-3.0.html");
                }
            });
        });
        ui.add_space(4.0);
        ui.label(RichText::new(crate::i18n::tr("sbom.license_summary")).size(12.5));
        ui.label(
            RichText::new(crate::i18n::tr("sbom.license_third_party"))
                .size(12.0)
                .color(palette.text_secondary),
        );
    });

    ui.add_space(10.0);

    // External Tor Expert Bundle Binaries & Hashes
    fluent_card(ui, palette, |ui| {
        ui.label(RichText::new(crate::i18n::tr("sbom.external_components_tor_expert_bundle")).strong().size(15.0));
        ui.add_space(6.0);
        for ext in externals {
            crate::reflow::wrapped(ui, |ui| {
                let col = if ext.exists { palette.status_ok } else { palette.text_secondary };
                ui.colored_label(col, if ext.exists { "✔" } else { "○" });
                ui.strong(&ext.name);
                ui.label(format!("({})", ext.version));
                ui.label(RichText::new(&ext.role).color(palette.text_secondary));
            });
            if ext.exists {
                crate::ident::label(ui, palette, &format!("   SHA-256: {}", ext.sha256), 11.5, palette.text_secondary);
            }
        }
    });

    ui.add_space(10.0);

    // Embedded Rust Crates SBOM Table + Export
    // Folded by default: the list is for reference; the export is what scanners use.
    let open_id = Id::new("sbom_crates_open");
    let mut open = crate::widgets::fold_get(ui.ctx(), &crate::widgets::fold_key(open_id), false);
    let open_t = crate::motion::spring_bool(ui.ctx(), open_id.with("anim"), open);
    let body_t = crate::widgets::fold_anim_progress(ui.ctx(), open_id, open);
    let visual_open = open || body_t > 0.01;
    fluent_card(ui, palette, |ui| {
        let hdr_rect_id = open_id.with("hdr_rect");
        let hov_id = open_id.with("hdr_hov");
        let prev_rect = ui.ctx().data(|d| d.get_temp::<egui::Rect>(hdr_rect_id));
        let hdr_click = prev_rect.map(|r| ui.interact(r, open_id.with("head"), egui::Sense::click()));
        let was_hov = ui.ctx().data(|d| d.get_temp::<bool>(hov_id).unwrap_or(false));
        let hdr_hov_t = crate::motion::animate_bool_ease_in_out(ui.ctx(), open_id.with("hdr_hov_t"), was_hov);
        let bg_slot = ui.painter().add(egui::Shape::Noop);
        let head = ui.vertical(|ui| {
            let mut btn_hovered = false;
            crate::widgets::trailing_row(
                ui,
                |ui| {
                    let (r, _) =
                        ui.allocate_exact_size(egui::vec2(28.0, 20.0), egui::Sense::hover());
                    crate::motion::paint_morph_chevron(
                        ui.painter(),
                        r.center(),
                        4.0,
                        2.0,
                        open_t,
                        palette.text_secondary,
                    );
                    ui.add_space(6.0);
                    let exp_btn = fluent_flat_text_button(
                        ui,
                        palette,
                        Id::new("sbom_export_cdx_btn"),
                        Some("💾"),
                        crate::i18n::tr("sbom.export_cyclonedx_json"),
                    );
                    btn_hovered = exp_btn.hovered();
                    if exp_btn.clicked() {
                        if let Some(path) = rfd::FileDialog::new()
                            .set_file_name("tor-control-panel-rs-sbom.cdx.json")
                            .save_file()
                        {
                            let json = export_cyclonedx_json(crates, externals);
                            match std::fs::write(&path, json) {
                                Ok(_) => {
                                    *export_status =
                                        crate::trf!("sbom.exported", a0 = path.display())
                                }
                                Err(e) => {
                                    *export_status = crate::trf!("sbom.export_failed", e = e)
                                }
                            }
                        }
                    }
                },
                |ui| {
                ui.add(egui::Label::new(
                    RichText::new(crate::trf!(
                        "sbom.compiled_rust_components_sbom_crates",
                        a0 = crates.len()
                    ))
                    .strong()
                    .size(15.0),
                ).wrap())
                .on_hover_text(crate::trf!(
                    "sbom.crate_list_scope",
                    target = crate::sbom::SBOM_TARGET
                ))
                },
            );
            if !export_status.is_empty() {
                ui.colored_label(palette.accent, export_status.as_str());
            }
            ui.add(
                egui::Label::new(
                    RichText::new(crate::i18n::tr("sbom.crates_note"))
                        .size(12.0)
                        .color(palette.text_secondary),
                )
                .wrap(),
            );
            btn_hovered
        });
        let btn_hovered = head.inner;
        let hdr_rect = head.response.rect;
        ui.ctx().data_mut(|d| d.insert_temp(hdr_rect_id, hdr_rect));
        let div_y = hdr_rect.bottom() + 10.0;
        let full_hdr_rect = egui::Rect::from_min_max(
            egui::pos2(hdr_rect.left() - 14.0, hdr_rect.top() - 14.0),
            egui::pos2(
                hdr_rect.right() + 14.0,
                if visual_open { div_y } else { hdr_rect.bottom() + 14.0 },
            ),
        );
        let hovered_now = hdr_click.as_ref().is_some_and(egui::Response::hovered) && !btn_hovered;
        ui.ctx().data_mut(|d| d.insert_temp(hov_id, hovered_now));
        if hdr_hov_t > 0.01 {
            let bg = if palette.dark {
                crate::theme_win11::rgba(255, 255, 255, (14.0 * hdr_hov_t) as u8)
            } else {
                crate::theme_win11::rgba(0, 0, 0, (12.0 * hdr_hov_t) as u8)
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
            ui.painter()
                .set(bg_slot, egui::Shape::rect_filled(full_hdr_rect, cr, bg));
        }
        if visual_open {
            let cut_col = if palette.dark {
                egui::Color32::from_rgb(20, 20, 20)
            } else {
                egui::Color32::from_rgb(228, 228, 228)
            }
            .gamma_multiply(body_t.clamp(0.0, 1.0));
            ui.painter().line_segment(
                [
                    egui::pos2(full_hdr_rect.left(), div_y + 1.0),
                    egui::pos2(full_hdr_rect.right(), div_y + 1.0),
                ],
                egui::Stroke::new(2.0_f32, cut_col),
            );
        }
        if let Some(c) = hdr_click {
            if hovered_now {
                c.clone().on_hover_cursor(egui::CursorIcon::PointingHand);
            }
            if !btn_hovered && c.clicked() {
                open = !open;
                crate::widgets::fold_set(ui.ctx(), &crate::widgets::fold_key(open_id), open);
            }
        }
        if body_t > 0.01 {
            ui.add_space((12.0 - ui.spacing().item_spacing.y).max(2.0) * body_t);
        }
        crate::widgets::animated_fold_body(ui, open_id, open, |ui| {
        ui.add_space(2.0);
        ui.horizontal(|ui| {
            ui.label(crate::i18n::tr("sbom.filter_components"));
            ui.text_edit_singleline(sbom_search);
        });
        ui.add_space(6.0);

        let q = sbom_search.to_ascii_lowercase();
        let filtered: Vec<&SbomPackage> = crates
            .iter()
            .filter(|c| {
                q.is_empty()
                    || c.name.to_ascii_lowercase().contains(&q)
                    || c.license.to_ascii_lowercase().contains(&q)
            })
            .collect();

        let sbom_h = remaining_viewport_height(ui, 32.0, 240.0);
        let avail_w = ui.available_width();
        egui::ScrollArea::horizontal()
            .id_salt("sbom_crates_hscroll")
            .max_width(avail_w)
            .auto_shrink([false, true])
            .show(ui, |ui| {
        let sbom_w = avail_w.max(640.0);
        ui.set_min_width(sbom_w);
        ui.set_max_width(sbom_w);
        let desc_w = (sbom_w - (170.0 + 80.0 + 150.0 + 150.0) - 4.0 * ui.spacing().item_spacing.x - 18.0)
            .max(140.0);
        TableBuilder::new(ui)
            .id_salt("sbom_crates_table_v2")
            .striped(true)
            .resizable(true)
            .auto_shrink([false, true])
            .min_scrolled_height(sbom_h.min(240.0))
            .max_scroll_height(sbom_h)
            .column(Column::initial(170.0))
            .column(Column::initial(80.0))
            .column(Column::initial(150.0))
            .column(Column::initial(150.0))
            .column(Column::initial(desc_w).at_least(120.0).clip(true).resizable(false))
            .header(24.0, |mut h| {
                h.col(|ui| { ui.strong(crate::i18n::tr("sbom.crate_name")); });
                h.col(|ui| { ui.strong(crate::i18n::tr("sbom.version")); });
                h.col(|ui| { ui.strong(crate::i18n::tr("sbom.license_spdx")); });
                h.col(|ui| {
                    ui.strong(crate::i18n::tr("sbom.checksum")).on_hover_text(crate::i18n::tr("sbom.checksum_tip"));
                });
                h.col(|ui| { ui.strong(crate::i18n::tr("sbom.description")); });
            })
            .body(|mut body| {
                // Search: components move to their new places.
                let keys: Vec<u64> = filtered.iter().map(|c| crate::list_anim::key(&(&c.name, &c.version))).collect();
                let mut anim = crate::list_anim::ListAnim::begin(
                    body.ui_mut().ctx(),
                    Id::new("sbom_crates_table_v2"),
                    crate::list_anim::key(&q),
                    0,
                    0,
                    22.0,
                    || keys.clone(),
                );
                anim.set_viewport(body.ui_mut());
                body.rows(22.0, filtered.len(), |mut row| {
                    let ri = row.index();
                    let c = filtered[ri];
                    row.col(|ui| { anim.paint(ui, ri, keys[ri], |ui| { ui.label(&c.name); });
});
                    row.col(|ui| { anim.paint(ui, ri, keys[ri], |ui| { ui.label(&c.version); });
});
                    row.col(|ui| { anim.paint(ui, ri, keys[ri], |ui| { ui.label(&c.license); });
});
                    row.col(|ui| { anim.paint(ui, ri, keys[ri], |ui| {
                        if c.checksum.len() == 64 {
                            // Start and end shown; full value on hover, click copies it.
                            let short = format!("{}…{}", &c.checksum[..8], &c.checksum[56..]);
                            let r = ui
                                .add(egui::Label::new(RichText::new(short).monospace().size(11.5)).sense(egui::Sense::click()))
                                .on_hover_text(RichText::new(&c.checksum).monospace());
                            if r.clicked() {
                                ui.ctx().copy_text(c.checksum.clone());
                            }
                        } else {
                            ui.label(RichText::new("—").color(palette.text_secondary));
                        }
                    });
});
                    row.col(|ui| { anim.paint(ui, ri, keys[ri], |ui| { ui.label(&c.description); });
});
                });
            });
            });
        });
    });
    action
}

use crate::theme_win11::FluentPalette;
use egui::{pos2, vec2, Align2, Color32, CornerRadius, Frame, Id, Margin, Response, Sense, Stroke, Ui};

pub fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    // `Color32` holds premultiplied channels, so the blend is built the same way.
    // (Rebuilding it as "unmultiplied" multiplied the colour by its alpha a second
    // time: a fill fading in from transparent went darker than the background first,
    // which showed as a dark flash on hover and on clicks.)
    let t = t.clamp(0.0, 1.0);
    let mix = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color32::from_rgba_premultiplied(mix(a.r(), b.r()), mix(a.g(), b.g()), mix(a.b(), b.b()), mix(a.a(), b.a()))
}

#[cfg(test)]
mod lerp_tests {
    use super::*;

    #[test]
    fn fade_from_transparent_never_goes_darker_than_the_backdrop() {
        let fill = Color32::from_rgb(66, 66, 66);
        // Over a backdrop of grey 30: the blended result rises steadily from 30 to 66.
        let mut last = 30.0_f32;
        for i in 0..=10 {
            let c = lerp_color(Color32::TRANSPARENT, fill, i as f32 / 10.0);
            let over = c.r() as f32 + 30.0 * (1.0 - c.a() as f32 / 255.0);
            assert!(over >= last - 0.6, "step {i}: {over} < {last}");
            last = over;
        }
        assert_eq!(lerp_color(Color32::TRANSPARENT, fill, 1.0), fill);
        assert_eq!(lerp_color(Color32::TRANSPARENT, fill, 0.0), Color32::TRANSPARENT);
    }
}

const PAGE_CONTENT_WIDTH_KEY: &str = "tcp_page_content_max_w";

pub fn set_page_content_width(ctx: &egui::Context, width: f32) {
    ctx.data_mut(|d| d.insert_temp(Id::new(PAGE_CONTENT_WIDTH_KEY), width.max(200.0)));
    crate::reflow::set_width(ctx, width);
}

pub fn page_content_width(ctx: &egui::Context) -> Option<f32> {
    ctx.data(|d| d.get_temp::<f32>(Id::new(PAGE_CONTENT_WIDTH_KEY)))
}

/// Win11 Fluent rounded card container (borderless, no white outline).
pub fn fluent_card(ui: &mut Ui, palette: &FluentPalette, add_contents: impl FnOnce(&mut Ui)) {
    let outer_w = page_content_width(ui.ctx())
        .map(|w| ui.available_width().min(w))
        .unwrap_or_else(|| ui.available_width())
        .max(200.0);
    let inner_w = (outer_w - 28.0).max(140.0);
    let cursor = ui.cursor();
    let vp_bottom = ui.ctx().screen_rect().bottom();
    let max_bottom = ui
        .max_rect()
        .bottom()
        .max(vp_bottom)
        .max(cursor.min.y + 480.0);
    let child_max_rect = egui::Rect::from_min_max(
        cursor.min,
        pos2(cursor.min.x + outer_w, max_bottom),
    );
    ui.scope_builder(
        egui::UiBuilder::new()
            .max_rect(child_max_rect)
            .layout(egui::Layout::top_down(egui::Align::Min)),
        |ui| {
            ui.set_max_width(outer_w);
            let page_top = ui
                .ctx()
                .data(|d| d.get_temp::<(f32, egui::Rect)>(Id::new(PAGE_SCROLL_ORIGIN_KEY)))
                .map_or_else(|| ui.max_rect().top(), |(top, _)| top);
            crate::reflow::card(
                ui,
                page_top,
                |ui| {
                    Frame::NONE
                        .inner_margin(Margin::same(14))
                        .show(ui, |ui| {
                            ui.set_width(inner_w);
                            ui.set_max_width(inner_w);
                            add_contents(ui);
                        })
                        .response
                        .rect
                },
                |rect| egui::Shape::rect_filled(rect, CornerRadius::same(8), palette.bg_card),
            );
        },
    );
}

/// Win11 Fluent animated Toggle Switch (only the switch pill itself is clickable).
pub fn fluent_toggle(ui: &mut Ui, palette: &FluentPalette, checked: &mut bool, label: &str) -> Response {
    let desired_w = if label.is_empty() {
        40.0
    } else {
        let lw = ui.fonts(|f| f.layout_no_wrap(label.to_string(), egui::FontId::proportional(14.0), palette.text_primary).size().x);
        (50.0 + lw + 22.0).min(ui.available_width().max(40.0))
    };
    let desired_size = vec2(desired_w, 26.0);
    let start = crate::reflow::begin(ui);
    let (rect, row_resp) = ui.allocate_exact_size(desired_size, Sense::hover());

    let pill_w = 40.0;
    let pill_h = 20.0;
    let pill_rect = egui::Rect::from_min_size(
        pos2(rect.left(), rect.center().y - pill_h * 0.5),
        vec2(pill_w, pill_h),
    );
    let pill_id = row_resp.id.with("pill");
    let mut pill_resp = ui.interact(pill_rect, pill_id, Sense::click());
    if pill_resp.clicked() {
        *checked = !*checked;
        pill_resp.mark_changed();
    }

    let anim_t = crate::motion::spring_bool(ui.ctx(), pill_id, *checked);
    let color_t = anim_t.clamp(0.0, 1.0);
    let hover_t = crate::motion::animate_bool_ease_in_out(ui.ctx(), pill_id.with("hover"), pill_resp.hovered());
    if !label.is_empty() {
        let lw = ui
            .painter()
            .layout_no_wrap(label.to_string(), egui::FontId::proportional(14.0), palette.text_primary)
            .size()
            .x;
        note_row_title(ui, rect.with_min_x(rect.left() + 46.0), pos2(rect.left() + 50.0 + lw, ink_center_y(ui, label, 14.0, rect.center().y)));
        search_note(ui, label, rect);
    }

    if ui.is_rect_visible(rect) {
        let p = ui.painter();

        let off_fill = lerp_color(palette.bg_control, palette.bg_control_hover, hover_t);
        let on_fill = lerp_color(palette.accent, palette.accent_hover, hover_t);
        let fill = lerp_color(off_fill, on_fill, color_t);
        let border = lerp_color(palette.text_secondary, on_fill, color_t);

        p.rect(
            pill_rect,
            CornerRadius::same(10),
            fill,
            Stroke::new(1.0_f32, border),
            egui::StrokeKind::Inside,
        );

        let knob_r = 6.0 + hover_t * 0.8;
        let knob_x = egui::lerp((pill_rect.left() + 10.0)..=(pill_rect.right() - 10.0), anim_t)
            .clamp(pill_rect.left() + 8.5, pill_rect.right() - 8.5);
        let knob_color = lerp_color(palette.text_secondary, Color32::WHITE, color_t);
        p.circle_filled(pos2(knob_x, pill_rect.center().y), knob_r, knob_color);

        if !label.is_empty() {
            p.text(
                pos2(pill_rect.right() + 10.0, rect.center().y),
                Align2::LEFT_CENTER,
                label,
                egui::FontId::proportional(14.0),
                palette.text_primary,
            );
        }
    }

    crate::reflow::end(ui, pill_id, start, rect);
    pill_resp.on_hover_cursor(egui::CursorIcon::PointingHand).union(row_resp)
}

fn paint_fluent_checkbox_box(
    ui: &Ui,
    palette: &FluentPalette,
    box_rect: egui::Rect,
    anim_t: f32,
    hover_t: f32,
    checked: bool,
) {
    let p = ui.painter();
    let off_bg = lerp_color(palette.bg_control, palette.bg_control_hover, hover_t);
    let on_bg = lerp_color(palette.accent, palette.accent_hover, hover_t);
    let bg = lerp_color(off_bg, on_bg, anim_t);
    let border = lerp_color(palette.text_secondary, on_bg, anim_t);

    p.rect(
        box_rect,
        CornerRadius::same(4),
        bg,
        Stroke::new(1.0_f32, border),
        egui::StrokeKind::Inside,
    );

    if checked {
        // On enable: stroke the checkmark left-to-right along its two segments.
        if anim_t > 0.02 {
            let c = box_rect.center();
            let p0 = pos2(c.x - 4.5, c.y + 0.5);
            let p1 = pos2(c.x - 1.2, c.y + 3.8);
            let p2 = pos2(c.x + 5.0, c.y - 3.5);
            let d1 = p0.distance(p1);
            let d2 = p1.distance(p2);
            let split = d1 / (d1 + d2);
            let alpha = (anim_t * 5.0).clamp(0.0, 1.0);
            let st = Stroke::new(
                2.0_f32,
                crate::theme_win11::rgba(255, 255, 255, (alpha * 255.0) as u8),
            );
            let t1 = (anim_t / split).clamp(0.0, 1.0);
            p.line_segment([p0, p0.lerp(p1, t1)], st);
            if anim_t > split {
                let t2 = ((anim_t - split) / (1.0 - split)).clamp(0.0, 1.0);
                p.line_segment([p1, p1.lerp(p2, t2)], st);
            }
        }
    } else if anim_t > 0.05 {
        let check_color = crate::theme_win11::rgba(255, 255, 255, (anim_t * 255.0) as u8);
        let c = box_rect.center();
        let pts = [
            pos2(c.x - 4.5 * anim_t.max(0.6), c.y + 0.5),
            pos2(c.x - 1.2, c.y + 3.8 * anim_t.max(0.6)),
            pos2(c.x + 5.0 * anim_t.max(0.6), c.y - 3.5 * anim_t.max(0.6)),
        ];
        p.line_segment([pts[0], pts[1]], Stroke::new(2.0_f32, check_color));
        p.line_segment([pts[1], pts[2]], Stroke::new(2.0_f32, check_color));
    }
}

/// Win11 Fluent animated Checkbox (auto-sized to its label so inline rows stay compact).
pub fn fluent_checkbox(ui: &mut Ui, palette: &FluentPalette, checked: &mut bool, label: &str) -> Response {
    let font_id = egui::FontId::proportional(14.0);
    let text_w = ui.fonts(|f| f.layout_no_wrap(label.to_string(), font_id.clone(), palette.text_primary).size().x);
    let desired_size = vec2((28.0 + text_w + 6.0).min(ui.available_width()), 24.0);
    let start = crate::reflow::begin(ui);
    let (rect, mut resp) = ui.allocate_exact_size(desired_size, Sense::click());
    if resp.clicked() && !clicked_help_mark(ui, &resp) {
        *checked = !*checked;
        resp.mark_changed();
    }
    search_note(ui, label, rect);

    let anim_t = crate::motion::animate_bool_responsive_ease_in_out(ui.ctx(), resp.id, *checked);
    let hover_t = crate::motion::animate_bool_ease_in_out(ui.ctx(), resp.id.with("hover"), resp.hovered());

    if ui.is_rect_visible(rect) {
        let box_sz = 18.0;
        let box_rect = egui::Rect::from_min_size(
            pos2(rect.left(), rect.center().y - box_sz * 0.5),
            vec2(box_sz, box_sz),
        );
        paint_fluent_checkbox_box(ui, palette, box_rect, anim_t, hover_t, *checked);

        ui.painter().text(
            pos2(box_rect.right() + 8.0, rect.center().y),
            Align2::LEFT_CENTER,
            label,
            font_id,
            palette.text_primary,
        );
    }

    crate::reflow::end(ui, resp.id, start, rect);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Full-width Win11 setting row: title on the left, animated Toggle Switch on the right.
/// Only the toggle switch pill itself is clickable and hoverable (no full-row highlight).
pub fn fluent_setting_toggle_row(
    ui: &mut Ui,
    palette: &FluentPalette,
    checked: &mut bool,
    title: &str,
) -> Response {
    let row_w = ui.available_width().max(120.0);
    let pill_w = 40.0;
    let pill_h = 20.0;
    let text_max_w = (row_w - pill_w - 42.0).max(40.0);
    let galley = ui.painter().layout(
        title.to_string(),
        egui::FontId::proportional(13.5),
        palette.text_primary,
        text_max_w,
    );
    let row_h = (galley.size().y + 10.0).max(28.0);
    let (rect, row_resp) = ui.allocate_exact_size(vec2(row_w, row_h), Sense::hover());

    let pill_rect = egui::Rect::from_min_size(
        pos2(rect.right() - pill_w - 30.0, rect.center().y - pill_h * 0.5),
        vec2(pill_w, pill_h),
    );
    let pill_id = ui.make_persistent_id(title).with("toggle_pill");
    let mut pill_resp = ui.interact(pill_rect, pill_id, Sense::click());
    if pill_resp.clicked() {
        *checked = !*checked;
        pill_resp.mark_changed();
    }

    let anim_t = crate::motion::spring_bool(ui.ctx(), pill_id, *checked);
    let color_t = anim_t.clamp(0.0, 1.0);
    let hover_t = crate::motion::animate_bool_ease_in_out(ui.ctx(), pill_id.with("hover"), pill_resp.hovered());

    let first_row = galley.rows.first().map(|r| (r.rect.width(), r.rect.height())).unwrap_or((0.0, 16.0));
    let text_top = rect.center().y - galley.size().y * 0.5;
    note_row_title(ui, rect, pos2(rect.left() + 4.0 + first_row.0, ink_center_y(ui, title, 13.5, text_top + first_row.1 * 0.5)));
    search_note(ui, title, rect);
    if ui.is_rect_visible(rect) {
        let p = ui.painter();
        p.galley(pos2(rect.left() + ROW_TEXT_INSET, text_top), galley, palette.text_primary);

        let off_fill = lerp_color(palette.bg_control, palette.bg_control_hover, hover_t);
        let on_fill = lerp_color(palette.accent, palette.accent_hover, hover_t);
        let fill = lerp_color(off_fill, on_fill, color_t);
        let border = lerp_color(palette.text_secondary, on_fill, color_t);

        p.rect(
            pill_rect,
            CornerRadius::same(10),
            fill,
            Stroke::new(1.0_f32, border),
            egui::StrokeKind::Inside,
        );

        let knob_r = 6.0 + hover_t * 0.8;
        let knob_x = egui::lerp((pill_rect.left() + 10.0)..=(pill_rect.right() - 10.0), anim_t)
            .clamp(pill_rect.left() + 8.5, pill_rect.right() - 8.5);
        let knob_color = lerp_color(palette.text_secondary, Color32::WHITE, color_t);
        p.circle_filled(pos2(knob_x, pill_rect.center().y), knob_r, knob_color);
    }

    // Hover hints attached by callers cover the whole setting row, not just the pill.
    pill_resp.on_hover_cursor(egui::CursorIcon::PointingHand).union(row_resp)
}

/// Compact CBX-style animated Checkbox for table cells (with stable explicit `Id`).
pub fn fluent_checkbox_compact(
    ui: &mut Ui,
    palette: &FluentPalette,
    id: Id,
    checked: &mut bool,
) -> Response {
    let (rect, mut resp) = ui.allocate_exact_size(vec2(22.0, 20.0), Sense::click());
    if resp.clicked() {
        *checked = !*checked;
        resp.mark_changed();
    }

    let anim_t = crate::motion::animate_bool_responsive_ease_in_out(ui.ctx(), id, *checked);
    let hover_t = crate::motion::animate_bool_ease_in_out(ui.ctx(), id.with("hover"), resp.hovered());

    if ui.is_rect_visible(rect) {
        let box_rect = egui::Rect::from_center_size(rect.center(), vec2(18.0, 18.0));
        paint_fluent_checkbox_box(ui, palette, box_rect, anim_t, hover_t, *checked);
    }

    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Win11 Fluent animated Dropdown (ComboBox) with smooth popup fade/expand covering the button.
pub fn fluent_dropdown<T: PartialEq + Clone, S: AsRef<str>>(
    ui: &mut Ui,
    palette: &FluentPalette,
    id: Id,
    current: &mut T,
    options: &[(T, S)],
    width: f32,
) -> bool {
    let jobs: Vec<(T, egui::text::LayoutJob)> = options
        .iter()
        .map(|(v, s)| {
            let mut job = egui::text::LayoutJob::default();
            job.append(
                s.as_ref(),
                0.0,
                egui::TextFormat {
                    font_id: egui::FontId::proportional(13.5),
                    color: palette.text_primary,
                    ..Default::default()
                },
            );
            (v.clone(), job)
        })
        .collect();
    fluent_dropdown_jobs(ui, palette, id, current, &jobs, width)
}

/// Win11 Fluent animated Dropdown supporting rich `LayoutJob` items (e.g. colored icons),
/// opening directly over the trigger button.
pub fn fluent_dropdown_jobs<T: PartialEq + Clone>(
    ui: &mut Ui,
    palette: &FluentPalette,
    id: Id,
    current: &mut T,
    options: &[(T, egui::text::LayoutJob)],
    width: f32,
) -> bool {
    fluent_dropdown_icons(ui, palette, id, current, options, &[], width)
}

/// [`fluent_dropdown_jobs`] with a 16 px icon before each option (`icons[i]` for
/// `options[i]`; missing or None: no icon, the text stays aligned).
pub fn fluent_dropdown_icons<T: PartialEq + Clone>(
    ui: &mut Ui,
    palette: &FluentPalette,
    id: Id,
    current: &mut T,
    options: &[(T, egui::text::LayoutJob)],
    icons: &[Option<egui::TextureId>],
    width: f32,
) -> bool {
    const ICON: f32 = 16.0;
    let icon_w = if icons.iter().any(Option::is_some) { ICON + 6.0 } else { 0.0 };
    let icon_at = |i: usize| icons.get(i).copied().flatten();
    let paint_icon = |p: &egui::Painter, tex: egui::TextureId, left: f32, cy: f32| {
        let r = egui::Rect::from_min_size(pos2(left, cy - ICON * 0.5), vec2(ICON, ICON));
        p.image(tex, r, egui::Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0)), Color32::WHITE);
    };
    let mut changed = false;
    let selected_job = options
        .iter()
        .find(|(v, _)| v == current)
        .map(|(_, j)| j.clone())
        .unwrap_or_default();

    let selected_galley = ui.painter().layout_job(selected_job);
    let eff_w = width.max(selected_galley.size().x + 40.0 + icon_w);

    let popup_id = id.with("popup");
    let start = crate::reflow::begin(ui);
    let (rect, resp) = ui.allocate_exact_size(vec2(eff_w, 28.0), Sense::click());
    if resp.clicked() {
        ui.memory_mut(|m| m.toggle_popup(popup_id));
    }
    let is_open = ui.memory(|m| m.is_popup_open(popup_id));
    let open_t = crate::motion::spring_bool(ui.ctx(), id.with("open_anim"), is_open);
    let hover_t = crate::motion::animate_bool_ease_in_out(ui.ctx(), id.with("hover"), resp.hovered() || is_open);

    if ui.is_rect_visible(rect) {
        let p = ui.painter();
        let bg = lerp_color(palette.bg_control, palette.bg_control_hover, hover_t);
        let stroke_col = lerp_color(palette.border_subtle, palette.accent, hover_t);
        p.rect(
            rect,
            CornerRadius::same(6),
            bg,
            Stroke::new(1.0_f32, stroke_col),
            egui::StrokeKind::Inside,
        );
        // Left inset (16px) aligns with popup item text (outer pad 4px + item text inset 12px = 16px).
        if let Some(tex) = options.iter().position(|(v, _)| v == current).and_then(icon_at) {
            paint_icon(p, tex, rect.left() + 16.0, rect.center().y);
        }
        p.galley(
            pos2(rect.left() + 16.0 + icon_w, rect.center().y - selected_galley.size().y * 0.5),
            selected_galley,
            palette.text_primary,
        );
        crate::motion::paint_morph_chevron(
            p,
            pos2(rect.right() - 14.0, rect.center().y),
            4.0,
            2.0,
            open_t,
            palette.text_secondary,
        );
    }
    crate::reflow::end(ui, id, start, rect);

    let sel_idx = options.iter().position(|(v, _)| v == current).unwrap_or(0);
    let max_label_w = options
        .iter()
        .map(|(_, j)| ui.painter().layout_job(j.clone()).size().x)
        .fold(0.0_f32, f32::max);
    let needs_scroll = (options.len() as f32) * 28.0 > 320.0;
    let popup_w = eff_w.max(max_label_w + 34.0 + icon_w + if needs_scroll { 12.0 } else { 0.0 });

    if let Some(pop) = fluent_combobox_popup_area(
        ui.ctx(),
        palette,
        popup_id,
        rect,
        is_open,
        popup_w,
        options.len(),
        sel_idx,
        28.0,
        320.0,
        |ui, init_scroll| {
            let mut render_items = |ui: &mut Ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                for (idx, (val, job)) in options.iter().enumerate() {
                    let is_sel = val == current;
                    let item_rect = ui
                        .allocate_space(vec2(ui.available_width().max(40.0), 28.0))
                        .1;
                    let item_resp = ui.interact(item_rect, id.with(("item", idx)), Sense::click());
                    let ih = crate::motion::animate_bool_ease_in_out(ui.ctx(), id.with(("item_h", idx)), item_resp.hovered());
                    let paint_rect = item_rect.shrink2(vec2(0.0, 1.0));
                    let item_bg = if is_sel {
                        crate::theme_win11::rgba(
                            palette.accent.r(),
                            palette.accent.g(),
                            palette.accent.b(),
                            45,
                        )
                    } else {
                        lerp_color(Color32::TRANSPARENT, palette.bg_control_hover, ih)
                    };
                    ui.painter().rect_filled(paint_rect, CornerRadius::same(5), item_bg);
                    if is_sel {
                        let bar = egui::Rect::from_min_size(
                            pos2(paint_rect.left() + 2.0, paint_rect.top() + 5.0),
                            vec2(3.0, paint_rect.height() - 10.0),
                        );
                        ui.painter().rect_filled(bar, CornerRadius::same(2), palette.accent);
                    }
                    let galley = ui.painter().layout_job(job.clone());
                    if let Some(tex) = icon_at(idx) {
                        paint_icon(ui.painter(), tex, paint_rect.left() + 12.0, paint_rect.center().y);
                    }
                    ui.painter().galley(
                        pos2(paint_rect.left() + 12.0 + icon_w, paint_rect.center().y - galley.size().y * 0.5),
                        galley,
                        palette.text_primary,
                    );
                    if item_resp.clicked() {
                        *current = val.clone();
                        changed = true;
                        ui.memory_mut(|m| m.close_popup());
                    }
                }
            };
            if needs_scroll {
                let mut sa = egui::ScrollArea::vertical()
                    .id_salt(popup_id.with("scroll"))
                    .max_height(320.0)
                    .auto_shrink([false, true]);
                if let Some(off) = init_scroll {
                    sa = sa.vertical_scroll_offset(off);
                }
                sa.show(ui, render_items);
            } else {
                render_items(ui);
            }
        },
    ) {
        if is_open
            && ((pop.clicked_elsewhere && !resp.clicked())
                || ui.ctx().input(|i| i.key_pressed(egui::Key::Escape)))
        {
            ui.memory_mut(|m| m.close_popup());
        }
    }

    changed
}

/// Win11 Navigation Rail item with animated left accent pill indicator.
/// Icon name of the side bar's circuits entry (drawn, not a font glyph).
pub const NAV_ICON_CIRCUITS: &str = "@circuits";

pub fn nav_rail_item(
    ui: &mut Ui,
    palette: &FluentPalette,
    selected: bool,
    icon: &str,
    label: &str,
    collapsed: bool,
) -> Response {
    let desired = vec2(ui.available_width(), 38.0);
    let (rect, resp) = ui.allocate_exact_size(desired, Sense::click());
    let sel_t = crate::motion::animate_bool_responsive_ease_in_out(ui.ctx(), resp.id.with("sel"), selected);
    let hov_t = crate::motion::animate_bool_ease_in_out(ui.ctx(), resp.id.with("hov"), resp.hovered());

    if ui.is_rect_visible(rect) {
        let p = ui.painter();
        // On the light theme the sidebar is nearly white, so white pills would vanish:
        // use a faint dark tint there (as Windows 11 Settings does).
        // Windows 11 navigation items ("subtle fill"): nothing at rest, a faint tint on
        // hover and on the current page (the same strength), a little less when the
        // current page is hovered. The pressed look comes from paint_press_feedback.
        let tint = |a: u8| {
            if palette.dark {
                crate::theme_win11::rgba(255, 255, 255, a)
            } else {
                crate::theme_win11::rgba(0, 0, 0, (a as f32 * 0.6) as u8)
            }
        };
        let (bg_hover, bg_sel, bg_sel_hover) = (tint(15), tint(15), tint(10));
        let bg = lerp_color(
            lerp_color(Color32::TRANSPARENT, bg_hover, hov_t),
            lerp_color(bg_sel, bg_sel_hover, hov_t),
            sel_t,
        );
        p.rect_filled(rect, CornerRadius::same(6), bg);

        let text_col = lerp_color(palette.text_secondary, palette.text_primary, sel_t.max(hov_t));
        let icon_at = if collapsed { rect.center() } else { pos2(rect.left() + 20.0, rect.center().y) };
        if icon == NAV_ICON_CIRCUITS {
            crate::views::icons::paint_circuit_icon(p, icon_at, 13.0, text_col, true);
        } else {
            p.text(
                icon_at,
                Align2::CENTER_CENTER,
                icon,
                egui::FontId::proportional(if collapsed { 15.5 } else { 14.5 }),
                text_col,
            );
        }
        if !collapsed {
            p.text(
                pos2(rect.left() + 40.0, rect.center().y),
                Align2::LEFT_CENTER,
                label,
                egui::FontId::proportional(14.0),
                text_col,
            );
        }
    }
    let resp = if collapsed {
        resp.on_hover_text(label)
    } else {
        resp
    };
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Draws the shared Win11 NavigationView accent pill indicator with
/// damped spring `(380, 26)` momentum and velocity stretch when switching tabs.
pub fn draw_nav_rail_pill(
    ui: &mut Ui,
    palette: &FluentPalette,
    selected_id: Id,
    target_rect: egui::Rect,
) {
    let anim_id = Id::new("nav_rail_pill_y");
    let init_id = Id::new("nav_rail_pill_init");
    let target_y = target_rect.center().y;
    let x = target_rect.left() + 3.0;
    let _ = selected_id;

    let initialized = ui.ctx().data(|d| d.get_temp::<bool>(init_id)).unwrap_or(false);
    if !initialized {
        ui.ctx().data_mut(|d| d.insert_temp(init_id, true));
        crate::motion::spring_reset(ui.ctx(), anim_id, target_y);
    }
    let (center_y, vel) = crate::motion::spring_crit_value_with_velocity(
        ui.ctx(),
        anim_id,
        target_y,
    );
    let pill_h = (16.0 + vel.abs() * 0.008).clamp(16.0, 24.0);
    let pill = egui::Rect::from_min_size(
        pos2(x, center_y - pill_h * 0.5),
        vec2(3.5, pill_h),
    );
    ui.painter().rect_filled(pill, CornerRadius::same(2), palette.accent);
}

/// Vertically centered label matching `28px` Fluent dropdown/control height inside `horizontal_wrapped`.
pub fn row_label(ui: &mut Ui, palette: &FluentPalette, text: &str) {
    row_label_sized(ui, palette, text, 13.5);
}

/// [`row_label`] with a hover explanation, marked by a subtle "?" after the text.
/// A row whose trailing controls are laid out first (right to left), so `body` only
/// gets the width that is left: its text truncates or wraps instead of running under
/// the buttons. `trailing` adds its controls right to left (the first one is rightmost).
pub fn trailing_row<R>(
    ui: &mut Ui,
    trailing: impl FnOnce(&mut Ui),
    body: impl FnOnce(&mut Ui) -> R,
) -> R {
    ui.horizontal(|ui| {
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            trailing(ui);
            ui.add_space(8.0);
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                ui.set_max_width(ui.available_width());
                body(ui)
            })
            .inner
        })
        .inner
    })
    .inner
}

/// One row of widgets in the middle of the available width. The row's width is known only
/// once it was laid out, so the first frame is laid out twice.
pub fn centered_row(ui: &mut Ui, id: Id, add: impl FnOnce(&mut Ui)) {
    let known: Option<f32> = ui.ctx().data(|d| d.get_temp(id));
    let pad = ((ui.available_width() - known.unwrap_or(0.0)) * 0.5).max(0.0);
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        ui.add_space(pad);
        let w = ui.horizontal(add).response.rect.width();
        if known.is_none_or(|k| (k - w).abs() > 0.5) {
            ui.ctx().data_mut(|d| d.insert_temp(id, w));
            ui.ctx().request_discard("centred row");
        }
    });
}

/// Text on the left, controls centred on its height at the right end. The text wraps
/// before the controls, whose width is remembered from the previous frame.
pub fn text_and_controls(ui: &mut Ui, id: Id, text: impl FnOnce(&mut Ui), controls: impl FnOnce(&mut Ui)) {
    let w_id = id.with("controls_w");
    let known: Option<f32> = ui.ctx().data(|d| d.get_temp(w_id));
    ui.horizontal(|ui| {
        let text_w = (ui.available_width() - known.unwrap_or(80.0) - 2.0 * ui.spacing().item_spacing.x).max(80.0);
        ui.vertical(|ui| {
            ui.set_max_width(text_w);
            text(ui);
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let right = ui.max_rect().right();
            controls(ui);
            let w = (right - ui.cursor().right()).max(0.0);
            if known.is_none_or(|k| (k - w).abs() > 0.5) {
                ui.ctx().data_mut(|d| d.insert_temp(w_id, w));
                ui.ctx().request_repaint();
            }
        });
    });
}

/// A labelled value with a copy button: the label and the button share the first
/// line, the value wraps below at the full width (long keys and addresses never push
/// the button out of the dialog).
pub fn copy_field(ui: &mut Ui, palette: &FluentPalette, id: egui::Id, label: &str, value: &str) {
    trailing_row(
        ui,
        |ui| {
            if crate::widgets::fluent_flat_text_button(
                ui,
                palette,
                id,
                Some("📋"),
                crate::i18n::tr("hs.auth.copy"),
            )
            .clicked()
            {
                ui.ctx().copy_text(value.to_string());
            }
        },
        |ui| {
            ui.add(
                egui::Label::new(
                    egui::RichText::new(label)
                        .size(12.5)
                        .color(palette.text_secondary),
                )
                .wrap(),
            );
        },
    );
    ui.add_space(2.0);
    egui::Frame::NONE
        .fill(palette.bg_control)
        .corner_radius(egui::CornerRadius::same(4))
        .inner_margin(egui::Margin::symmetric(8, 6))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            let color = ui.visuals().text_color();
            let max_w = ui.available_width();
            let (job, cut) = crate::ident::fitted(ui, palette, value, egui::FontId::monospace(12.0), color, max_w);
            ui.add(egui::Label::new(job).wrap_mode(egui::TextWrapMode::Wrap).selectable(!cut));
        });
    ui.add_space(10.0);
}

pub fn row_label_hint(ui: &mut Ui, palette: &FluentPalette, text: &str, hint: &str) {
    let font_id = egui::FontId::proportional(13.5);
    let galley = ui.painter().layout_no_wrap(text.to_string(), font_id, palette.text_primary);
    let w = galley.size().x + 22.0 + ROW_TEXT_INSET;
    let start = crate::reflow::begin(ui);
    let (rect, resp) = ui.allocate_exact_size(vec2(w, 28.0), Sense::click());
    search_note(ui, text, rect);
    let tw = galley.size().x;
    let mark = pos2(rect.left() + ROW_TEXT_INSET + tw + 11.0, ink_center_y(ui, text, 13.5, rect.center().y));
    if ui.is_rect_visible(rect) {
        let top = rect.center().y - galley.size().y * 0.5;
        ui.painter().galley(pos2(rect.left() + ROW_TEXT_INSET, top), galley, palette.text_primary);
        paint_help_mark(ui.painter(), mark, resp.hovered());
    }
    crate::reflow::end(ui, resp.id, start, rect);
    let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    pinned_hint(ui.ctx(), resp.id, rect, hint);
    if !hint_is_pinned(ui.ctx(), resp.id) {
        resp.on_hover_text(hint);
    }
}

/// A title (card or field heading) followed by its "?" mark, drawn as one item so the
/// mark is centred on the text whatever the font size (a separate 28px hint item next
/// to a smaller label sits lower than the text).
pub fn title_hint(ui: &mut Ui, palette: &FluentPalette, text: &str, size: f32, strong: bool, hint: &str) {
    let _ = palette;
    // Same colour as `RichText::strong()` (strong) or a plain label.
    let color = if strong { ui.visuals().strong_text_color() } else { ui.visuals().text_color() };
    let galley = ui.painter().layout_no_wrap(text.to_string(), egui::FontId::proportional(size), color);
    let tw = galley.size().x;
    let h = galley.size().y.max(18.0);
    let (rect, resp) = ui.allocate_exact_size(vec2(tw + 24.0, h), Sense::click());
    search_note(ui, text, rect);
    let mark = pos2(rect.left() + tw + 13.0, ink_center_y(ui, text, size, rect.center().y));
    if ui.is_rect_visible(rect) {
        let top = rect.center().y - galley.size().y * 0.5;
        ui.painter().galley(pos2(rect.left(), top), galley, color);
        paint_help_mark(ui.painter(), mark, resp.hovered());
    }
    let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    pinned_hint(ui.ctx(), resp.id, rect, hint);
    if !hint_is_pinned(ui.ctx(), resp.id) {
        resp.on_hover_text(hint);
    }
}

fn hint_is_pinned(ctx: &egui::Context, id: Id) -> bool {
    ctx.data(|d| d.get_temp::<bool>(id.with("hint_pinned"))).unwrap_or(false)
}

const UI_FOLDS_KEY: &str = "tcp_ui_folds";

/// Key of a folding element in the saved fold states.
pub fn fold_key(id: Id) -> String {
    format!("{:016x}", id.value())
}

/// Saved opened / closed state of a folding element (`default` when never changed).
pub fn fold_get(ctx: &egui::Context, key: &str, default: bool) -> bool {
    ctx.data(|d| {
        d.get_temp::<std::collections::BTreeMap<String, bool>>(Id::new(UI_FOLDS_KEY))
            .and_then(|m| m.get(key).copied())
    })
    .unwrap_or(default)
}

pub fn fold_set(ctx: &egui::Context, key: &str, open: bool) {
    ctx.data_mut(|d| {
        let mut m = d.get_temp::<std::collections::BTreeMap<String, bool>>(Id::new(UI_FOLDS_KEY)).unwrap_or_default();
        m.insert(key.to_string(), open);
        d.insert_temp(Id::new(UI_FOLDS_KEY), m);
    });
}

/// Header row of a folding card: `title` on the left, `right` (labels, buttons) and a
/// chevron on the right, placed like the chevron of [`fluent_setting_expander_row`]. A
/// click on the header (outside its buttons) opens or closes the card, and hovering
/// highlights the header only (not the opened content). The state is kept with the
/// other fold states. Returns whether it is open.
pub fn fold_card_header(
    ui: &mut Ui,
    palette: &crate::theme_win11::FluentPalette,
    id: Id,
    default_open: bool,
    title: egui::RichText,
    right: impl FnOnce(&mut Ui),
) -> bool {
    // The card's inner margin (fluent_card): the highlight reaches the card's edges.
    const M: f32 = 14.0;
    let key = fold_key(id);
    let mut open = fold_get(ui.ctx(), &key, default_open);
    let rect_id = id.with("hdr_rect");
    let prev = ui.ctx().data(|d| d.get_temp::<egui::Rect>(rect_id));
    // Registered before the header's own buttons, so those stay on top for clicks.
    let click = prev.map(|r| ui.interact(r, id.with("hdr_click"), egui::Sense::click()));
    let hovered = click.as_ref().is_some_and(Response::hovered);
    let hover_t = crate::motion::animate_bool_ease_in_out(ui.ctx(), id.with("hdr_hover"), hovered);
    let exp_t = crate::motion::spring_bool(ui.ctx(), id.with("hdr_exp"), open);
    let body_t = fold_anim_progress(ui.ctx(), id, open);
    let visual_open = open || body_t > 0.01;
    let bg_slot = ui.painter().add(egui::Shape::Noop);
    let row = ui
        .horizontal(|ui| {
            ui.set_min_height(28.0);
            ui.label(title);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let (chev, _) = ui.allocate_exact_size(vec2(28.0, 20.0), egui::Sense::hover());
                if ui.is_rect_visible(chev) {
                    crate::motion::paint_morph_chevron(
                        ui.painter(),
                        chev.center(),
                        4.0,
                        2.0,
                        exp_t,
                        palette.text_secondary,
                    );
                }
                right(ui);
            });
        })
        .response
        .rect;
    // The header area up to the card's edges (top, sides, and flush to the cutout divider when open).
    let div_y = row.bottom() + 10.0;
    let area = egui::Rect::from_min_max(
        pos2(row.left() - M, row.top() - M),
        pos2(row.right() + M, if visual_open { div_y } else { row.bottom() + M }),
    );
    if hover_t > 0.01 {
        let a = (if palette.dark { 14.0 } else { 12.0 }) * hover_t;
        let col = if palette.dark {
            crate::theme_win11::rgba(255, 255, 255, a as u8)
        } else {
            crate::theme_win11::rgba(0, 0, 0, a as u8)
        };
        let corners = if visual_open {
            CornerRadius { nw: 8, ne: 8, sw: 0, se: 0 }
        } else {
            CornerRadius::same(8)
        };
        ui.painter().set(bg_slot, egui::Shape::rect_filled(area, corners, col));
    }
    if visual_open {
        let cut_col = if palette.dark {
            Color32::from_rgb(20, 20, 20)
        } else {
            Color32::from_rgb(228, 228, 228)
        }
        .gamma_multiply(body_t.clamp(0.0, 1.0));
        ui.painter().line_segment(
            [pos2(area.left(), div_y + 1.0), pos2(area.right(), div_y + 1.0)],
            Stroke::new(2.0_f32, cut_col),
        );
    }
    ui.ctx().data_mut(|d| d.insert_temp(rect_id, area));
    if let Some(c) = click {
        if c.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
            open = !open;
            fold_set(ui.ctx(), &key, open);
        }
    }
    if body_t > 0.01 {
        let post_div_gap = (16.0 - ui.spacing().item_spacing.y).max(4.0) * body_t;
        ui.add_space(post_div_gap);
    }
    open
}

pub const FOLD_ANIM_SECS: f32 = 0.22;

/// Normalized `[0.0, 1.0]` ease-in-out fold progress shared between headers and animated bodies.
pub fn fold_anim_progress(ctx: &egui::Context, id: Id, open: bool) -> f32 {
    crate::motion::animate_bool_ease_in_out_time(ctx, id.with("fold_anim_t"), open, FOLD_ANIM_SECS)
}

/// Smoothly expands or collapses a collapsible card/section body vertically using `ease-in-out`
/// height reveal + subtle vertical slide and opacity fade. Returns `Some(r)` when rendered.
pub fn animated_fold_body<R>(
    ui: &mut Ui,
    id: Id,
    open: bool,
    add_contents: impl FnOnce(&mut Ui) -> R,
) -> Option<R> {
    let t = fold_anim_progress(ui.ctx(), id, open);
    let h_id = id.with("fold_body_h");
    if !open && t <= 0.001 {
        return None;
    }
    if open && t >= 0.999 {
        // Same id as the animating child below, so state kept by the contents
        // (table column widths, scroll positions) is the same while folding.
        let inner = ui.scope_builder(
            egui::UiBuilder::new()
                .id_salt(id.with("fold_child"))
                .layout(egui::Layout::top_down(egui::Align::Min)),
            add_contents,
        );
        let h = inner.response.rect.height();
        if h > 0.5 {
            ui.ctx().data_mut(|d| d.insert_temp(h_id, h));
        }
        return Some(inner.inner);
    }

    let known_h = ui.ctx().data(|d| d.get_temp::<f32>(h_id)).unwrap_or(0.0);
    let avail_w = ui.available_width().max(120.0);
    let vis_h = (known_h * t).max(0.0);
    let (outer_rect, _) = ui.allocate_exact_size(vec2(avail_w, vis_h), Sense::hover());
    let slide_y = -(1.0 - t) * known_h.min(20.0);
    let child_max_h = known_h.max(ui.ctx().screen_rect().height()).max(1200.0);
    let mut child_ui = ui.new_child(
        egui::UiBuilder::new()
            .id_salt(id.with("fold_child"))
            .max_rect(egui::Rect::from_min_size(
                pos2(outer_rect.left(), outer_rect.top() + slide_y),
                vec2(avail_w, child_max_h),
            ))
            .layout(egui::Layout::top_down(egui::Align::Min)),
    );
    child_ui.set_width(avail_w);
    child_ui.set_max_width(avail_w);
    let clip = egui::Rect::from_min_max(
        pos2(outer_rect.left() - 14.0, outer_rect.top()),
        pos2(outer_rect.right() + 14.0, outer_rect.bottom()),
    )
    .intersect(ui.clip_rect());
    child_ui.set_clip_rect(clip);
    child_ui.multiply_opacity((t * 1.35).clamp(0.0, 1.0));
    let out = add_contents(&mut child_ui);
    let measured_h = child_ui.min_rect().height();
    if measured_h > 0.5 {
        ui.ctx().data_mut(|d| d.insert_temp(h_id, measured_h));
    }
    Some(out)
}

/// All fold states (the app keeps them in the settings) / restores them at start.
pub fn ui_folds(ctx: &egui::Context) -> std::collections::BTreeMap<String, bool> {
    ctx.data(|d| d.get_temp(Id::new(UI_FOLDS_KEY))).unwrap_or_default()
}

pub fn set_ui_folds(ctx: &egui::Context, folds: std::collections::BTreeMap<String, bool>) {
    ctx.data_mut(|d| d.insert_temp(Id::new(UI_FOLDS_KEY), folds));
}

/// A click on a "?" mark (inside `click_rect`) pins its explanation as a popup that
/// stays until the next click elsewhere; hovering still shows it as a tooltip.
pub fn pinned_hint(ctx: &egui::Context, id: Id, click_rect: egui::Rect, text: &str) {
    let open_id = id.with("hint_pinned");
    let area_id = id.with("hint_area");
    let mut open = ctx.data(|d| d.get_temp::<bool>(open_id)).unwrap_or(false);
    let clicked_at = ctx.input(|i| if i.pointer.primary_clicked() { i.pointer.interact_pos() } else { None });
    if let Some(p) = clicked_at {
        if !popup_backdrop_active(ctx) {
            if click_rect.contains(p) {
                open = !open;
            } else if open {
                let inside = ctx.data(|d| d.get_temp::<egui::Rect>(area_id)).is_some_and(|r| r.contains(p));
                if !inside {
                    open = false;
                }
            }
        }
    }
    // It steps back while the explanation of something else lies over it.
    let covered = open && {
        let mine = ctx.data(|d| d.get_temp::<egui::Rect>(area_id));
        tip_areas(ctx)
            .into_iter()
            .filter(|i| *i != area_id)
            .any(|i| ctx.memory(|m| m.area_rect(i)).zip(mine).is_some_and(|(a, b)| a.intersects(b)))
    };
    if open && !covered {
        let resp = egui::Area::new(area_id)
            .order(egui::Order::Tooltip)
            .fixed_pos(click_rect.left_bottom() + vec2(0.0, 4.0))
            .constrain(true)
            .show(ctx, |ui| {
                egui::Frame::popup(&ctx.style()).show(ui, |ui| {
                    // The grain goes under the text, over the translucent fill.
                    let grain = ui.painter().add(egui::Shape::Noop);
                    ui.set_max_width(420.0);
                    ui.add(egui::Label::new(text).wrap());
                    let r = ui.min_rect().expand(ui.style().spacing.window_margin.leftf());
                    ui.painter().set(grain, acrylic_grain_shape(ctx, r));
                });
            });
        ctx.data_mut(|d| d.insert_temp(area_id, resp.response.rect));
    }
    ctx.data_mut(|d| d.insert_temp(open_id, open));
}

/// Left inset of the text of a settings row: the same for rows with a switch and rows
/// with a label followed by a dropdown, field or button, so their texts line up.
pub const ROW_TEXT_INSET: f32 = 4.0;

/// Secondary text after a heading on the same line. `reserve` px at the end of the line
/// stay free for the controls there: a longer text is cut with "…" and shown in full on
/// hover.
pub fn heading_note(ui: &mut Ui, text: &str, font_size: f32, color: Color32, reserve: f32) {
    let room = ui.available_size_before_wrap().x - reserve - ui.spacing().item_spacing.x;
    let mut job = egui::text::LayoutJob::simple_singleline(text.to_owned(), egui::FontId::proportional(font_size), color);
    job.wrap = egui::text::TextWrapping::truncate_at_width(room.max(0.0));
    let galley = ui.fonts(|f| f.layout_job(job));
    // No room even for a few letters: nothing is drawn.
    if galley.size().x > room {
        return;
    }
    let cut = galley.elided;
    let resp = ui.label(galley);
    if cut {
        resp.on_hover_text(text);
    }
}

#[cfg(test)]
mod heading_note_tests {
    #[test]
    fn a_note_leaves_the_end_of_the_row_free() {
        let long = "Reported by Tor at 08:05:06 (updated every 10 s)";
        for (row, whole) in [(436.0, false), (260.0, false), (900.0, true)] {
            let ctx = egui::Context::default();
            let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(row + 16.0, 300.0));
            let input = egui::RawInput { screen_rect: Some(screen), ..Default::default() };
            let (mut end, mut free) = (0.0, 0.0);
            let _ = ctx.run(input, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    let right = ui.max_rect().right();
                    ui.horizontal(|ui| {
                        ui.label(egui::RichText::new("Connection health and statistics").size(15.0));
                        super::heading_note(ui, long, 12.0, egui::Color32::WHITE, 28.0);
                        end = ui.min_rect().right();
                        free = right - 28.0;
                    });
                });
            });
            let full = ctx.fonts(|f| f.layout_no_wrap(long.into(), egui::FontId::proportional(12.0), egui::Color32::WHITE).size().x);
            assert!(end <= free, "{row}: {end} > {free}");
            assert!(!whole || end >= full + 200.0, "{row}: {end}");
        }
    }
}

/// Width a [`row_label_sized`] takes.
pub fn row_label_width(ui: &Ui, text: &str, font_size: f32) -> f32 {
    let font_id = egui::FontId::proportional(font_size);
    ui.painter().layout_no_wrap(text.to_string(), font_id, Color32::WHITE).size().x + 2.0 + ROW_TEXT_INSET
}

/// Vertically centered label with custom font size matching `28px` Fluent dropdown/control height.
pub fn row_label_sized(ui: &mut Ui, palette: &FluentPalette, text: &str, font_size: f32) {
    let font_id = egui::FontId::proportional(font_size);
    let galley = ui.painter().layout_no_wrap(text.to_string(), font_id, palette.text_primary);
    let w = galley.size().x + 2.0 + ROW_TEXT_INSET;
    let (rect, _) = ui.allocate_exact_size(vec2(w, 28.0), Sense::hover());
    search_note(ui, text, rect);
    if ui.is_rect_visible(rect) {
        ui.painter().galley(
            pos2(rect.left() + ROW_TEXT_INSET, rect.center().y - galley.size().y * 0.5),
            galley,
            palette.text_primary,
        );
    }
}

/// Win11 Fluent standard secondary button with hover & pressed transitions.
pub fn fluent_button(
    ui: &mut Ui,
    palette: &FluentPalette,
    id: Id,
    label: &str,
    min_width: f32,
) -> Response {
    let font_id = egui::FontId::proportional(13.5);
    let galley = ui.painter().layout_no_wrap(label.to_string(), font_id, palette.text_primary);
    let w = (galley.size().x + 24.0).max(min_width);
    let start = crate::reflow::begin(ui);
    let (rect, resp) = ui.allocate_exact_size(vec2(w, 30.0), Sense::click());
    let hover_t = crate::motion::animate_bool_ease_in_out(ui.ctx(), id.with("h"), resp.hovered());
    if ui.is_rect_visible(rect) {
        let fill = lerp_color(palette.bg_control, palette.bg_control_hover, hover_t);
        ui.painter().rect(
            rect,
            CornerRadius::same(5),
            fill,
            Stroke::new(1.0_f32, palette.border_subtle),
            egui::StrokeKind::Inside,
        );
        ui.painter().galley(
            pos2(
                rect.center().x - galley.size().x * 0.5,
                rect.center().y - galley.size().y * 0.5,
            ),
            galley,
            palette.text_primary,
        );
    }
    crate::reflow::end(ui, id, start, rect);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Win11 Fluent accent primary button with hover & pressed transitions.
pub fn fluent_primary_button(
    ui: &mut Ui,
    palette: &FluentPalette,
    id: Id,
    label: &str,
    min_width: f32,
) -> Response {
    let font_id = egui::FontId::proportional(13.5);
    let text_col = Color32::WHITE;
    let galley = ui.painter().layout_no_wrap(label.to_string(), font_id, text_col);
    let w = (galley.size().x + 24.0).max(min_width);
    let start = crate::reflow::begin(ui);
    let (rect, resp) = ui.allocate_exact_size(vec2(w, 30.0), Sense::click());
    let hover_t = crate::motion::animate_bool_ease_in_out(ui.ctx(), id.with("h"), resp.hovered());
    if ui.is_rect_visible(rect) {
        let fill = lerp_color(palette.accent, palette.accent_hover, hover_t);
        ui.painter().rect(
            rect,
            CornerRadius::same(5),
            fill,
            Stroke::new(1.0_f32, crate::theme_win11::rgba(255, 255, 255, 28)),
            egui::StrokeKind::Inside,
        );
        ui.painter().galley(
            pos2(
                rect.center().x - galley.size().x * 0.5,
                rect.center().y - galley.size().y * 0.5,
            ),
            galley,
            text_col,
        );
    }
    crate::reflow::end(ui, id, start, rect);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Eye icon for showing / hiding a password; `crossed` draws the "hidden" state.
fn paint_eye(painter: &egui::Painter, c: egui::Pos2, col: Color32, crossed: bool) {
    let st = Stroke::new(1.3_f32, col);
    let (w, h) = (8.0_f32, 4.6_f32);
    let mut top = Vec::with_capacity(13);
    let mut bottom = Vec::with_capacity(13);
    for i in 0..=12 {
        let t = i as f32 / 12.0;
        let x = c.x - w + 2.0 * w * t;
        let y = h * (std::f32::consts::PI * t).sin();
        top.push(pos2(x, c.y - y));
        bottom.push(pos2(x, c.y + y));
    }
    painter.add(egui::Shape::line(top, st));
    painter.add(egui::Shape::line(bottom, st));
    painter.circle_stroke(c, 2.2, st);
    if crossed {
        painter.line_segment([pos2(c.x - 6.5, c.y + 6.0), pos2(c.x + 6.5, c.y - 6.0)], st);
    }
}

/// Strength of a new password (four bars and a word) and what keeps it from being
/// accepted: too short or long, too easy to guess, or the two entries differ. Returns
/// whether the password may be used. Nothing is shown while `password` is empty.
pub fn password_strength(ui: &mut Ui, palette: &FluentPalette, id: Id, password: &str, confirm: &str) -> bool {
    use std::hash::{Hash, Hasher};
    use tcp_core::password::{self, Weakness};
    if password.is_empty() {
        return false;
    }
    // The rating takes a few milliseconds: keep it until the password changes (only a
    // hash of it is kept).
    let mut h = std::collections::hash_map::DefaultHasher::new();
    password.hash(&mut h);
    let hash = h.finish();
    let cached = ui.ctx().data(|d| d.get_temp::<(u64, Result<(), Weakness>, u8)>(id));
    let (check, score) = match cached {
        Some((h, c, s)) if h == hash => (c, s),
        _ => {
            let c = password::check_new(password);
            let s = password::strength(password);
            ui.ctx().data_mut(|d| d.insert_temp(id, (hash, c, s)));
            (c, s)
        }
    };
    let (word, color) = match score {
        0 | 1 => ("password.strength_weak", palette.status_err),
        2 => ("password.strength_fair", palette.status_warn),
        3 => ("password.strength_good", palette.status_ok),
        _ => ("password.strength_strong", palette.status_ok),
    };
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        let bar = egui::vec2(36.0, 4.0);
        for i in 0..4u8 {
            let (rect, _) = ui.allocate_exact_size(bar, Sense::hover());
            let fill = if i < score.max(1) { color } else { palette.border_subtle };
            ui.painter().rect_filled(rect, 2.0, fill);
        }
        ui.add_space(4.0);
        ui.label(egui::RichText::new(crate::trf!("password.strength", level = crate::i18n::tr(word))).size(12.0).color(palette.text_secondary));
    });
    let problem = match check {
        Err(Weakness::TooShort) => Some(crate::trf!("password.too_short", n = password::MIN_LEN)),
        Err(Weakness::TooLong) => Some(crate::trf!("password.too_long", n = password::MAX_LEN)),
        Err(Weakness::Weak) => Some(crate::i18n::tr("password.weak").to_string()),
        Ok(()) if !confirm.is_empty() && password != confirm => Some(crate::i18n::tr("password.mismatch").to_string()),
        Ok(()) => None,
    };
    if let Some(p) = problem {
        ui.add(egui::Label::new(egui::RichText::new(p).size(12.0).color(palette.status_warn)).wrap());
    }
    check.is_ok() && password == confirm
}

/// Win11 Fluent TextEdit with hover highlight and accent bottom border on focus.
pub fn fluent_text_edit(
    ui: &mut Ui,
    palette: &FluentPalette,
    text: &mut String,
    hint: &str,
    password: bool,
    width: f32,
) -> Response {
    fluent_text_edit_sized(ui, palette, text, hint, password, width, 32.0)
}

/// [`fluent_text_edit`] with a box height of its own (the title bar uses a lower one).
pub fn fluent_text_edit_sized(
    ui: &mut Ui,
    palette: &FluentPalette,
    text: &mut String,
    hint: &str,
    password: bool,
    width: f32,
    height: f32,
) -> Response {
    text_edit_impl(ui, palette, text, hint, password, false, width, height)
}

/// Search field: a magnifier in front, and no underline while it is empty and not focused.
pub fn fluent_search_edit(ui: &mut Ui, palette: &FluentPalette, text: &mut String, hint: &str, width: f32, height: f32) -> Response {
    text_edit_impl(ui, palette, text, hint, false, true, width, height)
}

/// A 34 × 30 icon button of the window's shell: no fill at rest, a tint on hover.
fn shell_icon_button(ui: &mut Ui, palette: &FluentPalette, paint: impl FnOnce(&egui::Painter, egui::Pos2)) -> Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(34.0, 30.0), Sense::click());
    let hov = crate::motion::animate_bool_ease_in_out(ui.ctx(), resp.id.with("h"), resp.hovered());
    if ui.is_rect_visible(rect) {
        let c = palette.bg_control_hover;
        let bg = crate::theme_win11::rgba(c.r(), c.g(), c.b(), (200.0 * hov) as u8);
        ui.painter().rect_filled(rect, CornerRadius::same(6), bg);
        paint(ui.painter(), rect.center());
    }
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// The menu button of the navigation pane; true when clicked. `closed`: it would open it.
pub fn hamburger_button(ui: &mut Ui, palette: &FluentPalette, closed: bool) -> bool {
    let tip = if closed { "app.update.expand_menu" } else { "app.update.collapse_menu" };
    shell_icon_button(ui, palette, |p, c| {
        for dy in [-4.5_f32, 0.0, 4.5] {
            p.line_segment([c + vec2(-7.0, dy), c + vec2(7.0, dy)], Stroke::new(1.6_f32, palette.text_primary));
        }
    })
    .on_hover_text(crate::i18n::tr(tip))
    .clicked()
}

/// The title bar's search field folded into a button; true when clicked.
pub fn title_search_button(ui: &mut Ui, palette: &FluentPalette) -> bool {
    shell_icon_button(ui, palette, |p, c| paint_magnifier(p, c, palette.text_primary))
        .on_hover_text(crate::i18n::tr("titlebar.search"))
        .clicked()
}

/// Magnifier icon (Segoe Fluent "Search" shape): a ring with a handle to the lower right.
fn paint_magnifier(p: &egui::Painter, center: egui::Pos2, col: Color32) {
    let ring = center + vec2(-1.5, -1.5);
    p.circle_stroke(ring, 4.6, Stroke::new(1.3_f32, col));
    p.line_segment([ring + vec2(3.3, 3.3), ring + vec2(7.0, 7.0)], Stroke::new(1.5_f32, col));
}

#[allow(clippy::too_many_arguments)]
fn text_edit_impl(
    ui: &mut Ui,
    palette: &FluentPalette,
    text: &mut String,
    hint: &str,
    password: bool,
    search: bool,
    width: f32,
    height: f32,
) -> Response {
    let total_w = width.max(100.0);
    let out_resp: Option<Response>;
    let focus_id = ui.make_persistent_id(("ft_focus", ui.next_auto_id()));
    let reveal_id = focus_id.with("reveal");
    let mut revealed = password && ui.ctx().data(|d| d.get_temp::<bool>(reveal_id).unwrap_or(false));
    let was_focused = ui.ctx().data(|d| d.get_temp::<bool>(focus_id).unwrap_or(false));

    let (outer_rect, _) = ui.allocate_exact_size(vec2(total_w, height.max(22.0)), Sense::hover());
    let is_hovered = !hover_blocked_by_popup(ui) && ui.rect_contains_pointer(outer_rect);
    let show_clear = !text.is_empty() && (was_focused || is_hovered);
    let fill_col = if was_focused {
        if palette.dark {
            Color32::from_rgb(24, 24, 24)
        } else {
            Color32::WHITE
        }
    } else if is_hovered {
        palette.bg_control_hover
    } else {
        palette.bg_control
    };
    if ui.is_rect_visible(outer_rect) {
        let p = ui.painter();
        p.rect_filled(outer_rect, CornerRadius::same(5), fill_col);
        let box_border = if palette.dark {
            Color32::from_rgb(56, 56, 60)
        } else {
            palette.border_subtle
        };
        p.rect_stroke(
            outer_rect,
            CornerRadius::same(5),
            Stroke::new(1.0_f32, box_border),
            egui::StrokeKind::Inside,
        );
    }

    let mut inner_rect = outer_rect.shrink2(vec2(10.0, 5.0));
    if search {
        if ui.is_rect_visible(outer_rect) {
            paint_magnifier(ui.painter(), pos2(outer_rect.left() + 17.0, outer_rect.center().y), palette.text_secondary);
        }
        inner_rect.min.x += 20.0;
    }
    // A child that does not allocate again in the parent: the box was allocated above,
    // and allocating the (narrower) content again would move the parent's cursor back
    // inside the box, so whatever follows in a row would be drawn over it.
    {
        let mut child = ui.new_child(
            egui::UiBuilder::new()
                .max_rect(inner_rect)
                .layout(egui::Layout::left_to_right(egui::Align::Center)),
        );
        let ui = &mut child;
        {
            // Room for the clear button, plus the show-password eye on password fields.
            let te_w = (inner_rect.width() - if password { 46.0 } else { 22.0 }).max(40.0);
            let mut te = egui::TextEdit::singleline(text)
                .frame(false)
                .desired_width(te_w);
            if !hint.is_empty() {
                te = if search {
                    // A hint longer than a narrow field ends in "…".
                    let font = egui::TextStyle::Body;
                    te.hint_text(egui::WidgetText::from(hint).into_galley(ui, Some(egui::TextWrapMode::Truncate), te_w, font))
                } else {
                    te.hint_text(hint)
                };
            }
            if password && !revealed {
                te = te.password(true);
            }
            let mut r = ui.add_sized(vec2(te_w, inner_rect.height()), te);
            if password {
                let (e_rect, e_resp) = ui.allocate_exact_size(vec2(22.0, 18.0), Sense::click());
                if ui.is_rect_visible(e_rect) {
                    let col = if e_resp.hovered() { palette.text_primary } else { palette.text_secondary };
                    paint_eye(ui.painter(), e_rect.center(), col, !revealed);
                }
                let tip = if revealed { crate::i18n::tr("widgets.password.hide") } else { crate::i18n::tr("widgets.password.show") };
                if e_resp.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text(tip).clicked() {
                    revealed = !revealed;
                    ui.ctx().data_mut(|d| d.insert_temp(reveal_id, revealed));
                }
            }
            if show_clear {
                let (c_rect, c_resp) = ui.allocate_exact_size(vec2(18.0, 18.0), Sense::click());
                if ui.is_rect_visible(c_rect) {
                    let c_col = if c_resp.hovered() {
                        palette.text_primary
                    } else {
                        palette.text_secondary
                    };
                    let cc = c_rect.center();
                    let s = Stroke::new(1.3_f32, c_col);
                    ui.painter().line_segment([pos2(cc.x - 3.5, cc.y - 3.5), pos2(cc.x + 3.5, cc.y + 3.5)], s);
                    ui.painter().line_segment([pos2(cc.x + 3.5, cc.y - 3.5), pos2(cc.x - 3.5, cc.y + 3.5)], s);
                }
                if c_resp.clicked() {
                    text.clear();
                    r.mark_changed();
                    r.request_focus();
                }
            }
            out_resp = Some(r);
        }
    }
    let resp = out_resp.expect("TextEdit rendered");
    let is_focused = resp.has_focus();
    ui.ctx().data_mut(|d| d.insert_temp(focus_id, is_focused));

    if ui.is_rect_visible(outer_rect) {
        if is_focused {
            ui.painter().line_segment(
                [
                    pos2(outer_rect.left() + 2.0, outer_rect.bottom() - 1.0),
                    pos2(outer_rect.right() - 2.0, outer_rect.bottom() - 1.0),
                ],
                Stroke::new(2.0_f32, palette.accent),
            );
        } else if !(search && text.is_empty()) {
            let bottom_col = if resp.hovered()
                || (!hover_blocked_by_popup(ui) && ui.rect_contains_pointer(outer_rect))
            {
                palette.text_secondary
            } else if palette.dark {
                Color32::from_rgb(105, 105, 110)
            } else {
                Color32::from_rgb(160, 160, 165)
            };
            ui.painter().line_segment(
                [
                    pos2(outer_rect.left() + 2.0, outer_rect.bottom() - 0.5),
                    pos2(outer_rect.right() - 2.0, outer_rect.bottom() - 0.5),
                ],
                Stroke::new(1.0_f32, bottom_col),
            );
        }
    }
    resp
}

#[derive(Clone, Copy)]
struct DialogAnimMeta {
    last_pass: u64,
    opened_at: f64,
}

#[allow(clippy::too_many_arguments)]
fn fluent_dialog_inner(
    ctx: &egui::Context,
    palette: &FluentPalette,
    id: Id,
    title: &str,
    width: f32,
    backdrop_order: egui::Order,
    dialog_order: egui::Order,
    body: impl FnOnce(&mut Ui),
    footer: impl FnOnce(&mut Ui),
) {
    let now = ctx.input(|i| i.time);
    let cur_pass = ctx.cumulative_pass_nr();
    let meta_id = id.with("dlg_anim_meta");
    let prev_meta = ctx.data(|d| d.get_temp::<DialogAnimMeta>(meta_id));
    // Only reset the opening animation when the dialog was closed for at least 3 passes;
    // idle gaps between Tor events (while remaining open) only advance cur_pass by 1.
    let just_opened = match prev_meta {
        None => true,
        Some(m) => cur_pass > m.last_pass + 2,
    };
    let opened_at = if just_opened {
        crate::motion::spring_reset(ctx, id.with("dlg_open_y"), 0.0);
        now
    } else {
        prev_meta.map_or(now, |m| m.opened_at)
    };
    ctx.data_mut(|d| {
        d.insert_temp(
            meta_id,
            DialogAnimMeta {
                last_pass: cur_pass,
                opened_at,
            },
        );
    });
    let fade_raw = ((now - opened_at) / 0.16).clamp(0.0, 1.0) as f32;
    let fade_t = crate::motion::ease_in_out(fade_raw);
    if fade_raw < 1.0 {
        ctx.request_repaint();
    }
    let spring_t = crate::motion::spring_crit_bool(ctx, id.with("dlg_open_y"), true);
    suppress_press_feedback(ctx, id);

    let screen = ctx.screen_rect();
    // On a narrow window a wide dialog keeps a margin to the window's edges.
    let width = width.min((screen.width() - 64.0).max(200.0));
    let backdrop_id = id.with("backdrop");
    let backdrop_resp = egui::Area::new(backdrop_id)
        .fixed_pos(screen.min)
        .order(backdrop_order)
        .show(ctx, |ui| {
            let (rect, rect_resp) = ui.allocate_exact_size(screen.size(), Sense::click_and_drag());
            suppress_press_feedback(ctx, rect_resp.id);
            ui.painter().rect_filled(
                rect,
                CornerRadius::ZERO,
                Color32::from_black_alpha((135.0 * fade_t) as u8),
            );
        });
    suppress_press_feedback(ctx, backdrop_id);
    suppress_press_feedback(ctx, backdrop_resp.response.id);

    let y_offset = (1.0 - spring_t) * 18.0;
    let win_resp = egui::Window::new(title)
        .id(id)
        .title_bar(false)
        .collapsible(false)
        .resizable(false)
        .order(dialog_order)
        .anchor(Align2::CENTER_CENTER, egui::vec2(0.0, y_offset))
        .fixed_size(vec2(width, 0.0))
        .frame(
            Frame::NONE
                .fill(palette.bg_card)
                .stroke(Stroke::new(1.0_f32, palette.border_subtle))
                .corner_radius(CornerRadius::same(10))
                .shadow(egui::Shadow {
                    offset: [0, 8],
                    blur: 24,
                    spread: 0,
                    color: Color32::from_black_alpha((110.0 * fade_t) as u8),
                }),
        )
        .show(ctx, |ui| {
            if fade_t < 0.999 {
                ui.multiply_opacity(fade_t);
            }
            ui.set_width(width);
            Frame::NONE
                .inner_margin(Margin::symmetric(24, 20))
                .show(ui, |ui| {
                    ui.set_width(width - 48.0);
                    ui.label(egui::RichText::new(title).size(19.0).strong().color(palette.text_primary));
                    ui.add_space(12.0);
                    body(ui);
                });
            let footer_fill = if palette.dark {
                Color32::from_rgb(24, 24, 24)
            } else {
                Color32::from_rgb(236, 236, 236)
            };
            Frame::NONE
                .fill(footer_fill)
                .corner_radius(CornerRadius { nw: 0, ne: 0, sw: 10, se: 10 })
                .inner_margin(Margin::symmetric(24, 16))
                .show(ui, |ui| {
                    ui.set_width(width - 48.0);
                    footer(ui);
                });
        });
    if let Some(ir) = win_resp {
        suppress_press_feedback(ctx, ir.response.id);
    }
}

/// Win11 ContentDialog modal shell with dimmed backdrop and footer bar.
pub fn fluent_content_dialog(
    ctx: &egui::Context,
    palette: &FluentPalette,
    id: Id,
    title: &str,
    width: f32,
    body: impl FnOnce(&mut Ui),
    footer: impl FnOnce(&mut Ui),
) {
    fluent_dialog_inner(
        ctx,
        palette,
        id,
        title,
        width,
        egui::Order::Middle,
        egui::Order::Foreground,
        body,
        footer,
    );
}

/// Nested Win11 ContentDialog rendered cleanly above an existing `fluent_content_dialog`.
pub fn fluent_top_dialog(
    ctx: &egui::Context,
    palette: &FluentPalette,
    id: Id,
    title: &str,
    width: f32,
    body: impl FnOnce(&mut Ui),
    footer: impl FnOnce(&mut Ui),
) {
    fluent_dialog_inner(
        ctx,
        palette,
        id,
        title,
        width,
        egui::Order::Foreground,
        egui::Order::Tooltip,
        body,
        footer,
    );
}

/// Win11 ContentDialog confirmation/warning dialog. Returns `Some(true)` on confirm, `Some(false)` on cancel.
pub fn fluent_confirm_dialog(
    ctx: &egui::Context,
    palette: &FluentPalette,
    id: Id,
    title: &str,
    message: &str,
    confirm_label: &str,
    cancel_label: &str,
) -> Option<bool> {
    let mut result = None;
    fluent_content_dialog(
        ctx,
        palette,
        id,
        title,
        420.0,
        |ui| {
            ui.label(egui::RichText::new(message).size(13.5).color(palette.text_secondary));
        },
        |ui| {
            let half_w = ((ui.available_width() - 10.0) * 0.5).max(120.0);
            ui.horizontal(|ui| {
                if fluent_primary_button(ui, palette, id.with("ok"), confirm_label, half_w).clicked() {
                    result = Some(true);
                }
                ui.add_space(2.0);
                if fluent_button(ui, palette, id.with("cancel"), cancel_label, half_w).clicked() {
                    result = Some(false);
                }
            });
        },
    );
    result
}

/// Width of an edit row that its summary does not get: the inset, the button and the switch.
pub fn edit_row_reserve(with_switch: bool) -> f32 {
    ROW_TEXT_INSET + if with_switch { 132.0 } else { 76.0 }
}

/// Win11 Settings summary row with an "Edit" button on the right.
#[allow(clippy::too_many_arguments)]
fn fluent_setting_edit_row_inner(
    ui: &mut Ui,
    palette: &FluentPalette,
    id: Id,
    title: &str,
    summary: &str,
    edit_label: &str,
    enabled_opt: Option<&mut bool>,
    locked: bool,
) -> bool {
    let mut clicked = false;
    let row_w = ui.available_width().max(160.0);
    let right_reserve = edit_row_reserve(enabled_opt.is_some()) - ROW_TEXT_INSET;
    // A locked switch only shows the state: the row and its button stay usable.
    let is_enabled = locked || enabled_opt.as_ref().is_none_or(|b| **b);
    Frame::NONE
        .fill(Color32::TRANSPARENT)
        .corner_radius(CornerRadius::same(6))
        // Match fluent_setting_toggle_row / row_label left inset (`ROW_TEXT_INSET`).
        .inner_margin(Margin {
            left: ROW_TEXT_INSET as i8,
            right: 0,
            top: 6,
            bottom: 6,
        })
        .show(ui, |ui| {
            let inner_w = (row_w - ROW_TEXT_INSET).max(156.0);
            ui.set_width(inner_w);
            let text_max_w = (inner_w - right_reserve).max(120.0);
            ui.horizontal(|ui| {
                ui.add_enabled_ui(is_enabled, |ui| {
                    ui.allocate_ui_with_layout(
                        vec2(text_max_w, 0.0),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.set_max_width(text_max_w);
                            let tr = ui
                                .scope(|ui| {
                                    // Room for the "?" after a title that wraps.
                                    ui.set_max_width(text_max_w - 20.0);
                                    ui.add(
                                        egui::Label::new(
                                            egui::RichText::new(title)
                                                .size(13.5)
                                                .color(palette.text_primary),
                                        )
                                        .wrap(),
                                    )
                                })
                                .inner;
                            let line_h = ui.fonts(|f| f.row_height(&egui::FontId::proportional(13.5)));
                            let y = ink_center_y(ui, title, 13.5, tr.rect.top() + line_h * 0.5);
                            note_row_title(ui, tr.rect, pos2(tr.rect.right(), y));
                            search_note(ui, title, tr.rect);
                            if !summary.is_empty() {
                                let (job, cut) = crate::ident::fitted(ui, palette, summary, egui::FontId::proportional(12.0), palette.text_secondary, text_max_w);
                                let r = ui.add(egui::Label::new(job).wrap());
                                if cut {
                                    r.on_hover_text(summary);
                                }
                            }
                        },
                    );
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.add_enabled_ui(is_enabled, |ui| {
                        if fluent_right_flat_button(ui, palette, id, edit_label).clicked() {
                            clicked = true;
                        }
                    });
                    if let Some(enabled) = enabled_opt {
                        ui.add_space(6.0);
                        if locked {
                            let mut shown = *enabled;
                            ui.add_enabled_ui(false, |ui| {
                                fluent_toggle(ui, palette, &mut shown, "");
                            })
                            .response
                            .on_disabled_hover_text(crate::i18n::tr("widgets.list_toggle_auto"));
                        } else {
                            fluent_toggle(ui, palette, enabled, "");
                        }
                    }
                });
            });
        });
    clicked
}

pub fn fluent_setting_edit_row(
    ui: &mut Ui,
    palette: &FluentPalette,
    id: Id,
    title: &str,
    summary: &str,
    edit_label: &str,
) -> bool {
    fluent_setting_edit_row_inner(ui, palette, id, title, summary, edit_label, None, false)
}

/// Setting edit row paired with an independent right-side enable/disable toggle switch.
pub fn fluent_setting_togglable_edit_row(
    ui: &mut Ui,
    palette: &FluentPalette,
    id: Id,
    title: &str,
    summary: &str,
    edit_label: &str,
    enabled: &mut bool,
) -> bool {
    fluent_setting_edit_row_inner(ui, palette, id, title, summary, edit_label, Some(enabled), false)
}

/// Like [`fluent_setting_togglable_edit_row`], but the switch only shows `on` (it
/// follows the content, e.g. "list not empty") and cannot be clicked.
pub fn fluent_setting_status_edit_row(
    ui: &mut Ui,
    palette: &FluentPalette,
    id: Id,
    title: &str,
    summary: &str,
    edit_label: &str,
    on: bool,
) -> bool {
    let mut shown = on;
    fluent_setting_edit_row_inner(ui, palette, id, title, summary, edit_label, Some(&mut shown), true)
}

/// Win11 Expander setting row with an independent right-side toggle switch and an expandable sub-card.
/// Sub-cards are collapsed by default; clicking anywhere on the row (outside the toggle pill) toggles expansion.
#[allow(clippy::too_many_arguments)]
pub fn fluent_setting_expandable_toggle_row(
    ui: &mut Ui,
    palette: &FluentPalette,
    id: Id,
    checked: &mut bool,
    title: &str,
    subtitle: Option<&str>,
    top_divider: bool,
    bottom_divider: bool,
    add_subcard: impl FnOnce(&mut Ui),
) -> Response {
    let exp_id = id.with("expanded");
    let mut expanded = fold_get(ui.ctx(), &fold_key(exp_id), false);

    if top_divider {
        fluent_card_divider(ui, palette);
    }
    let row_w = ui.available_width().max(160.0);
    let row_h = if subtitle.is_some() { 48.0 } else { 34.0 };
    let (rect, row_resp) = ui.allocate_exact_size(vec2(row_w, row_h), Sense::click());

    let pill_w = 40.0;
    let pill_h = 20.0;
    let pill_rect = egui::Rect::from_min_size(
        pos2(rect.right() - pill_w - 30.0, rect.center().y - pill_h * 0.5),
        vec2(pill_w, pill_h),
    );
    let pill_id = id.with("pill");
    let mut pill_resp = ui.interact(pill_rect, pill_id, Sense::click());
    if pill_resp.clicked() {
        *checked = !*checked;
        pill_resp.mark_changed();
    } else if row_resp.clicked() && !clicked_help_mark(ui, &row_resp) {
        expanded = !expanded;
        fold_set(ui.ctx(), &fold_key(exp_id), expanded);
    }

    let allow_hover = !hover_blocked_by_popup(ui);
    let pill_hovered = allow_hover && ui.rect_contains_pointer(pill_rect);
    let row_pressed = row_resp.is_pointer_button_down_on() && !pill_hovered && !clicked_help_mark(ui, &row_resp);
    suppress_press_feedback(ui.ctx(), row_resp.id);
    let anim_t = crate::motion::spring_bool(ui.ctx(), pill_id, *checked);
    let color_t = anim_t.clamp(0.0, 1.0);
    let row_hovered = allow_hover && ui.rect_contains_pointer(rect) && !pill_hovered;
    let pill_hover_t = crate::motion::animate_bool_ease_in_out(ui.ctx(), pill_id.with("h"), pill_hovered);
    let row_hover_t = crate::motion::animate_bool_ease_in_out(ui.ctx(), id.with("row_h"), row_hovered);
    let exp_t = crate::motion::spring_bool(ui.ctx(), id.with("exp_anim"), expanded);
    let title_end;
    {
        let tw = ui
            .painter()
            .layout_no_wrap(title.to_string(), egui::FontId::proportional(13.5), palette.text_primary)
            .size()
            .x;
        let ty = if row_title_has_subtitle(rect) { rect.center().y - 8.0 } else { rect.center().y };
        title_end = pos2(rect.left() + 4.0 + tw, ink_center_y(ui, title, 13.5, ty));
        search_note(ui, title, rect);
    }

    if ui.is_rect_visible(rect) {
        let p = ui.painter();
        let top_ext = if top_divider {
            3.0 + ui.spacing().item_spacing.y
        } else {
            4.0
        };
        let bot_ext = if bottom_divider && !expanded {
            3.0 + ui.spacing().item_spacing.y
        } else {
            4.0
        };
        let full_rect = egui::Rect::from_min_max(
            pos2(rect.left() - 14.0, rect.top() - top_ext),
            pos2(rect.right() + 14.0, rect.bottom() + bot_ext),
        );
        if row_hover_t > 0.01 {
            let hover_bg = if palette.dark {
                crate::theme_win11::rgba(255, 255, 255, (14.0 * row_hover_t) as u8)
            } else {
                crate::theme_win11::rgba(0, 0, 0, (12.0 * row_hover_t) as u8)
            };
            p.rect_filled(full_rect, CornerRadius::ZERO, hover_bg);
        }
        if row_pressed {
            let press_veil = if palette.dark {
                Color32::from_black_alpha(46)
            } else {
                crate::theme_win11::rgba(255, 255, 255, 80)
            };
            p.rect_filled(full_rect, CornerRadius::ZERO, press_veil);
        }
        let body_t = fold_anim_progress(ui.ctx(), exp_id, expanded);
        if body_t > 0.01 {
            let cut_col = if palette.dark {
                Color32::from_rgb(20, 20, 20)
            } else {
                Color32::from_rgb(228, 228, 228)
            }
            .gamma_multiply(body_t.clamp(0.0, 1.0));
            p.line_segment(
                [
                    pos2(full_rect.left(), full_rect.bottom() + 1.0),
                    pos2(full_rect.right(), full_rect.bottom() + 1.0),
                ],
                Stroke::new(2.0_f32, cut_col),
            );
        }

        if let Some(sub) = subtitle {
            p.text(
                pos2(rect.left() + 4.0, rect.center().y - 8.0),
                Align2::LEFT_CENTER,
                title,
                egui::FontId::proportional(13.5),
                palette.text_primary,
            );
            let max_w = (pill_rect.left() - rect.left() - 12.0).max(40.0);
            let mut job = egui::text::LayoutJob::simple_singleline(sub.to_string(), egui::FontId::proportional(12.0), palette.text_secondary);
            job.wrap = egui::text::TextWrapping::truncate_at_width(max_w);
            let g = p.layout_job(job);
            let cut = g.elided;
            p.galley(pos2(rect.left() + 4.0, rect.center().y + 10.0 - g.size().y * 0.5), g, palette.text_secondary);
            // Below the title, which may have an explanation of its own.
            if cut && ui.rect_contains_pointer(rect.with_min_y(rect.center().y)) {
                row_resp.clone().outer_tip(sub);
            }
        } else {
            p.text(
                pos2(rect.left() + 4.0, rect.center().y),
                Align2::LEFT_CENTER,
                title,
                egui::FontId::proportional(13.5),
                palette.text_primary,
            );
        }

        // Toggle pill
        let off_fill = lerp_color(palette.bg_control, palette.bg_control_hover, pill_hover_t);
        let on_fill = lerp_color(palette.accent, palette.accent_hover, pill_hover_t);
        let fill = lerp_color(off_fill, on_fill, color_t);
        let border = lerp_color(palette.text_secondary, on_fill, color_t);
        p.rect(
            pill_rect,
            CornerRadius::same(10),
            fill,
            Stroke::new(1.0_f32, border),
            egui::StrokeKind::Inside,
        );
        let knob_r = 6.0 + pill_hover_t * 0.8;
        let knob_x = egui::lerp((pill_rect.left() + 10.0)..=(pill_rect.right() - 10.0), anim_t)
            .clamp(pill_rect.left() + 8.5, pill_rect.right() - 8.5);
        let knob_color = lerp_color(palette.text_secondary, Color32::WHITE, color_t);
        p.circle_filled(pos2(knob_x, pill_rect.center().y), knob_r, knob_color);

        // Expand/collapse chevron (v when collapsed, — mid, ^ when expanded)
        crate::motion::paint_morph_chevron(
            p,
            pos2(rect.right() - 14.0, rect.center().y),
            4.0,
            2.0,
            exp_t,
            palette.text_secondary,
        );
    }

    animated_fold_body(ui, exp_id, expanded, |ui| {
        Frame::NONE
            .fill(Color32::TRANSPARENT)
            .inner_margin(Margin {
                left: 0,
                right: 0,
                top: 8,
                bottom: 8,
            })
            .show(ui, |ui| {
                ui.set_width(row_w);
                add_subcard(ui);
            });
    });
    // After the contents, whose rows note titles of their own.
    note_row_title(ui, rect, title_end);
    if bottom_divider {
        fluent_card_divider(ui, palette);
    }

    // Hover hints attached by callers cover the whole setting row, not just the pill.
    let row_resp = row_resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    pill_resp.on_hover_cursor(egui::CursorIcon::PointingHand).union(row_resp)
}

/// Win11-styled borderless menu item for popup menus (matches `fluent_dropdown_jobs` style).
pub fn fluent_menu_item(
    ui: &mut Ui,
    palette: &FluentPalette,
    id: Id,
    job: egui::text::LayoutJob,
) -> Response {
    let two_col = (job.sections.len() == 2)
        .then(|| {
            let s0 = &job.sections[0];
            let s1 = &job.sections[1];
            let icon_s = job.text.get(s0.byte_range.clone())?;
            let label_s = job.text.get(s1.byte_range.clone())?.strip_prefix(' ')?;
            Some((
                icon_s.to_owned(),
                s0.format.clone(),
                label_s.to_owned(),
                s1.format.clone(),
            ))
        })
        .flatten();
    enum PreLayout {
        TwoCol {
            icon_galley: std::sync::Arc<egui::Galley>,
            label_galley: std::sync::Arc<egui::Galley>,
        },
        Single(std::sync::Arc<egui::Galley>),
    }
    let (needed_w, layout) = if let Some((icon_s, icon_fmt, label_s, label_fmt)) = two_col {
        let icon_galley = ui
            .painter()
            .layout_job(egui::text::LayoutJob::single_section(icon_s, icon_fmt));
        let label_galley = ui
            .painter()
            .layout_job(egui::text::LayoutJob::single_section(label_s, label_fmt));
        let needed = 32.0 + label_galley.size().x + 12.0;
        (
            needed,
            PreLayout::TwoCol {
                icon_galley,
                label_galley,
            },
        )
    } else {
        let galley = ui.painter().layout_job(job);
        let needed = 10.0 + galley.size().x + 12.0;
        (needed, PreLayout::Single(galley))
    };
    let w = ui.available_width().max(needed_w).max(140.0);
    let (rect, resp) = ui.allocate_exact_size(vec2(w, 28.0), Sense::click());
    let hover_t = crate::motion::animate_bool_ease_in_out(ui.ctx(), id.with("h"), resp.hovered());
    if ui.is_rect_visible(rect) {
        let paint_rect = rect.shrink2(vec2(0.0, 1.0));
        let bg = lerp_color(Color32::TRANSPARENT, palette.bg_control_hover, hover_t);
        ui.painter().rect_filled(paint_rect, CornerRadius::same(5), bg);
        match layout {
            PreLayout::TwoCol {
                icon_galley,
                label_galley,
            } => {
                let slot_cx = paint_rect.left() + 17.0;
                ui.painter().galley(
                    pos2(
                        slot_cx - icon_galley.size().x * 0.5,
                        paint_rect.center().y - icon_galley.size().y * 0.5,
                    ),
                    icon_galley,
                    palette.text_primary,
                );
                ui.painter().galley(
                    pos2(
                        paint_rect.left() + 32.0,
                        paint_rect.center().y - label_galley.size().y * 0.5,
                    ),
                    label_galley,
                    palette.text_primary,
                );
            }
            PreLayout::Single(galley) => {
                ui.painter().galley(
                    pos2(
                        paint_rect.left() + 10.0,
                        paint_rect.center().y - galley.size().y * 0.5,
                    ),
                    galley,
                    palette.text_primary,
                );
            }
        }
    }
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

pub struct SlidePopupResponse {
    pub rect: egui::Rect,
    pub clicked_elsewhere: bool,
}

const POPUP_BACKDROP_FRAME_KEY: &str = "tcp_popup_backdrop_frame";

pub fn mark_popup_backdrop_active(ctx: &egui::Context) {
    let pass = ctx.cumulative_pass_nr();
    ctx.data_mut(|d| d.insert_temp(Id::new(POPUP_BACKDROP_FRAME_KEY), pass));
}

/// Returns true while any floating popup menu backdrop is active this pass, so widgets behind it
/// ignore raw pointer-bounds hover/tooltip triggers.
pub fn popup_backdrop_active(ctx: &egui::Context) -> bool {
    let now = ctx.cumulative_pass_nr();
    ctx.data(|d| d.get_temp::<u64>(Id::new(POPUP_BACKDROP_FRAME_KEY)))
        .is_some_and(|f| now.saturating_sub(f) <= 1)
        || ctx.memory(|m| m.any_popup_open())
}

fn show_popup_backdrop(ctx: &egui::Context, popup_id: Id, just_opened: bool) -> bool {
    mark_popup_backdrop_active(ctx);
    let screen = ctx.screen_rect();
    let area_resp = egui::Area::new(popup_id.with("backdrop"))
        .order(egui::Order::Foreground)
        .interactable(true)
        .fixed_pos(screen.min)
        .show(ctx, |ui| {
            let (_, resp) = ui.allocate_exact_size(screen.size(), Sense::click());
            suppress_press_feedback(ctx, resp.id);
            resp
        });
    suppress_press_feedback(ctx, area_resp.response.id);
    ctx.move_to_top(area_resp.response.layer_id);
    let resp = area_resp.inner;
    !just_opened && (resp.clicked() || resp.secondary_clicked())
}

/// Keeps a popup layer directly above its backdrop layer. The layer order is persisted by
/// eframe, so a popup layer known from an earlier session would otherwise stay *below* a
/// newly created backdrop, which then swallows every click on the menu items.
pub fn register_popup_sublayer(ctx: &egui::Context, popup_id: Id, child_layer: egui::LayerId) {
    let backdrop_layer = egui::LayerId::new(egui::Order::Foreground, popup_id.with("backdrop"));
    if child_layer.order == backdrop_layer.order {
        ctx.set_sublayer(backdrop_layer, child_layer);
    }
}

/// True for widgets *behind* an open popup menu (their raw hover checks must stay off);
/// widgets inside the popup itself (foreground layers) keep their hover feedback.
pub fn hover_blocked_by_popup(ui: &Ui) -> bool {
    ui.layer_id().order < egui::Order::Foreground && popup_backdrop_active(ui.ctx())
}

/// Renders an anchored Win11 popup menu that unfolds vertically (sliding down from the trigger,
/// or flipping upward near the screen bottom) without alpha fade.
pub fn fluent_slide_down_popup_area(
    ctx: &egui::Context,
    palette: &FluentPalette,
    popup_id: Id,
    anchor_rect: egui::Rect,
    is_open: bool,
    min_width: f32,
    add_contents: impl FnOnce(&mut Ui),
) -> Option<SlidePopupResponse> {
    let size_id = popup_id.with("slide_size");
    let was_open_id = popup_id.with("slide_was_open");
    if !is_open {
        let _ = ctx.animate_bool_with_time(popup_id.with("slide_anim"), false, 0.0);
        ctx.data_mut(|d| {
            d.remove::<egui::Vec2>(size_id);
            d.insert_temp(was_open_id, false);
        });
        return None;
    }
    let prev_open = ctx.data(|d| d.get_temp::<bool>(was_open_id)).unwrap_or(false);
    let just_opened = !prev_open;
    ctx.data_mut(|d| d.insert_temp(was_open_id, true));

    let backdrop_clicked = show_popup_backdrop(ctx, popup_id, just_opened);

    let raw_t = ctx.animate_bool_with_time(popup_id.with("slide_anim"), true, 0.16);
    let ease = crate::motion::ease_in_out(raw_t);
    let prev_size = ctx.data(|d| d.get_temp::<egui::Vec2>(size_id));
    let screen = ctx.screen_rect();
    let shadow = egui::Shadow {
        offset: [0, 6],
        blur: 18,
        spread: 0,
        color: Color32::from_black_alpha(if palette.dark { 100 } else { 42 }),
    };

    if prev_size.is_none() && ease < 0.995 {
        // Measure the exact full size on frame 1 without drawing a flash.
        let measure = egui::Area::new(popup_id)
            .order(egui::Order::Foreground)
            .interactable(false)
            .constrain(true)
            .default_width(min_width + 8.0)
            .fixed_pos(pos2(anchor_rect.left(), anchor_rect.bottom() + 4.0))
            .show(ctx, |ui| {
                ui.style_mut().interaction.selectable_labels = false;
                ui.set_clip_rect(egui::Rect::NOTHING);
                let frame_resp = Frame::NONE.inner_margin(Margin::same(4)).show(ui, |ui| {
                    ui.set_width(min_width);
                    ui.spacing_mut().item_spacing.y = 0.0;
                    add_contents(ui);
                });
                let measured = frame_resp.response.rect.size();
                ctx.data_mut(|d| {
                    d.insert_temp(
                        size_id,
                        vec2(measured.x.max(min_width + 8.0), measured.y.max(24.0)),
                    );
                });
            });
        register_popup_sublayer(ctx, popup_id, measure.response.layer_id);
        ctx.request_repaint();
        return None;
    }

    let est_w = prev_size.map_or(min_width + 8.0, |s| s.x).max(min_width + 8.0);
    let inner_w = (est_w - 8.0).max(min_width);
    let est_h = prev_size.map_or(0.0, |s| s.y);
    let x = anchor_rect
        .left()
        .min((screen.right() - est_w - 8.0).max(screen.left() + 8.0))
        .max(screen.left() + 8.0);
    let space_below = (screen.bottom() - 8.0 - (anchor_rect.bottom() + 4.0)).max(0.0);
    let space_above = (anchor_rect.top() - 4.0 - (screen.top() + 8.0)).max(0.0);
    let open_upward = est_h > 0.0 && est_h > space_below && space_above > space_below;
    let (full_top, full_h) = if open_upward {
        let h = est_h.min(space_above).max(24.0);
        ((anchor_rect.top() - 4.0 - h).max(screen.top() + 8.0), h)
    } else {
        let top = (anchor_rect.bottom() + 4.0)
            .clamp(screen.top() + 8.0, (screen.bottom() - 32.0).max(screen.top() + 8.0));
        (top, est_h.max(24.0))
    };

    let settled = ease >= 0.995;
    let vis_h = if settled { full_h } else { (full_h * ease).max(4.0) };
    let paint_rect = if open_upward {
        egui::Rect::from_min_max(
            pos2(x, full_top + full_h - vis_h),
            pos2(x + est_w, full_top + full_h),
        )
    } else {
        egui::Rect::from_min_size(pos2(x, full_top), vec2(est_w, vis_h))
    };
    let shift_y = if settled {
        0.0
    } else if open_upward {
        (1.0 - ease) * (full_h * 0.22).min(22.0)
    } else {
        -(1.0 - ease) * (full_h * 0.22).min(22.0)
    };
    let cr = CornerRadius::same(8);
    let area_resp = egui::Area::new(popup_id)
        .order(egui::Order::Foreground)
        .interactable(is_open)
        .constrain(false)
        .default_width(est_w)
        .fixed_pos(paint_rect.min)
        .show(ctx, |ui| {
            ui.style_mut().interaction.selectable_labels = false;
            let _ = ui.allocate_rect(paint_rect, Sense::hover());
            let shadow_slot = ui.painter().add(egui::Shape::Noop);
            let bg_slot = ui.painter().add(egui::Shape::Noop);
            let child_rect = egui::Rect::from_min_size(
                pos2(paint_rect.left(), paint_rect.top() + shift_y),
                vec2(est_w, full_h.max(screen.height()).max(600.0)),
            );
            let mut child_ui = ui.new_child(
                egui::UiBuilder::new()
                    .max_rect(child_rect)
                    .layout(egui::Layout::top_down(egui::Align::Min)),
            );
            child_ui.set_clip_rect(paint_rect.shrink(1.0));
            let inner_resp = Frame::NONE
                .inner_margin(Margin::same(4))
                .show(&mut child_ui, |ui| {
                    ui.set_width(inner_w);
                    ui.spacing_mut().item_spacing.y = 0.0;
                    add_contents(ui);
                });
            let measured = inner_resp.response.rect.size();
            ctx.data_mut(|d| {
                d.insert_temp(size_id, vec2(est_w, measured.y.max(24.0)));
            });
            ui.painter().set(shadow_slot, shadow.as_shape(paint_rect, cr));
            ui.painter()
                .set(bg_slot, egui::Shape::rect_filled(paint_rect, cr, palette.bg_card));
            ui.painter().rect_stroke(
                paint_rect,
                cr,
                Stroke::new(1.0_f32, palette.border_subtle),
                egui::StrokeKind::Inside,
            );
        });
    suppress_press_feedback(ctx, area_resp.response.id);
    register_popup_sublayer(ctx, popup_id, area_resp.response.layer_id);
    if !settled {
        ctx.request_repaint();
    }
    Some(SlidePopupResponse {
        rect: area_resp.response.rect,
        clicked_elsewhere: backdrop_clicked
            || (!just_opened && area_resp.response.clicked_elsewhere()),
    })
}

/// Renders a Win11 ComboBox popup centered on the selected option, unfolding bidirectionally
/// around the trigger rect on open and disappearing immediately on close.
#[allow(clippy::too_many_arguments)]
pub fn fluent_combobox_popup_area(
    ctx: &egui::Context,
    palette: &FluentPalette,
    popup_id: Id,
    anchor_rect: egui::Rect,
    is_open: bool,
    popup_width: f32,
    item_count: usize,
    selected_idx: usize,
    item_height: f32,
    max_scroll_height: f32,
    add_contents: impl FnOnce(&mut Ui, Option<f32>),
) -> Option<SlidePopupResponse> {
    let was_open_id = popup_id.with("combo_was_open");
    if !is_open {
        let _ = ctx.animate_bool_with_time(popup_id.with("combo_anim"), false, 0.0);
        ctx.data_mut(|d| d.insert_temp(was_open_id, false));
        return None;
    }
    let prev_open = ctx.data(|d| d.get_temp::<bool>(was_open_id)).unwrap_or(false);
    let just_opened = !prev_open;
    ctx.data_mut(|d| d.insert_temp(was_open_id, true));

    let screen = ctx.screen_rect();
    let pad = 4.0_f32;
    let inner_w = (popup_width - pad * 2.0).max(72.0);
    let popup_w = inner_w + pad * 2.0;
    let content_h = (item_count.max(1) as f32) * item_height;
    let scroll_h = content_h.min(max_scroll_height);
    let full_h = scroll_h + pad * 2.0;
    let x = anchor_rect
        .left()
        .min((screen.right() - popup_w - 8.0).max(screen.left() + 8.0))
        .max(screen.left() + 8.0);
    let sel_i = selected_idx.min(item_count.saturating_sub(1)) as f32;
    let min_top = screen.top() + 8.0;
    let max_top = (screen.bottom() - 8.0 - full_h).max(min_top);
    let (full_top, init_scroll) = if content_h <= max_scroll_height {
        let top = (anchor_rect.top() - (pad + sel_i * item_height)).clamp(min_top, max_top);
        (top, None)
    } else {
        let ideal_top = (anchor_rect.top() - (full_h * 0.5 - item_height * 0.5)).clamp(min_top, max_top);
        let desired_visual = (anchor_rect.top() - ideal_top - pad).clamp(0.0, (scroll_h - item_height).max(0.0));
        let scroll_y = (sel_i * item_height - desired_visual).clamp(0.0, (content_h - scroll_h).max(0.0));
        let actual_local_y = pad + sel_i * item_height - scroll_y;
        let top = (anchor_rect.top() - actual_local_y).clamp(min_top, max_top);
        (top, just_opened.then_some(scroll_y))
    };

    let backdrop_clicked = show_popup_backdrop(ctx, popup_id, just_opened);

    let raw_t = ctx.animate_bool_with_time(popup_id.with("combo_anim"), true, 0.14);
    let ease = crate::motion::ease_in_out(raw_t);
    let shadow = egui::Shadow {
        offset: [0, 6],
        blur: 18,
        spread: 0,
        color: Color32::from_black_alpha(if palette.dark { 100 } else { 42 }),
    };
    let cr = CornerRadius::same(8);

    let settled = ease >= 0.995;
    let (vis_top, vis_bottom) = if settled {
        (full_top, full_top + full_h)
    } else {
        let start_top = anchor_rect.top().clamp(full_top, full_top + full_h);
        let start_bottom = anchor_rect.bottom().clamp(start_top, full_top + full_h);
        (
            egui::lerp(start_top..=full_top, ease),
            egui::lerp(start_bottom..=(full_top + full_h), ease),
        )
    };
    let paint_rect = egui::Rect::from_min_max(pos2(x, vis_top), pos2(x + popup_w, vis_bottom));
    let area_resp = egui::Area::new(popup_id)
        .order(egui::Order::Foreground)
        .interactable(true)
        .constrain(false)
        .default_width(popup_w)
        .fixed_pos(paint_rect.min)
        .show(ctx, |ui| {
            ui.style_mut().interaction.selectable_labels = false;
            let _ = ui.allocate_rect(paint_rect, Sense::hover());
            let shadow_slot = ui.painter().add(egui::Shape::Noop);
            let bg_slot = ui.painter().add(egui::Shape::Noop);
            let child_rect = egui::Rect::from_min_size(pos2(x, full_top), vec2(popup_w, full_h));
            let mut child_ui = ui.new_child(
                egui::UiBuilder::new()
                    .max_rect(child_rect)
                    .layout(egui::Layout::top_down(egui::Align::Min)),
            );
            child_ui.set_clip_rect(paint_rect.shrink(1.0));
            Frame::NONE
                .inner_margin(Margin::same(4))
                .show(&mut child_ui, |ui| {
                    ui.set_width(inner_w);
                    ui.set_max_width(inner_w);
                    ui.spacing_mut().item_spacing.y = 0.0;
                    add_contents(ui, init_scroll);
                });
            ui.painter().set(shadow_slot, shadow.as_shape(paint_rect, cr));
            ui.painter()
                .set(bg_slot, egui::Shape::rect_filled(paint_rect, cr, palette.bg_card));
            ui.painter().rect_stroke(
                paint_rect,
                cr,
                Stroke::new(1.0_f32, palette.border_subtle),
                egui::StrokeKind::Inside,
            );
        });
    suppress_press_feedback(ctx, area_resp.response.id);
    register_popup_sublayer(ctx, popup_id, area_resp.response.layer_id);
    if !settled {
        ctx.request_repaint();
    }
    Some(SlidePopupResponse {
        rect: area_resp.response.rect,
        clicked_elsewhere: backdrop_clicked
            || (!just_opened && area_resp.response.clicked_elsewhere()),
    })
}

/// Win11-styled popup menu anchored below a trigger widget (consistent with `fluent_dropdown_jobs`).
pub fn fluent_popup_below(
    ui: &Ui,
    palette: &FluentPalette,
    popup_id: Id,
    anchor: &Response,
    min_width: f32,
    add_contents: impl FnOnce(&mut Ui),
) {
    let is_open = ui.memory(|m| m.is_popup_open(popup_id));
    if let Some(pop) = fluent_slide_down_popup_area(
        ui.ctx(),
        palette,
        popup_id,
        anchor.rect,
        is_open,
        min_width,
        add_contents,
    ) {
        if is_open
            && ((pop.clicked_elsewhere && !anchor.clicked())
                || ui.ctx().input(|i| i.key_pressed(egui::Key::Escape)))
        {
            ui.memory_mut(|m| m.close_popup());
        }
    }
}

/// Win11 Settings card full-bleed cutout divider (cuts edge-to-edge across card padding, exposing background).
pub fn fluent_card_divider(ui: &mut Ui, palette: &FluentPalette) {
    let avail_w = ui.available_width().max(40.0);
    let (rect, _) = ui.allocate_exact_size(vec2(avail_w, 6.0), Sense::hover());
    if ui.is_rect_visible(rect) {
        let y = rect.center().y;
        let full_left = rect.left() - 14.0;
        let full_right = rect.right() + 14.0;
        let cut_col = if palette.dark {
            Color32::from_rgb(20, 20, 20)
        } else {
            Color32::from_rgb(228, 228, 228)
        };
        ui.painter().line_segment(
            [pos2(full_left, y), pos2(full_right, y)],
            Stroke::new(2.0_f32, cut_col),
        );
    }
}

/// Subtle 1px divider for indented sub-cards so it stays aligned with the sub-card bounds.
pub fn fluent_subcard_divider(ui: &mut Ui, palette: &FluentPalette) {
    let avail_w = ui.available_width().max(100.0);
    let (rect, _) = ui.allocate_exact_size(vec2(avail_w, 6.0), Sense::hover());
    if ui.is_rect_visible(rect) {
        let y = rect.center().y;
        ui.painter().line_segment(
            [pos2(rect.left(), y), pos2(rect.right(), y)],
            Stroke::new(1.0_f32, palette.border_subtle),
        );
    }
}

/// Leading space that centres an item of width `w` in the rest of the current row
/// (e.g. a check box in a fixed-width table cell).
pub fn center_pad(ui: &mut Ui, w: f32) {
    let pad = ((ui.available_width() - w) * 0.5).max(0.0);
    if pad > 0.0 {
        ui.add_space(pad);
    }
}

/// Remaining height from current cursor to viewport bottom, avoiding outer ScrollArea shrinkage.
pub fn remaining_viewport_height(ui: &Ui, bottom_margin: f32, min_h: f32) -> f32 {
    // Measured against the page's scroll origin, so the result does not change while
    // the page scrolls. (Measuring from the current cursor made a fill-height list grow
    // as the page scrolled, and both scroll bars moved together.)
    if let Some((origin_top, viewport)) =
        ui.ctx().data(|d| d.get_temp::<(f32, egui::Rect)>(Id::new(PAGE_SCROLL_ORIGIN_KEY)))
    {
        let above = (ui.cursor().top() - origin_top).max(0.0);
        return (viewport.height() - above - bottom_margin).max(min_h);
    }
    let vp_bottom = ui.ctx().screen_rect().bottom().min(ui.clip_rect().bottom());
    (vp_bottom - ui.cursor().top() - bottom_margin).max(min_h)
}

const PAGE_SCROLL_ORIGIN_KEY: &str = "tcp_page_scroll_origin";

/// Height of the page's visible area (the scroll viewport), when known.
pub fn page_viewport_height(ctx: &egui::Context) -> Option<f32> {
    ctx.data(|d| d.get_temp::<(f32, egui::Rect)>(Id::new(PAGE_SCROLL_ORIGIN_KEY))).map(|(_, v)| v.height())
}

/// Called at the top of the page scroll area every frame: where the page content
/// starts (moves with scrolling) and the visible viewport.
pub fn set_page_scroll_origin(ctx: &egui::Context, content_top: f32, viewport: egui::Rect) {
    ctx.data_mut(|d| d.insert_temp(Id::new(PAGE_SCROLL_ORIGIN_KEY), (content_top, viewport)));
}

/// Win11 segmented control (pill buttons in one rounded track). Returns true on change.
pub fn fluent_segmented(ui: &mut Ui, palette: &FluentPalette, id: Id, selected: &mut usize, labels: &[&str]) -> bool {
    segmented_impl(ui, palette, id, selected, labels, true)
}

/// Full width of a [`fluent_segmented`] with these labels.
pub fn segmented_width(ui: &Ui, labels: &[&str]) -> f32 {
    let font = egui::FontId::proportional(13.0);
    let text: f32 = labels
        .iter()
        .map(|l| ui.painter().layout_no_wrap((*l).to_string(), font.clone(), Color32::WHITE).size().x)
        .sum();
    text + 28.0 * labels.len() as f32 + 4.0
}

fn segmented_impl(ui: &mut Ui, palette: &FluentPalette, id: Id, selected: &mut usize, labels: &[&str], accent: bool) -> bool {
    let font = egui::FontId::proportional(13.0);
    let h = 28.0;
    let text_ws: Vec<f32> = labels
        .iter()
        .map(|l| ui.painter().layout_no_wrap((*l).to_string(), font.clone(), palette.text_primary).size().x)
        .collect();
    // Tighter padding when the row is narrower than the track.
    let spare = ui.max_rect().width() - 4.0 - text_ws.iter().sum::<f32>();
    let pad_x = (spare / (2 * labels.len().max(1)) as f32).clamp(6.0, 14.0);
    let widths: Vec<f32> = text_ws.iter().map(|w| w + pad_x * 2.0).collect();
    let total: f32 = widths.iter().sum::<f32>() + 4.0;
    let start = crate::reflow::begin(ui);
    let (rect, _) = ui.allocate_exact_size(vec2(total, h), Sense::hover());
    let mut changed = false;
    if ui.is_rect_visible(rect) {
        ui.painter().rect_filled(rect, CornerRadius::same(7), palette.bg_control);
    }
    // Segment rects first, so the selection pill can slide between them.
    let mut segs = Vec::with_capacity(labels.len());
    let mut x = rect.left() + 2.0;
    for w in &widths {
        segs.push(egui::Rect::from_min_size(pos2(x, rect.top() + 2.0), vec2(*w, h - 4.0)));
        x += w;
    }
    let mut resps = Vec::with_capacity(labels.len());
    for (i, seg) in segs.iter().enumerate() {
        let resp = ui.interact(*seg, id.with(i), Sense::click());
        if resp.clicked() && *selected != i {
            *selected = i;
            changed = true;
        }
        resps.push(resp);
    }
    const SLIDE_SECS: f32 = 0.18;
    // Hover tint first (under the pill). The selected segment never keeps a tint, so
    // only the sliding pill colours the new target.
    for (i, (seg, resp)) in segs.iter().zip(resps.iter()).enumerate() {
        let is_sel = *selected == i;
        let hov = if is_sel {
            ui.ctx().animate_bool_with_time(id.with(("h", i)), false, 0.0)
        } else {
            crate::motion::animate_bool_ease_in_out(ui.ctx(), id.with(("h", i)), resp.hovered())
        };
        if hov > 0.01 && ui.is_rect_visible(*seg) {
            ui.painter()
                .rect_filled(*seg, CornerRadius::same(5), lerp_color(palette.bg_control, palette.bg_control_hover, hov));
        }
    }
    if let Some(target) = segs.get(*selected) {
        let ctx = ui.ctx().clone();
        let left = crate::motion::spring_value(&ctx, id.with("pill_l"), target.left()).max(rect.left() + 1.0);
        let right = crate::motion::spring_value(&ctx, id.with("pill_r"), target.right()).min(rect.right() - 1.0);
        if ui.is_rect_visible(rect) {
            let pill = egui::Rect::from_x_y_ranges(left..=right.max(left + 2.0), target.y_range());
            let fill = if accent { palette.accent } else { palette.bg_control_hover.gamma_multiply(1.6) };
            ui.painter().rect_filled(pill, CornerRadius::same(5), fill);
        }
    }
    for (i, ((label, seg), resp)) in labels.iter().zip(segs.iter()).zip(resps).enumerate() {
        let sel_t = crate::motion::animate_bool_ease_in_out_time(ui.ctx(), id.with(("s", i)), *selected == i, SLIDE_SECS);
        if ui.is_rect_visible(*seg) {
            let col = if accent { lerp_color(palette.text_primary, Color32::WHITE, sel_t) } else { palette.text_primary };
            ui.painter().text(seg.center(), Align2::CENTER_CENTER, *label, font.clone(), col);
        }
        resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    }
    crate::reflow::end(ui, id, start, rect);
    changed
}

/// Enlarged Win11 Settings card section heading with a Win11 cutout divider below it.
pub fn fluent_section_heading(ui: &mut Ui, palette: &FluentPalette, title: &str) {
    let r = ui.label(egui::RichText::new(title).size(16.5).strong().color(palette.text_primary));
    search_note(ui, title, r.rect);
    ui.add_space(4.0);
    fluent_card_divider(ui, palette);
    ui.add_space(2.0);
    let y = ui.cursor().top();
    ui.ctx().data_mut(|d| d.insert_temp(Id::new(SECTION_HEADING_BOTTOM_KEY), y));
}

const SECTION_HEADING_BOTTOM_KEY: &str = "tcp_last_section_heading_bottom";

/// True when the cursor is right below a [`fluent_section_heading`] (which already drew
/// a divider), so a following sub-section should not draw a second one.
pub fn directly_after_section_heading(ui: &Ui) -> bool {
    ui.ctx()
        .data(|d| d.get_temp::<f32>(Id::new(SECTION_HEADING_BOTTOM_KEY)))
        .is_some_and(|y| (ui.cursor().top() - y).abs() < 1.0)
}

/// Borderless Win11 flat button (optional leading icon) with smooth hover/press background.
pub fn fluent_flat_text_button(
    ui: &mut Ui,
    palette: &FluentPalette,
    id: Id,
    icon: Option<&str>,
    label: &str,
) -> Response {
    fluent_flat_text_button_sized(ui, palette, id, icon, label, 13.5)
}

/// A flat button on a line of its own, whose text starts where the texts of the rows do
/// ([`ROW_TEXT_INSET`]). Its padding reaches past the left edge of `ui`, without making
/// `ui` wider.
pub fn flat_text_button_line(ui: &mut Ui, palette: &FluentPalette, id: Id, label: &str) -> Response {
    let (line, _) = ui.allocate_exact_size(vec2(ui.available_width(), 28.0), Sense::hover());
    let at = line.translate(vec2(ROW_TEXT_INSET - 10.0, 0.0));
    let mut child = ui.new_child(egui::UiBuilder::new().max_rect(at).layout(egui::Layout::left_to_right(egui::Align::Center)));
    fluent_flat_text_button(&mut child, palette, id, None, label)
}

/// Width of a [`fluent_flat_text_button`].
pub fn flat_button_width(ui: &Ui, icon: Option<&str>, label: &str) -> f32 {
    match icon {
        Some(ic) => (text_width(ui, &format!("{ic}  {label}"), 13.5) + 30.0).max(54.0),
        None => (text_width(ui, label, 13.5) + 20.0).max(54.0),
    }
}

/// Width of `text` on one line.
pub fn text_width(ui: &Ui, text: &str, size: f32) -> f32 {
    ui.painter().layout_no_wrap(text.to_owned(), egui::FontId::proportional(size), Color32::WHITE).size().x
}

/// Starts a new line in a wrapped row when a flat button does not fit on the current
/// one. Needed before `add_enabled_ui`, whose child does not wrap by itself.
pub fn wrap_before_flat_button(ui: &mut Ui, icon: &str, label: &str) {
    let text = ui.painter().layout_no_wrap(format!("{icon}  {label}"), egui::FontId::proportional(13.5), Color32::WHITE);
    if ui.available_size_before_wrap().x < text.size().x + 30.0 {
        ui.end_row();
    }
}

/// Starts a new line in a wrapped row when controls `w` wide in all do not fit on the
/// current one, so a label is not parted from its control. True if they fit.
pub fn wrap_before(ui: &mut Ui, w: f32) -> bool {
    let fits = ui.available_size_before_wrap().x >= w;
    if !fits {
        ui.end_row();
    }
    fits
}

/// A label with its control, or other widgets that belong together, in a wrapped row:
/// they go to the next line as one item. Only when they are wider than a whole line do
/// they wrap one by one. The width is known once they were laid out, so the first frame
/// is laid out twice.
pub fn row_group<R>(ui: &mut Ui, id: Id, add: impl FnOnce(&mut Ui) -> R) -> R {
    let known: Option<egui::Vec2> = ui.ctx().data(|d| d.get_temp(id));
    if let Some(size) = known {
        if size.x > ui.max_rect().width() + 0.5 {
            return add(ui);
        }
        wrap_before(ui, size.x);
    }
    // The height is needed beforehand too: the row centres the group by it.
    let space = vec2(ui.available_size_before_wrap().x, known.map_or(ui.spacing().interact_size.y, |s| s.y));
    let r = crate::reflow::group(ui, id, false, |ui| {
        let r = ui.allocate_ui_with_layout(space, egui::Layout::left_to_right(egui::Align::Center), add);
        let rect = r.response.rect;
        (r, rect)
    });
    let size = r.response.rect.size();
    if known.is_none_or(|k| (k - size).abs().max_elem() > 0.5) {
        ui.ctx().data_mut(|d| d.insert_temp(id, size));
        ui.ctx().request_discard("row group");
    }
    r.inner
}

/// What stands between a text and the one before it on the same line.
#[derive(Clone, Copy)]
pub enum RowSep {
    None,
    Line,
    Dot(Color32),
}

/// Short texts that belong together (a name and its value) in a wrapped row: they are not
/// broken in the middle and go to the next line as one item, without the separator. Only
/// texts longer than a whole line wrap like a paragraph. Returns the area of the texts.
pub fn row_texts(ui: &mut Ui, sep: RowSep, texts: Vec<egui::WidgetText>) -> egui::Rect {
    let gap = ui.spacing().item_spacing.x;
    let texts: Vec<_> = texts
        .into_iter()
        .map(|t| {
            let w = t.clone().into_galley(ui, Some(egui::TextWrapMode::Extend), f32::INFINITY, egui::TextStyle::Body).size().x;
            (t, w)
        })
        .collect();
    let w = texts.iter().map(|(_, w)| w).sum::<f32>() + gap * texts.len().saturating_sub(1) as f32;
    let whole = w <= ui.max_rect().width();
    let sep_w = if matches!(sep, RowSep::None) { 0.0 } else { 6.0 + gap };
    if !whole || wrap_before(ui, sep_w + w) {
        match sep {
            RowSep::None => {}
            RowSep::Line => {
                ui.separator();
            }
            RowSep::Dot(col) => {
                ui.label(egui::RichText::new("·").size(12.5).color(col));
            }
        }
    }
    let id = ui.next_auto_id().with("texts");
    let start = crate::reflow::begin(ui);
    let mut area = egui::Rect::NOTHING;
    for (t, _) in texts {
        let label = egui::Label::new(t);
        area = area.union(ui.add(if whole { label.extend() } else { label }).rect);
    }
    crate::reflow::end(ui, id, start, area);
    area
}

/// The width a [`fluent_dropdown`] asked to be `width` wide takes while `selected` is
/// chosen: long texts make it wider.
pub fn dropdown_width(ui: &Ui, selected: &str, width: f32) -> f32 {
    let text = ui.painter().layout_no_wrap(selected.to_owned(), egui::FontId::proportional(13.5), Color32::WHITE);
    width.max(text.size().x + 40.0)
}

/// A small note at the current place of a row that does not wrap. Not drawn, and false
/// returned, when the row has no room left for it.
pub fn note_if_it_fits(ui: &mut Ui, palette: &FluentPalette, text: &str) -> bool {
    let galley = ui.painter().layout_no_wrap(text.to_owned(), egui::FontId::proportional(12.0), palette.text_secondary);
    let fits = galley.size().x <= ui.available_width();
    if fits {
        ui.label(galley);
    }
    fits
}

/// A note (such as a count) at the right end of a wrapped row; on a line of its own when
/// what is before it leaves no room.
pub fn trailing_note(ui: &mut Ui, palette: &FluentPalette, text: String) -> Response {
    let w = ui.painter().layout_no_wrap(text.clone(), egui::FontId::proportional(12.5), Color32::WHITE).size().x;
    if ui.available_size_before_wrap().x < w {
        ui.end_row();
    }
    let id = ui.next_auto_id().with("note");
    let start = crate::reflow::begin(ui);
    let r = ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
        ui.label(egui::RichText::new(text).size(12.5).color(palette.text_secondary))
    })
    .inner;
    crate::reflow::end(ui, id, start, r.rect);
    r
}

/// A table with resizable columns laid out for width `w`. The table remembers its column
/// widths, which would overflow after the window became narrower: another `w` starts
/// again from the initial widths.
pub fn table_for_width<'a>(ui: &'a mut Ui, id_salt: &str, w: f32) -> egui_extras::TableBuilder<'a> {
    let id = ui.id().with((id_salt, "laid_out_for"));
    let changed = ui.data_mut(|d| {
        let before: Option<f32> = d.get_temp(id);
        d.insert_temp(id, w);
        before.is_some_and(|b| (b - w).abs() > 0.5)
    });
    let table = egui_extras::TableBuilder::new(ui).id_salt(id_salt);
    if changed {
        table.reset();
    }
    table
}

/// Borderless Win11 flat button with customizable font size.
pub fn fluent_flat_text_button_sized(
    ui: &mut Ui,
    palette: &FluentPalette,
    id: Id,
    icon: Option<&str>,
    label: &str,
    font_size: f32,
) -> Response {
    let has_icon = icon.is_some_and(|ic| !ic.is_empty());
    let txt = match icon {
        Some(ic) if !ic.is_empty() => format!("{ic}  {label}"),
        _ => label.to_string(),
    };
    let font_id = egui::FontId::proportional(font_size);
    let galley = ui.painter().layout_no_wrap(txt, font_id, palette.text_primary);
    // Emoji glyphs are drawn wider than their advance, past the left edge of the text;
    // extra room on the left keeps the icon inside the button (and off the field before it).
    let icon_pad = if has_icon { 10.0 } else { 0.0 };
    let w = (galley.size().x + 20.0 + icon_pad).max(54.0);
    let start = crate::reflow::begin(ui);
    let (rect, resp) = ui.allocate_exact_size(vec2(w, 28.0), Sense::click());
    let hover_t = crate::motion::animate_bool_ease_in_out(
        ui.ctx(),
        id.with("h"),
        !hover_blocked_by_popup(ui) && ui.rect_contains_pointer(rect),
    );
    if ui.is_rect_visible(rect) {
        let p = ui.painter();
        let bg = if hover_t > 0.01 {
            crate::theme_win11::rgba(255, 255, 255, (15.0 * hover_t) as u8)
        } else {
            Color32::TRANSPARENT
        };
        if bg != Color32::TRANSPARENT {
            p.rect_filled(rect, CornerRadius::same(5), bg);
        }
        p.galley(
            pos2(rect.center().x - galley.size().x * 0.5 + icon_pad * 0.5, rect.center().y - galley.size().y * 0.5),
            galley,
            palette.text_primary,
        );
    }
    crate::reflow::end(ui, id, start, rect);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Borderless Win11 flat button centered horizontally on the right-side toggle pill axis (`row_right - 50.0`).
/// Must be called inside a `right_to_left` layout.
pub fn fluent_right_flat_button(
    ui: &mut Ui,
    palette: &FluentPalette,
    id: Id,
    label: &str,
) -> Response {
    let font_id = egui::FontId::proportional(13.5);
    let galley = ui.painter().layout_no_wrap(label.to_string(), font_id, palette.text_primary);
    let w = (galley.size().x + 20.0).max(54.0);
    let right_pad = (50.0 - w * 0.5).max(0.0);
    ui.add_space(right_pad);
    fluent_flat_text_button_sized(ui, palette, id, None, label, 13.5)
}

const ONION_LINKS_KEY: &str = "tcp_use_onion_links";

/// Called once per frame with the "open Tor Project links as .onion" setting.
pub fn set_onion_links(ctx: &egui::Context, on: bool) {
    ctx.data_mut(|d| d.insert_temp(Id::new(ONION_LINKS_KEY), on));
}

/// The address a link opens: the official .onion of a Tor Project site when
/// `use_onion` is on and the site has one, else the address itself.
pub fn resolve_link(url: &str, use_onion: bool) -> String {
    tcp_core::metrics::resolve_tor_url(url, use_onion)
}

/// The URL that will actually be opened (the official .onion when enabled and known).
pub fn link_url(ctx: &egui::Context, url: &str) -> String {
    let on = ctx.data(|d| d.get_temp::<bool>(Id::new(ONION_LINKS_KEY))).unwrap_or(false);
    resolve_link(url, on)
}

const LINK_LOG_KEY: &str = "tcp_opened_links";

/// Opens a link. The link is queued as given; the app opens it on its next frame
/// from its own settings (official .onion address, Tor Browser or default browser)
/// and writes the address it opened to the query log.
pub fn open_link(ctx: &egui::Context, url: impl AsRef<str>) {
    let target = url.as_ref().to_string();
    ctx.data_mut(|d| {
        let mut v = d.get_temp::<Vec<String>>(Id::new(LINK_LOG_KEY)).unwrap_or_default();
        v.push(target);
        d.insert_temp(Id::new(LINK_LOG_KEY), v);
    });
    ctx.request_repaint();
}

/// Takes the links opened since the last call.
pub fn take_opened_links(ctx: &egui::Context) -> Vec<String> {
    ctx.data_mut(|d| d.remove_temp::<Vec<String>>(Id::new(LINK_LOG_KEY)).unwrap_or_default())
}

const ROW_TITLE_KEY: &str = "tcp_last_row_title";

/// Two-line rows (title + subtitle) are 48 px high; single-line rows are shorter.
fn row_title_has_subtitle(rect: egui::Rect) -> bool {
    rect.height() >= 44.0
}

/// Remembers where the last setting row's title ends, so [`HelpHint::help`] can put a
/// "?" marker right after it.
/// One setting found by "Find a setting": its label and the page that shows it.
#[derive(Debug, Clone, PartialEq)]
pub struct SettingsSearchEntry {
    pub label: String,
    pub page: crate::views::NavPage,
    pub sub: Option<crate::views::SettingsSub>,
}

const SEARCH_SCOPE_KEY: &str = "tcp_settings_search_scope";
const SEARCH_INDEX_KEY: &str = "tcp_settings_search_index";
const SEARCH_JUMP_KEY: &str = "tcp_settings_search_jump";

/// While building the settings index: the page being rendered (labels drawn in it are
/// recorded); `None` ends it.
pub fn search_scope(ctx: &egui::Context, scope: Option<(crate::views::NavPage, Option<crate::views::SettingsSub>)>) {
    ctx.data_mut(|d| d.insert_temp(Id::new(SEARCH_SCOPE_KEY), scope));
}

pub fn search_index(ctx: &egui::Context) -> Vec<SettingsSearchEntry> {
    ctx.data(|d| d.get_temp(Id::new(SEARCH_INDEX_KEY))).unwrap_or_default()
}

pub fn clear_search_index(ctx: &egui::Context) {
    ctx.data_mut(|d| d.insert_temp(Id::new(SEARCH_INDEX_KEY), Vec::<SettingsSearchEntry>::new()));
}

/// After a search result is chosen: the label to scroll to and highlight on its page.
pub fn set_search_jump(ctx: &egui::Context, label: &str) {
    // The time is read first: egui's context lock is not re-entrant, so reading the
    // input inside `data_mut` waits for itself forever (the window stops responding).
    let now = ctx.input(|i| i.time);
    ctx.data_mut(|d| d.insert_temp(Id::new(SEARCH_JUMP_KEY), Some((label.to_string(), now))));
}

/// A setting label drawn at `rect`: recorded while the index is built; scrolled to and
/// briefly highlighted when it is the chosen search result.
pub fn search_note(ui: &Ui, label: &str, rect: egui::Rect) {
    let label = label.trim().trim_end_matches([':', '：']).trim();
    if label.is_empty() {
        return;
    }
    let ctx = ui.ctx();
    let scope = ctx.data(|d| d.get_temp::<Option<(crate::views::NavPage, Option<crate::views::SettingsSub>)>>(Id::new(SEARCH_SCOPE_KEY)).flatten());
    if let Some((page, sub)) = scope {
        ctx.data_mut(|d| {
            let v = d.get_temp_mut_or_default::<Vec<SettingsSearchEntry>>(Id::new(SEARCH_INDEX_KEY));
            if !v.iter().any(|e| e.label == label && e.page == page && e.sub == sub) {
                v.push(SettingsSearchEntry { label: label.to_string(), page, sub });
            }
        });
        return;
    }
    let Some((target, started)) = ctx.data(|d| d.get_temp::<Option<(String, f64)>>(Id::new(SEARCH_JUMP_KEY)).flatten()) else {
        return;
    };
    if target != label {
        return;
    }
    let now = ctx.input(|i| i.time);
    let age = (now - started) as f32;
    if age < 0.1 {
        ui.scroll_to_rect(rect, Some(egui::Align::Center));
    }
    if age > 2.0 {
        ctx.data_mut(|d| d.insert_temp(Id::new(SEARCH_JUMP_KEY), None::<(String, f64)>));
        return;
    }
    // Highlight fading out smoothly over two seconds.
    let a = (crate::motion::ease_in_out(1.0 - (age / 2.0).clamp(0.0, 1.0)) * 90.0) as u8;
    let col = ui.visuals().selection.bg_fill;
    ui.painter().rect_filled(
        rect.expand2(vec2(10.0, 2.0)),
        CornerRadius::same(4),
        crate::theme_win11::rgba(col.r(), col.g(), col.b(), a),
    );
    ctx.request_repaint();
}

/// Remembers the title of the row just drawn: `row` from the left edge of the title on,
/// and where the title ends.
fn note_row_title(ui: &Ui, row: egui::Rect, title_end: egui::Pos2) {
    let clip = ui.clip_rect();
    ui.ctx()
        .data_mut(|d| d.insert_temp(Id::new(ROW_TITLE_KEY), (row, title_end, clip)));
}

/// Vertical centre of the drawn glyphs of a one-line `text` whose line box is centred
/// on `y`. Chinese glyphs sit higher in the line box than Latin ones, so the "?" mark
/// is placed on the glyphs, not on the box.
pub(crate) fn ink_center_y(ui: &Ui, text: &str, size: f32, y: f32) -> f32 {
    let g = ui.painter().layout_no_wrap(text.to_string(), egui::FontId::proportional(size), Color32::WHITE);
    let b = g.mesh_bounds;
    if b.is_finite() && b.height() > 0.0 {
        y - g.size().y * 0.5 + b.center().y
    } else {
        y
    }
}

const HELP_MARKS_KEY: &str = "tcp_help_marks";

/// Remembers where a "?" mark is drawn this frame.
fn register_help_mark(ctx: &egui::Context, rect: egui::Rect) {
    let pass = ctx.cumulative_pass_nr();
    ctx.data_mut(|d| {
        let e = d.get_temp_mut_or_default::<(u64, Vec<egui::Rect>, Vec<egui::Rect>)>(Id::new(HELP_MARKS_KEY));
        if e.0 != pass {
            e.2 = std::mem::take(&mut e.1);
            e.0 = pass;
        }
        e.1.push(rect);
    });
}

/// A click of `resp` landed on a "?" mark (drawn there last frame): it opens the
/// explanation and must not also switch or open the row.
fn clicked_help_mark(ui: &Ui, resp: &Response) -> bool {
    let Some(p) = resp.interact_pointer_pos() else {
        return false;
    };
    let pass = ui.ctx().cumulative_pass_nr();
    ui.ctx().data(|d| {
        d.get_temp::<(u64, Vec<egui::Rect>, Vec<egui::Rect>)>(Id::new(HELP_MARKS_KEY)).is_some_and(|(at, cur, prev)| {
            // Marks of the previous frame: `prev` once this frame has registered some,
            // `cur` while none yet.
            let list = if at == pass { prev } else { cur };
            list.iter().any(|r| r.contains(p))
        })
    })
}

/// Paints the subtle "?" marker that tells a title has a hover explanation.
pub fn paint_help_mark(painter: &egui::Painter, center: egui::Pos2, hovered: bool) {
    let base = painter.ctx().style().visuals.weak_text_color();
    let col = if hovered { base } else { base.gamma_multiply(0.7) };
    painter.circle_stroke(center, 6.5, Stroke::new(1.0_f32, col));
    painter.text(center, Align2::CENTER_CENTER, "?", egui::FontId::proportional(10.0), col);
}

/// Hover explanation for a setting row: shows the text on hover and adds a subtle "?"
/// after the row title (for rows drawn by the setting-row widgets in this module).
pub trait HelpHint {
    fn help(self, text: impl Into<egui::WidgetText>) -> Response;
    /// `on_hover_text` for a row whose parts have explanations of their own: not shown
    /// while one of those is (egui opens both when the pointer rests on such a part).
    fn outer_tip(self, text: impl Into<egui::WidgetText>) -> Response;
}

impl HelpHint for Response {
    fn help(self, text: impl Into<egui::WidgetText>) -> Response {
        let noted = self
            .ctx
            .data(|d| d.get_temp::<(egui::Rect, egui::Pos2, egui::Rect)>(Id::new(ROW_TITLE_KEY)));
        let text: egui::WidgetText = text.into();
        if let Some((row, end, clip)) = noted {
            if self.rect.intersects(row) {
                let painter = self.ctx.layer_painter(self.layer_id).with_clip_rect(clip);
                let mark = pos2(end.x + 10.0, end.y);
                paint_help_mark(&painter, mark, self.hovered());
                let mark_rect = egui::Rect::from_center_size(mark, vec2(18.0, 18.0));
                register_help_mark(&self.ctx, mark_rect);
                // A click on the "?" mark pins the explanation.
                pinned_hint(&self.ctx, self.id.with("help"), mark_rect, text.text());
            }
        }
        // Over the title and its mark only: the row's switch and buttons have their own
        // explanations, or none.
        if let Some((row, end, _)) = noted.filter(|(row, ..)| self.rect.intersects(*row)) {
            let title = egui::Rect::from_x_y_ranges(row.left()..=end.x + 19.0, row.y_range().expand(4.0));
            if self.ctx.pointer_hover_pos().is_some_and(|p| title.contains(p)) {
                let mut at = self.clone();
                at.rect = egui::Rect::from_x_y_ranges(title.x_range(), self.rect.y_range());
                at.outer_tip(text);
            }
            return self;
        }
        self.outer_tip(text)
    }

    fn outer_tip(self, text: impl Into<egui::WidgetText>) -> Response {
        let own = egui::next_tooltip_id(&self.ctx, self.id);
        if tip_areas(&self.ctx).into_iter().any(|id| id != own) {
            if self.hovered() {
                self.ctx.request_repaint_after(std::time::Duration::from_millis(100));
            }
            return self;
        }
        self.on_hover_text(text)
    }
}

/// The explanations on screen (this frame's, and the last one's).
fn tip_areas(ctx: &egui::Context) -> Vec<Id> {
    ctx.memory(|m| m.areas().visible_layer_ids())
        .into_iter()
        .filter(|l| l.order == egui::Order::Tooltip)
        .map(|l| l.id)
        .collect()
}

/// Win11 Expander row without a toggle: clicking the row shows / hides its sub-card.
/// Collapsed by default; same visuals as [`fluent_setting_expandable_toggle_row`].
pub fn fluent_setting_expander_row(
    ui: &mut Ui,
    palette: &FluentPalette,
    id: Id,
    title: &str,
    subtitle: Option<&str>,
    add_subcard: impl FnOnce(&mut Ui),
) -> Response {
    let exp_id = id.with("expanded");
    let mut expanded = fold_get(ui.ctx(), &fold_key(exp_id), false);
    let row_w = ui.available_width().max(160.0);
    let row_h = if subtitle.is_some() { 48.0 } else { 34.0 };
    let (rect, row_resp) = ui.allocate_exact_size(vec2(row_w, row_h), Sense::click());
    search_note(ui, title, rect);
    if row_resp.clicked() {
        expanded = !expanded;
        fold_set(ui.ctx(), &fold_key(exp_id), expanded);
    }
    let row_pressed = row_resp.is_pointer_button_down_on();
    suppress_press_feedback(ui.ctx(), row_resp.id);
    let row_hover_t = crate::motion::animate_bool_ease_in_out(ui.ctx(), id.with("row_h"), row_resp.hovered());
    let exp_t = crate::motion::spring_bool(ui.ctx(), id.with("exp_anim"), expanded);
    if ui.is_rect_visible(rect) {
        let p = ui.painter();
        let body_t = fold_anim_progress(ui.ctx(), exp_id, expanded);
        let full_rect = egui::Rect::from_min_max(
            pos2(rect.left() - 14.0, rect.top() - 4.0),
            pos2(rect.right() + 14.0, rect.bottom() + 4.0),
        );
        if row_hover_t > 0.01 {
            let hover_bg = if palette.dark {
                crate::theme_win11::rgba(255, 255, 255, (14.0 * row_hover_t) as u8)
            } else {
                crate::theme_win11::rgba(0, 0, 0, (12.0 * row_hover_t) as u8)
            };
            p.rect_filled(full_rect, CornerRadius::ZERO, hover_bg);
        }
        if row_pressed {
            let press_veil = if palette.dark {
                Color32::from_black_alpha(46)
            } else {
                crate::theme_win11::rgba(255, 255, 255, 80)
            };
            p.rect_filled(full_rect, CornerRadius::ZERO, press_veil);
        }
        if body_t > 0.01 {
            let cut_col = if palette.dark {
                Color32::from_rgb(20, 20, 20)
            } else {
                Color32::from_rgb(228, 228, 228)
            }
            .gamma_multiply(body_t.clamp(0.0, 1.0));
            p.line_segment(
                [
                    pos2(full_rect.left(), full_rect.bottom() + 1.0),
                    pos2(full_rect.right(), full_rect.bottom() + 1.0),
                ],
                Stroke::new(2.0_f32, cut_col),
            );
        }
        let (ty, sy) = if subtitle.is_some() {
            (rect.center().y - 8.0, rect.center().y + 10.0)
        } else {
            (rect.center().y, 0.0)
        };
        p.text(pos2(rect.left() + 4.0, ty), Align2::LEFT_CENTER, title, egui::FontId::proportional(13.5), palette.text_primary);
        if let Some(sub) = subtitle {
            let max_w = (rect.width() - 48.0).max(80.0);
            let g = p.layout(sub.to_string(), egui::FontId::proportional(12.0), palette.text_secondary, max_w);
            let first = g.rows.first().map(|r| r.rect.height()).unwrap_or(14.0);
            p.galley(pos2(rect.left() + 4.0, sy - first * 0.5), g, palette.text_secondary);
        }
        crate::motion::paint_morph_chevron(
            p,
            pos2(rect.right() - 14.0, rect.center().y),
            4.0,
            2.0,
            exp_t,
            palette.text_secondary,
        );
    }
    animated_fold_body(ui, exp_id, expanded, |ui| {
        Frame::NONE
            .fill(Color32::TRANSPARENT)
            .inner_margin(Margin { left: 28, right: 4, top: 4, bottom: 8 })
            .show(ui, |ui| {
                ui.set_width((row_w - 32.0).max(120.0));
                add_subcard(ui);
            });
    });
    row_resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

const TOR_VERSION_KEY: &str = "tcp_detected_tor_version";

/// Records the installed tor version (set once per frame by the app) for
/// [`tor_supports`].
pub fn set_detected_tor_version(ctx: &egui::Context, v: Option<tcp_core::models::TorVersion>) {
    ctx.data_mut(|d| d.insert_temp(Id::new(TOR_VERSION_KEY), v));
}

/// Whether the installed tor is at least `min`. Unknown versions count as supported, so
/// options are only hidden when an older tor is actually detected.
pub fn tor_supports(ctx: &egui::Context, min: tcp_core::models::TorVersion) -> bool {
    ctx.data(|d| d.get_temp::<Option<tcp_core::models::TorVersion>>(Id::new(TOR_VERSION_KEY)))
        .flatten()
        .is_none_or(|v| v >= min)
}

const NODE_ADVANCED_KEY: &str = "tcp_node_advanced_mode";

/// Records whether the node-selection advanced mode is on (set once per frame).
pub fn set_node_advanced(ctx: &egui::Context, on: bool) {
    ctx.data_mut(|d| d.insert_temp(Id::new(NODE_ADVANCED_KEY), on));
}

/// Node-selection advanced mode: country filter, recommendation settings and manual
/// list editing are shown.
pub fn node_advanced(ctx: &egui::Context) -> bool {
    ctx.data(|d| d.get_temp::<bool>(Id::new(NODE_ADVANCED_KEY))).unwrap_or(true)
}

/// Opts a custom interactive header region out of the global `paint_press_feedback`
/// inset darkened box when the control draws its own full-bleed or button-scoped press tint.
pub fn suppress_press_feedback(ctx: &egui::Context, id: Id) {
    ctx.data_mut(|d| d.insert_temp(id.with("_no_pf"), true));
}

/// Windows 11 look of a pressed control: between its resting and its hovered
/// brightness (a hovered subtle item loses part of its highlight, a filled button
/// drops just under its resting fill), with the content slightly dimmed.
/// Darkens the control the mouse button is held down on (background and content), so
/// every button, menu item, dropdown, tab and switch shows that it is pressed until
/// the button is released. Called once at the end of each frame.
pub fn paint_press_feedback(ctx: &egui::Context, dark: bool) {
    if !ctx.input(|i| i.pointer.primary_down()) {
        return;
    }
    let under_pointer: Vec<Id> = ctx.interaction_snapshot(|s| s.contains_pointer.iter().copied().collect());
    for id in under_pointer {
        if ctx.data(|d| d.get_temp::<bool>(id.with("_no_pf")).unwrap_or(false)) {
            continue;
        }
        let Some(r) = ctx.read_response(id) else { continue };
        // Things that are clicked, not dragged (text fields, sliders, column
        // separators and plots are left alone).
        if !r.is_pointer_button_down_on() || !r.sense.senses_click() || r.sense.senses_drag() {
            continue;
        }
        // The control's own rectangle (the interaction rectangle is a little larger),
        // kept inside what is visible of it.
        let rect = r.rect.intersect(r.interact_rect);
        // Not modal dialogs or large card-sized areas.
        if rect.height() > 120.0 && rect.width() > 240.0 {
            continue;
        }
        // No rounder than the controls' own corners (5 to 8), so the lit corners of a
        // hovered button do not show around the darkened area.
        let radius = 5.0;
        // Dark theme: a veil of black. Light theme, as in Windows 11: a veil of white, so
        // the hover tint recedes and the text turns lighter.
        let veil = if dark { Color32::from_black_alpha(46) } else { crate::theme_win11::rgba(255, 255, 255, 80) };
        ctx.layer_painter(r.layer_id).rect_filled(rect, radius, veil);
        break;
    }
}

#[cfg(test)]
mod link_tests {
    #[test]
    fn onion_links_setting_rewrites_tor_project_links() {
        let ctx = egui::Context::default();
        let url = "https://metrics.torproject.org/rs.html#search/204.8.96.166";
        assert_eq!(super::link_url(&ctx, url), url);
        super::set_onion_links(&ctx, true);
        assert_eq!(
            super::link_url(&ctx, url),
            "http://hctxrvjzfpvmzh2jllqhgvvkoepxb4kfzdjm6h7egcwlumggtktiftid.onion/rs.html#search/204.8.96.166"
        );
        // Links are queued as given; the app resolves them from its settings.
        let bridges = "https://bridges.torproject.org/bridges?transport=obfs4";
        super::open_link(&ctx, bridges);
        assert_eq!(super::take_opened_links(&ctx), [bridges]);
        assert_eq!(
            super::resolve_link(bridges, true),
            "http://yq5jjvr7drkjrelzhut7kgclfuro65jjlivyzfmxiq2kyv5lickrl4qd.onion/bridges?transport=obfs4"
        );
        assert_eq!(super::resolve_link(bridges, false), bridges);
        assert_eq!(super::resolve_link("https://t.me/GetBridgesBot", true), "https://t.me/GetBridgesBot");
    }
}

#[cfg(test)]
mod popup_tests {
    fn test_palette() -> crate::theme_win11::FluentPalette {
        crate::theme_win11::FluentPalette::from_system(crate::platform::SystemTheme {
            dark_mode: true,
            accent_rgb: [0, 120, 212],
        })
    }

    fn run_frame(
        ctx: &egui::Context,
        time: &mut f64,
        events: Vec<egui::Event>,
        mut draw: impl FnMut(&egui::Context),
    ) {
        *time += 0.05;
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::pos2(0.0, 0.0),
                egui::vec2(800.0, 600.0),
            )),
            time: Some(*time),
            predicted_dt: 0.05,
            events,
            ..Default::default()
        };
        let _ = ctx.run(input, |ctx| {
            draw(ctx);
        });
    }

    fn click_at(
        ctx: &egui::Context,
        time: &mut f64,
        pos: egui::Pos2,
        mut draw: impl FnMut(&egui::Context),
    ) {
        run_frame(
            ctx,
            time,
            vec![egui::Event::PointerMoved(pos)],
            &mut draw,
        );
        run_frame(
            ctx,
            time,
            vec![
                egui::Event::PointerMoved(pos),
                egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed: true,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
            &mut draw,
        );
        run_frame(
            ctx,
            time,
            vec![
                egui::Event::PointerMoved(pos),
                egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed: false,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
            &mut draw,
        );
    }

    #[test]
    fn opening_and_closing_popups_does_not_deadlock() {
        let ctx = egui::Context::default();
        let palette = test_palette();
        let anchor = egui::Rect::from_min_size(egui::pos2(40.0, 40.0), egui::vec2(120.0, 28.0));
        let combo_id = egui::Id::new("test_combo_popup");
        let slide_id = egui::Id::new("test_slide_popup");

        for _ in 0..2 {
            let _ = ctx.run(Default::default(), |ctx| {
                let _ = super::fluent_combobox_popup_area(
                    ctx,
                    &palette,
                    combo_id,
                    anchor,
                    true,
                    140.0,
                    3,
                    0,
                    28.0,
                    320.0,
                    |ui, _| {
                        ui.label("item");
                    },
                );
                let _ = super::fluent_slide_down_popup_area(
                    ctx,
                    &palette,
                    slide_id,
                    anchor,
                    true,
                    160.0,
                    |ui| {
                        ui.label("action");
                    },
                );
                assert!(super::popup_backdrop_active(ctx));
            });
        }

        let _ = ctx.run(Default::default(), |ctx| {
            let _ = super::fluent_combobox_popup_area(
                ctx,
                &palette,
                combo_id,
                anchor,
                false,
                140.0,
                3,
                0,
                28.0,
                320.0,
                |_, _| {},
            );
            let _ = super::fluent_slide_down_popup_area(
                ctx,
                &palette,
                slide_id,
                anchor,
                false,
                160.0,
                |_| {},
            );
        });
    }

    #[test]
    fn combobox_item_click_works_and_blocks_background() {
        let ctx = egui::Context::default();
        let palette = test_palette();
        let dd_id = egui::Id::new("pt_combo_dd");
        let opts = [("A", "Option A"), ("B", "Option B"), ("C", "Option C")];
        let mut current = "A";
        let mut bg_clicked = false;
        let mut bg_hovered = false;
        let mut trigger_rect = egui::Rect::NOTHING;
        let mut time = 0.0_f64;

        let draw_ui = |ctx: &egui::Context, current: &mut &str, bg_clicked: &mut bool, bg_hovered: &mut bool, trigger_rect: &mut egui::Rect| {
            egui::CentralPanel::default().show(ctx, |ui| {
                ui.add_space(12.0);
                super::fluent_dropdown(ui, &palette, dd_id, current, &opts, 140.0);
                *trigger_rect = ui.min_rect();
                ui.add_space(2.0);
                let bg = ui.add_sized(egui::vec2(140.0, 28.0), egui::Button::new("bg"));
                *bg_hovered = bg.hovered();
                if bg.clicked() {
                    *bg_clicked = true;
                }
            });
        };

        // Frame 1: lay out trigger & bg rects
        run_frame(&ctx, &mut time, vec![], |ctx| {
            draw_ui(ctx, &mut current, &mut bg_clicked, &mut bg_hovered, &mut trigger_rect);
        });
        let trigger_pos = egui::pos2(trigger_rect.left() + 40.0, trigger_rect.top() + 12.0 + 14.0);

        // Open ComboBox
        click_at(&ctx, &mut time, trigger_pos, |ctx| {
            draw_ui(ctx, &mut current, &mut bg_clicked, &mut bg_hovered, &mut trigger_rect);
        });
        // Settle animation
        for _ in 0..6 {
            run_frame(&ctx, &mut time, vec![], |ctx| {
                draw_ui(ctx, &mut current, &mut bg_clicked, &mut bg_hovered, &mut trigger_rect);
            });
        }
        assert!(ctx.memory(|m| m.is_popup_open(dd_id.with("popup"))), "popup should be open");

        // Move over Option B (one row below trigger, directly overlapping bg button)
        let option_b_pos = egui::pos2(trigger_pos.x, trigger_pos.y + 28.0);
        run_frame(&ctx, &mut time, vec![egui::Event::PointerMoved(option_b_pos)], |ctx| {
            draw_ui(ctx, &mut current, &mut bg_clicked, &mut bg_hovered, &mut trigger_rect);
        });
        assert!(!bg_hovered, "bg button must NOT be hovered while pointer is over ComboBox");

        click_at(&ctx, &mut time, option_b_pos, |ctx| {
            draw_ui(ctx, &mut current, &mut bg_clicked, &mut bg_hovered, &mut trigger_rect);
        });

        eprintln!("layer_id_at option_b_pos = {:?}", ctx.layer_id_at(option_b_pos));
        assert_eq!(current, "B", "ComboBox Option B should be selected on click");
        assert!(!ctx.memory(|m| m.is_popup_open(dd_id.with("popup"))), "popup should close after click");
        assert!(!bg_clicked, "bg button behind Option B must NOT be clicked");
    }

    #[test]
    fn slide_down_popup_item_and_checkbox_click_work() {
        let ctx = egui::Context::default();
        let palette = test_palette();
        let popup_id = egui::Id::new("pt_slide_popup");
        let menu_item_id = egui::Id::new("pt_slide_item");
        let mut checked = false;
        let mut item_clicked = false;
        let mut bg_clicked = false;
        let mut trigger_rect = egui::Rect::NOTHING;
        let mut cb_rect = egui::Rect::NOTHING;
        let mut item_rect = egui::Rect::NOTHING;
        let mut time = 0.0_f64;

        let draw_ui = |ctx: &egui::Context,
                           checked: &mut bool,
                           item_clicked: &mut bool,
                           bg_clicked: &mut bool,
                           trigger_rect: &mut egui::Rect,
                           cb_rect: &mut egui::Rect,
                           item_rect: &mut egui::Rect| {
            egui::CentralPanel::default().show(ctx, |ui| {
                let trig = ui.add_sized(egui::vec2(120.0, 28.0), egui::Button::new("Menu"));
                *trigger_rect = trig.rect;
                if trig.clicked() {
                    ui.memory_mut(|m| m.toggle_popup(popup_id));
                }
                ui.add_space(6.0);
                let bg = ui.add_sized(egui::vec2(180.0, 90.0), egui::Button::new("bg"));
                if bg.clicked() {
                    *bg_clicked = true;
                }
                super::fluent_popup_below(ui, &palette, popup_id, &trig, 180.0, |ui| {
                    let cb = super::fluent_checkbox(ui, &palette, checked, "Toggle option");
                    *cb_rect = cb.rect;
                    let mut job = egui::text::LayoutJob::default();
                    job.append(
                        "Run action",
                        0.0,
                        egui::TextFormat {
                            font_id: egui::FontId::proportional(13.5),
                            color: palette.text_primary,
                            ..Default::default()
                        },
                    );
                    let mi = super::fluent_menu_item(ui, &palette, menu_item_id, job);
                    *item_rect = mi.rect;
                    if mi.clicked() {
                        *item_clicked = true;
                        ui.memory_mut(|m| m.close_popup());
                    }
                });
            });
        };

        run_frame(&ctx, &mut time, vec![], |ctx| {
            draw_ui(ctx, &mut checked, &mut item_clicked, &mut bg_clicked, &mut trigger_rect, &mut cb_rect, &mut item_rect);
        });
        click_at(&ctx, &mut time, trigger_rect.center(), |ctx| {
            draw_ui(ctx, &mut checked, &mut item_clicked, &mut bg_clicked, &mut trigger_rect, &mut cb_rect, &mut item_rect);
        });
        for _ in 0..8 {
            run_frame(&ctx, &mut time, vec![], |ctx| {
                draw_ui(ctx, &mut checked, &mut item_clicked, &mut bg_clicked, &mut trigger_rect, &mut cb_rect, &mut item_rect);
            });
        }
        assert!(ctx.memory(|m| m.is_popup_open(popup_id)), "slide popup should be open");

        click_at(&ctx, &mut time, cb_rect.center(), |ctx| {
            draw_ui(ctx, &mut checked, &mut item_clicked, &mut bg_clicked, &mut trigger_rect, &mut cb_rect, &mut item_rect);
        });
        assert!(checked, "checkbox inside slide-down popup should toggle");
        assert!(!bg_clicked, "bg must NOT be clicked when clicking checkbox");

        click_at(&ctx, &mut time, item_rect.center(), |ctx| {
            draw_ui(ctx, &mut checked, &mut item_clicked, &mut bg_clicked, &mut trigger_rect, &mut cb_rect, &mut item_rect);
        });
        assert!(item_clicked, "menu item inside slide-down popup should be clickable");
        assert!(!bg_clicked, "bg must NOT be clicked when clicking menu item");
    }

    #[test]
    fn clicking_outside_popup_closes_without_triggering_background() {
        let ctx = egui::Context::default();
        let palette = test_palette();
        let dd_id = egui::Id::new("pt_outside_dd");
        let opts = [("A", "Option A"), ("B", "Option B")];
        let mut current = "A";
        let mut outside_clicked = false;
        let mut outside_hovered = false;
        let mut trigger_rect = egui::Rect::NOTHING;
        let mut outside_rect = egui::Rect::NOTHING;
        let mut time = 0.0_f64;

        let draw_combo = |ctx: &egui::Context, current: &mut &str, outside_clicked: &mut bool, outside_hovered: &mut bool, trigger_rect: &mut egui::Rect, outside_rect: &mut egui::Rect| {
            egui::CentralPanel::default().show(ctx, |ui| {
                super::fluent_dropdown(ui, &palette, dd_id, current, &opts, 140.0);
                *trigger_rect = ui.min_rect();
                ui.add_space(160.0);
                let out_btn = ui.add_sized(egui::vec2(140.0, 28.0), egui::Button::new("outside"));
                *outside_rect = out_btn.rect;
                *outside_hovered = out_btn.hovered();
                if out_btn.clicked() {
                    *outside_clicked = true;
                }
            });
        };

        run_frame(&ctx, &mut time, vec![], |ctx| {
            draw_combo(ctx, &mut current, &mut outside_clicked, &mut outside_hovered, &mut trigger_rect, &mut outside_rect);
        });
        let trig_pos = egui::pos2(trigger_rect.left() + 40.0, trigger_rect.top() + 14.0);
        click_at(&ctx, &mut time, trig_pos, |ctx| {
            draw_combo(ctx, &mut current, &mut outside_clicked, &mut outside_hovered, &mut trigger_rect, &mut outside_rect);
        });
        for _ in 0..6 {
            run_frame(&ctx, &mut time, vec![], |ctx| {
                draw_combo(ctx, &mut current, &mut outside_clicked, &mut outside_hovered, &mut trigger_rect, &mut outside_rect);
            });
        }
        assert!(ctx.memory(|m| m.is_popup_open(dd_id.with("popup"))));

        run_frame(&ctx, &mut time, vec![egui::Event::PointerMoved(outside_rect.center())], |ctx| {
            draw_combo(ctx, &mut current, &mut outside_clicked, &mut outside_hovered, &mut trigger_rect, &mut outside_rect);
        });
        assert!(!outside_hovered, "outside button must NOT hover while popup is open");

        click_at(&ctx, &mut time, outside_rect.center(), |ctx| {
            draw_combo(ctx, &mut current, &mut outside_clicked, &mut outside_hovered, &mut trigger_rect, &mut outside_rect);
        });
        assert!(!ctx.memory(|m| m.is_popup_open(dd_id.with("popup"))), "popup should close when clicking outside");
        assert!(!outside_clicked, "outside button must NOT trigger when dismissing popup");
    }

    /// eframe persists `Memory` (incl. the layer order). A popup layer that is already in the
    /// saved order must still end up above its (newer) backdrop layer.
    #[test]
    fn persisted_layer_order_keeps_popup_above_backdrop() {
        let ctx = egui::Context::default();
        let palette = test_palette();
        let dd_id = egui::Id::new("pt_persist_dd");
        let opts = [("A", "Option A"), ("B", "Option B"), ("C", "Option C")];
        let mut current = "A";
        let mut trigger_rect = egui::Rect::NOTHING;
        let mut time = 0.0_f64;

        // Simulate a restored session: the popup layer is already known (and sorted) before
        // its backdrop layer ever existed.
        run_frame(&ctx, &mut time, vec![], |ctx| {
            ctx.move_to_top(egui::LayerId::new(egui::Order::Foreground, dd_id.with("popup")));
        });

        let draw_ui = |ctx: &egui::Context, current: &mut &str, trigger_rect: &mut egui::Rect| {
            egui::CentralPanel::default().show(ctx, |ui| {
                let r = ui.allocate_ui(egui::vec2(140.0, 28.0), |ui| {
                    super::fluent_dropdown(ui, &palette, dd_id, current, &opts, 140.0);
                });
                *trigger_rect = r.response.rect;
            });
        };
        run_frame(&ctx, &mut time, vec![], |ctx| draw_ui(ctx, &mut current, &mut trigger_rect));
        let trig_pos = egui::pos2(trigger_rect.left() + 40.0, trigger_rect.top() + 14.0);
        click_at(&ctx, &mut time, trig_pos, |ctx| draw_ui(ctx, &mut current, &mut trigger_rect));
        for _ in 0..6 {
            run_frame(&ctx, &mut time, vec![], |ctx| draw_ui(ctx, &mut current, &mut trigger_rect));
        }
        assert!(ctx.memory(|m| m.is_popup_open(dd_id.with("popup"))));
        let opt_b = egui::pos2(trig_pos.x, trig_pos.y + 28.0);
        click_at(&ctx, &mut time, opt_b, |ctx| draw_ui(ctx, &mut current, &mut trigger_rect));
        assert_eq!(current, "B", "popup item must be clickable with a restored layer order");
    }

    #[test]
    fn a_trailing_note_never_covers_what_is_before_it() {
        let ctx = egui::Context::default();
        let palette = test_palette();
        let mut time = 0.0_f64;
        for before_w in [100.0, 330.0, 380.0, 395.0] {
            let (mut before, mut note) = (egui::Rect::NOTHING, egui::Rect::NOTHING);
            run_frame(&ctx, &mut time, vec![], |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    ui.allocate_ui(egui::vec2(400.0, 100.0), |ui| {
                        ui.horizontal_wrapped(|ui| {
                            before = ui.allocate_exact_size(egui::vec2(before_w, 28.0), egui::Sense::hover()).0;
                            note = super::trailing_note(ui, &palette, "Available: 12".into()).rect;
                        });
                    });
                });
            });
            assert!(!before.intersects(note), "{before_w}: {before:?} {note:?}");
        }
    }

    #[test]
    fn the_width_of_a_dropdown_is_known_before_it_is_drawn() {
        let palette = test_palette();
        for text in ["On", "Incremental update every 12 hours"] {
            let (mut told, mut drawn) = (0.0, 0.0);
            in_wrapped_row(0.0, |ui| {
                told = super::dropdown_width(ui, text, 170.0);
                let left = ui.cursor().left();
                super::fluent_dropdown(ui, &palette, egui::Id::new("dd"), &mut 1, &[(1, text)], 170.0);
                drawn = ui.min_rect().right() - left;
            });
            assert!((told - drawn).abs() < 0.5, "{text}: {told} {drawn}");
        }
    }

    #[test]
    fn a_note_is_left_out_when_it_would_cover_the_text_before_it() {
        let palette = test_palette();
        for (before_w, fits) in [(100.0, true), (330.0, false)] {
            let ctx = egui::Context::default();
            let mut time = 0.0_f64;
            let mut shown = !fits;
            run_frame(&ctx, &mut time, vec![], |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    ui.allocate_ui_with_layout(egui::vec2(400.0, 28.0), egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        ui.allocate_exact_size(egui::vec2(before_w, 28.0), egui::Sense::hover());
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            shown = super::note_if_it_fits(ui, &palette, "Lists: entry 0 | exit 0");
                        });
                    });
                });
            });
            assert_eq!(shown, fits, "{before_w}");
        }
    }

    #[test]
    fn a_label_stays_on_the_line_of_its_control() {
        let ctx = egui::Context::default();
        let mut time = 0.0_f64;
        for (before_w, same_line) in [(100.0, true), (240.0, true), (290.0, false), (340.0, false), (395.0, false)] {
            let (mut before, mut label, mut control) = (egui::Rect::NOTHING, egui::Rect::NOTHING, egui::Rect::NOTHING);
            run_frame(&ctx, &mut time, vec![], |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    ui.allocate_ui(egui::vec2(400.0, 100.0), |ui| {
                        ui.horizontal_wrapped(|ui| {
                            before = ui.allocate_exact_size(egui::vec2(before_w, 28.0), egui::Sense::hover()).0;
                            super::wrap_before(ui, 40.0 + ui.spacing().item_spacing.x + 100.0);
                            let mut item = |w| ui.allocate_exact_size(egui::vec2(w, 28.0), egui::Sense::hover()).0;
                            label = item(40.0);
                            control = item(100.0);
                        });
                    });
                });
            });
            assert_eq!(label.top(), control.top(), "{before_w}");
            assert_eq!(label.top() == before.top(), same_line, "{before_w}");
        }
    }

    /// Lays out `add` in a wrapped row 400 wide, after an item `before_w` wide.
    fn in_wrapped_row(before_w: f32, mut add: impl FnMut(&mut egui::Ui)) -> egui::Rect {
        let ctx = egui::Context::default();
        let mut time = 0.0_f64;
        let mut row = egui::Rect::NOTHING;
        for _ in 0..2 {
            run_frame(&ctx, &mut time, vec![], |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    ui.allocate_ui(egui::vec2(400.0, 100.0), |ui| {
                        let r = ui.horizontal_wrapped(|ui| {
                            ui.allocate_exact_size(egui::vec2(before_w, 28.0), egui::Sense::hover());
                            add(ui);
                        });
                        row = r.response.rect;
                    });
                });
            });
        }
        row
    }

    #[test]
    fn a_group_goes_to_the_next_line_as_one_item() {
        for (before_w, same_line) in [(100.0, true), (240.0, true), (290.0, false), (340.0, false), (395.0, false)] {
            let (mut label, mut control) = (egui::Rect::NOTHING, egui::Rect::NOTHING);
            let row = in_wrapped_row(before_w, |ui| {
                super::row_group(ui, egui::Id::new("grp"), |ui| {
                    label = ui.allocate_exact_size(egui::vec2(40.0, 28.0), egui::Sense::hover()).0;
                    control = ui.allocate_exact_size(egui::vec2(100.0, 28.0), egui::Sense::hover()).0;
                });
            });
            assert_eq!(label.top(), control.top(), "{before_w}");
            assert_eq!(label.top() == row.top(), same_line, "{before_w}");
            assert!(row.width() <= 400.5, "{before_w}: {row:?}");
        }
    }

    #[test]
    fn a_group_wider_than_a_line_still_wraps() {
        let (mut first, mut last) = (egui::Rect::NOTHING, egui::Rect::NOTHING);
        let row = in_wrapped_row(10.0, |ui| {
            super::row_group(ui, egui::Id::new("grp"), |ui| {
                first = ui.allocate_exact_size(egui::vec2(250.0, 28.0), egui::Sense::hover()).0;
                last = ui.allocate_exact_size(egui::vec2(250.0, 28.0), egui::Sense::hover()).0;
            });
        });
        assert!(last.top() > first.top() && row.width() <= 400.5, "{first:?} {last:?} {row:?}");
    }

    #[test]
    fn texts_of_a_wrapped_row_are_not_broken_in_the_middle() {
        for before_w in [100.0, 250.0, 300.0, 340.0, 380.0] {
            let mut texts = egui::Rect::NOTHING;
            let row = in_wrapped_row(before_w, |ui| {
                texts = super::row_texts(ui, super::RowSep::Line, vec!["Circuits:".into(), "three of three".into()]);
            });
            assert!(texts.height() < 20.0, "{before_w}: {texts:?}");
            let below = texts.top() > row.top() + 20.0;
            assert_eq!(below, before_w >= 250.0, "{before_w}: {texts:?}");
        }
        // A paragraph uses the whole width and still wraps.
        let long = "word ".repeat(60);
        let row = in_wrapped_row(10.0, |ui| {
            super::row_texts(ui, super::RowSep::None, vec![long.as_str().into()]);
        });
        assert!(row.width() <= 400.5 && row.height() > 40.0, "{row:?}");
    }

    #[test]
    fn a_table_gives_up_its_old_column_widths_when_it_gets_narrower() {
        let ctx = egui::Context::default();
        let mut time = 0.0_f64;
        let mut used = 0.0;
        for w in [700.0, 700.0, 300.0, 300.0] {
            run_frame(&ctx, &mut time, vec![], |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    ui.allocate_ui(egui::vec2(w, 200.0), |ui| {
                        let col = egui_extras::Column::initial(w * 0.5 - 20.0).at_least(40.0).clip(true);
                        let table = super::table_for_width(ui, "narrowing", w).resizable(true).columns(col, 2);
                        table.header(20.0, |mut h| {
                            used = 0.0;
                            for _ in 0..2 {
                                h.col(|ui| used += ui.max_rect().width());
                            }
                        })
                        .body(|_| {});
                    });
                });
            });
            assert!(used <= w && used > w * 0.7, "{used} in {w}");
        }
    }

    /// A side flyout registered on the same backdrop (like the exit-country "more" flyout)
    /// stays clickable, even when its layer was known before the backdrop existed.
    #[test]
    fn sublayer_flyout_is_clickable_above_backdrop() {
        let ctx = egui::Context::default();
        let palette = test_palette();
        let popup_id = egui::Id::new("pt_flyout_popup");
        let fly_id = popup_id.with("more_flyout");
        let anchor = egui::Rect::from_min_size(egui::pos2(40.0, 40.0), egui::vec2(120.0, 28.0));
        let mut fly_clicked = false;
        let mut bg_clicked = false;
        let fly_rect = std::cell::Cell::new(egui::Rect::NOTHING);
        let mut time = 0.0_f64;
        run_frame(&ctx, &mut time, vec![], |ctx| {
            ctx.move_to_top(egui::LayerId::new(egui::Order::Foreground, fly_id));
        });
        let mut draw = |ctx: &egui::Context| {
            egui::CentralPanel::default().show(ctx, |ui| {
                ui.add_space(300.0);
                if ui.add_sized(egui::vec2(200.0, 40.0), egui::Button::new("bg")).clicked() {
                    bg_clicked = true;
                }
            });
            let _ = super::fluent_slide_down_popup_area(ctx, &palette, popup_id, anchor, true, 160.0, |ui| {
                ui.label("main");
            });
            let fly = egui::Area::new(fly_id)
                .order(egui::Order::Foreground)
                .fixed_pos(egui::pos2(260.0, 300.0))
                .show(ctx, |ui| ui.add_sized(egui::vec2(120.0, 28.0), egui::Button::new("fly")));
            super::register_popup_sublayer(ctx, popup_id, fly.response.layer_id);
            fly_rect.set(fly.inner.rect);
            if fly.inner.clicked() {
                fly_clicked = true;
            }
        };
        for _ in 0..8 {
            run_frame(&ctx, &mut time, vec![], &mut draw);
        }
        let target = fly_rect.get().center();
        click_at(&ctx, &mut time, target, &mut draw);
        assert!(fly_clicked, "flyout item above the backdrop must be clickable");
        assert!(!bg_clicked);
    }

    #[test]
    fn reopening_popup_still_allows_clicking_items() {
        let ctx = egui::Context::default();
        let palette = test_palette();
        let dd_id = egui::Id::new("pt_reopen_dd");
        let opts = [("A", "Option A"), ("B", "Option B"), ("C", "Option C")];
        let mut current = "A";
        let mut outside_rect = egui::Rect::NOTHING;
        let mut trigger_rect = egui::Rect::NOTHING;
        let mut time = 0.0_f64;

        let draw_ui = |ctx: &egui::Context, current: &mut &str, trigger_rect: &mut egui::Rect, outside_rect: &mut egui::Rect| {
            egui::CentralPanel::default().show(ctx, |ui| {
                super::fluent_dropdown(ui, &palette, dd_id, current, &opts, 140.0);
                *trigger_rect = ui.min_rect();
                ui.add_space(180.0);
                *outside_rect = ui.add_sized(egui::vec2(140.0, 28.0), egui::Button::new("outside")).rect;
            });
        };

        run_frame(&ctx, &mut time, vec![], |ctx| {
            draw_ui(ctx, &mut current, &mut trigger_rect, &mut outside_rect);
        });
        let trig_pos = egui::pos2(trigger_rect.left() + 40.0, trigger_rect.top() + 14.0);

        // Open -> close via outside -> reopen -> click Option C
        click_at(&ctx, &mut time, trig_pos, |ctx| {
            draw_ui(ctx, &mut current, &mut trigger_rect, &mut outside_rect);
        });
        for _ in 0..6 {
            run_frame(&ctx, &mut time, vec![], |ctx| {
                draw_ui(ctx, &mut current, &mut trigger_rect, &mut outside_rect);
            });
        }
        click_at(&ctx, &mut time, outside_rect.center(), |ctx| {
            draw_ui(ctx, &mut current, &mut trigger_rect, &mut outside_rect);
        });
        assert!(!ctx.memory(|m| m.is_popup_open(dd_id.with("popup"))));

        click_at(&ctx, &mut time, trig_pos, |ctx| {
            draw_ui(ctx, &mut current, &mut trigger_rect, &mut outside_rect);
        });
        for _ in 0..6 {
            run_frame(&ctx, &mut time, vec![], |ctx| {
                draw_ui(ctx, &mut current, &mut trigger_rect, &mut outside_rect);
            });
        }
        assert!(ctx.memory(|m| m.is_popup_open(dd_id.with("popup"))));

        let opt_c_pos = egui::pos2(trig_pos.x, trig_pos.y + 56.0);
        click_at(&ctx, &mut time, opt_c_pos, |ctx| {
            draw_ui(ctx, &mut current, &mut trigger_rect, &mut outside_rect);
        });
        assert_eq!(current, "C", "Option C should be clickable after reopening popup");
    }

    #[test]
    fn open_dialog_does_not_retrigger_opening_animation_after_idle_gap() {
        let ctx = egui::Context::default();
        let palette = test_palette();
        let dlg_id = egui::Id::new("idle_dialog_test");
        let meta_id = dlg_id.with("dlg_anim_meta");
        let mut time = 0.0_f64;

        // Open dialog for a few frames until opening fade settles.
        for _ in 0..16 {
            run_frame(&ctx, &mut time, vec![], |ctx| {
                super::fluent_content_dialog(
                    ctx,
                    &palette,
                    dlg_id,
                    "Diag",
                    400.0,
                    |ui| {
                        ui.label("body");
                    },
                    |ui| {
                        ui.label("footer");
                    },
                );
            });
        }
        let first_opened_at = ctx
            .data(|d| d.get_temp::<super::DialogAnimMeta>(meta_id))
            .expect("dialog meta recorded")
            .opened_at;

        // Simulate a 1.0s idle gap before the next repaint pass while the dialog stays open.
        time += 1.0;
        run_frame(&ctx, &mut time, vec![], |ctx| {
            super::fluent_content_dialog(
                ctx,
                &palette,
                dlg_id,
                "Diag",
                400.0,
                |ui| {
                    ui.label("body");
                },
                |ui| {
                    ui.label("footer");
                },
            );
        });
        let after_idle_opened_at = ctx
            .data(|d| d.get_temp::<super::DialogAnimMeta>(meta_id))
            .expect("dialog meta preserved")
            .opened_at;
        assert!(
            (after_idle_opened_at - first_opened_at).abs() < 1e-6,
            "idle wake must not reset opened_at ({first_opened_at} -> {after_idle_opened_at})"
        );

        // Close dialog for 4 passes, then reopen: opening animation must replay cleanly.
        for _ in 0..4 {
            run_frame(&ctx, &mut time, vec![], |_| {});
        }
        run_frame(&ctx, &mut time, vec![], |ctx| {
            super::fluent_content_dialog(
                ctx,
                &palette,
                dlg_id,
                "Diag",
                400.0,
                |ui| {
                    ui.label("body");
                },
                |ui| {
                    ui.label("footer");
                },
            );
        });
        let reopened_at = ctx
            .data(|d| d.get_temp::<super::DialogAnimMeta>(meta_id))
            .expect("dialog meta after reopen")
            .opened_at;
        assert!(
            reopened_at > first_opened_at + 0.5,
            "closing and reopening must reset opened_at ({first_opened_at} -> {reopened_at})"
        );
    }

    #[test]
    fn animated_fold_body_expands_and_collapses_smoothly() {
        let ctx = egui::Context::default();
        let fold_id = egui::Id::new("fold_anim_test_card");
        let mut open = false;
        let mut time = 0.0_f64;

        let draw = |ctx: &egui::Context, open: bool, ran: &mut bool, slot_h: &mut f32| {
            *ran = false;
            egui::CentralPanel::default().show(ctx, |ui| {
                let top = ui.cursor().top();
                super::animated_fold_body(ui, fold_id, open, |ui| {
                    *ran = true;
                    ui.allocate_exact_size(egui::vec2(240.0, 120.0), egui::Sense::hover());
                });
                *slot_h = ui.cursor().top() - top;
            });
        };

        let mut ran = false;
        let mut slot_h = 0.0_f32;
        run_frame(&ctx, &mut time, vec![], |ctx| draw(ctx, open, &mut ran, &mut slot_h));
        assert!(!ran, "closed fold must skip rendering body");
        assert!(slot_h.abs() < 1e-3);

        // Open and advance halfway through FOLD_ANIM_SECS (~0.10s with 0.05s test frames).
        open = true;
        run_frame(&ctx, &mut time, vec![], |ctx| draw(ctx, open, &mut ran, &mut slot_h));
        assert!(ran, "opening frame must measure body");
        let mut mid_h = 0.0_f32;
        for _ in 0..2 {
            run_frame(&ctx, &mut time, vec![], |ctx| draw(ctx, open, &mut ran, &mut mid_h));
        }
        assert!(
            mid_h > 10.0 && mid_h < 115.0,
            "expected partial height mid-expand, got {mid_h}"
        );

        // Settle open after full duration.
        time += f64::from(super::FOLD_ANIM_SECS) + 0.05;
        run_frame(&ctx, &mut time, vec![], |ctx| draw(ctx, open, &mut ran, &mut slot_h));
        assert!((slot_h - 120.0).abs() <= 5.0, "settled open height={slot_h}");

        // Collapse and check smooth mid-shrink, then full close.
        open = false;
        run_frame(&ctx, &mut time, vec![], |ctx| draw(ctx, open, &mut ran, &mut slot_h));
        let mut collapse_mid_h = 0.0_f32;
        for _ in 0..2 {
            run_frame(&ctx, &mut time, vec![], |ctx| draw(ctx, open, &mut ran, &mut collapse_mid_h));
        }
        assert!(
            collapse_mid_h > 5.0 && collapse_mid_h < 115.0,
            "expected partial height mid-collapse, got {collapse_mid_h}"
        );

        time += f64::from(super::FOLD_ANIM_SECS) + 0.05;
        run_frame(&ctx, &mut time, vec![], |ctx| draw(ctx, open, &mut ran, &mut slot_h));
        assert!(!ran, "settled collapsed fold must stop rendering body");
        assert!(slot_h.abs() < 1e-3, "settled collapsed height={slot_h}");
    }

    #[test]
    fn open_dialog_suppresses_press_feedback_on_mouse_down() {
        let ctx = egui::Context::default();
        let palette = test_palette();
        let dlg_id = egui::Id::new("pf_suppress_dialog_test");
        let mut time = 0.0_f64;

        let mut win_rect = egui::Rect::NOTHING;
        run_frame(&ctx, &mut time, vec![], |ctx| {
            super::fluent_content_dialog(
                ctx,
                &palette,
                dlg_id,
                "Diag",
                480.0,
                |ui| {
                    ui.allocate_exact_size(egui::vec2(420.0, 220.0), egui::Sense::hover());
                    win_rect = ui.min_rect();
                },
                |ui| {
                    ui.label("footer");
                },
            );
        });
        assert!(
            ctx.data(|d| d.get_temp::<bool>(dlg_id.with("_no_pf")).unwrap_or(false)),
            "modal dialog must suppress global press darkening"
        );
        assert!(
            ctx.data(|d| {
                d.get_temp::<bool>(dlg_id.with("backdrop").with("_no_pf"))
                    .unwrap_or(false)
            }),
            "modal backdrop must suppress global press darkening"
        );
        // Simulate holding primary mouse button down over the dialog body: paint_press_feedback
        // must not darken any large window or backdrop layer.
        let center = win_rect.center();
        let output = ctx.run(
            egui::RawInput {
                time: Some(time),
                predicted_dt: 0.05,
                events: vec![
                    egui::Event::PointerMoved(center),
                    egui::Event::PointerButton {
                        pos: center,
                        button: egui::PointerButton::Primary,
                        pressed: true,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
                ..Default::default()
            },
            |ctx| {
                super::fluent_content_dialog(
                    ctx,
                    &palette,
                    dlg_id,
                    "Diag",
                    480.0,
                    |ui| {
                        ui.allocate_exact_size(egui::vec2(420.0, 220.0), egui::Sense::hover());
                    },
                    |ui| {
                        ui.label("footer");
                    },
                );
                super::paint_press_feedback(ctx, true);
            },
        );
        // No full-dialog black press veil should have been painted over the foreground window.
        let veil = egui::Color32::from_black_alpha(46);
        let has_large_veil = output.shapes.iter().any(|cs| {
            matches!(
                &cs.shape,
                egui::Shape::Rect(rs)
                    if rs.fill == veil && rs.rect.width() > 240.0 && rs.rect.height() > 120.0
            )
        });
        assert!(!has_large_veil, "dialog surface must never receive press darkening veil");
    }

    #[test]
    fn clicking_trigger_while_popup_open_collapses_it() {
        let ctx = egui::Context::default();
        let palette = test_palette();
        let pop_id = egui::Id::new("reclick_below_popup");
        let slide_id = egui::Id::new("reclick_slide_popup");
        let slide_open_id = egui::Id::new("reclick_slide_open");
        let mut trigger_a = egui::Rect::NOTHING;
        let mut trigger_b = egui::Rect::NOTHING;
        let mut time = 0.0_f64;

        let draw = |ctx: &egui::Context, ta: &mut egui::Rect, tb: &mut egui::Rect| {
            egui::CentralPanel::default().show(ctx, |ui| {
                let ra = ui.add_sized(egui::vec2(100.0, 28.0), egui::Button::new("Filter"));
                *ta = ra.rect;
                if ra.clicked() {
                    ui.memory_mut(|m| m.toggle_popup(pop_id));
                }
                super::fluent_popup_below(ui, &palette, pop_id, &ra, 160.0, |ui| {
                    ui.label("Option 1");
                });

                ui.add_space(16.0);

                let mut is_open = ui.ctx().data(|d| d.get_temp::<bool>(slide_open_id).unwrap_or(false));
                let rb = ui.add_sized(egui::vec2(100.0, 28.0), egui::Button::new("Auto"));
                *tb = rb.rect;
                if rb.clicked() {
                    is_open = !is_open;
                    ui.ctx().data_mut(|d| d.insert_temp(slide_open_id, is_open));
                }
                let pop = super::fluent_slide_down_popup_area(
                    ui.ctx(),
                    &palette,
                    slide_id,
                    rb.rect,
                    is_open,
                    160.0,
                    |ui| {
                        ui.label("Auto item");
                    },
                );
                if is_open && !rb.clicked() && pop.as_ref().is_some_and(|p| p.clicked_elsewhere) {
                    ui.ctx().data_mut(|d| d.insert_temp(slide_open_id, false));
                }
            });
        };

        run_frame(&ctx, &mut time, vec![], |ctx| draw(ctx, &mut trigger_a, &mut trigger_b));

        // 1. Open fluent_popup_below via trigger A, settle, then click trigger A again to collapse.
        click_at(&ctx, &mut time, trigger_a.center(), |ctx| {
            draw(ctx, &mut trigger_a, &mut trigger_b);
        });
        for _ in 0..4 {
            run_frame(&ctx, &mut time, vec![], |ctx| draw(ctx, &mut trigger_a, &mut trigger_b));
        }
        assert!(ctx.memory(|m| m.is_popup_open(pop_id)));

        click_at(&ctx, &mut time, trigger_a.center(), |ctx| {
            draw(ctx, &mut trigger_a, &mut trigger_b);
        });
        run_frame(&ctx, &mut time, vec![], |ctx| draw(ctx, &mut trigger_a, &mut trigger_b));
        assert!(
            !ctx.memory(|m| m.is_popup_open(pop_id)),
            "clicking trigger while fluent_popup_below is open must close it"
        );

        // 2. Open fluent_slide_down_popup_area via trigger B, settle, then click trigger B again to collapse.
        click_at(&ctx, &mut time, trigger_b.center(), |ctx| {
            draw(ctx, &mut trigger_a, &mut trigger_b);
        });
        for _ in 0..4 {
            run_frame(&ctx, &mut time, vec![], |ctx| draw(ctx, &mut trigger_a, &mut trigger_b));
        }
        assert!(ctx.data(|d| d.get_temp::<bool>(slide_open_id).unwrap_or(false)));

        click_at(&ctx, &mut time, trigger_b.center(), |ctx| {
            draw(ctx, &mut trigger_a, &mut trigger_b);
        });
        run_frame(&ctx, &mut time, vec![], |ctx| draw(ctx, &mut trigger_a, &mut trigger_b));
        assert!(
            !ctx.data(|d| d.get_temp::<bool>(slide_open_id).unwrap_or(false)),
            "clicking trigger while fluent_slide_down_popup_area is open must close it"
        );
    }
}

/// Grain texture of the acrylic bubbles (fine random specks, repeated).
fn acrylic_grain_texture(ctx: &egui::Context) -> egui::TextureHandle {
    let dark = ctx.style().visuals.dark_mode;
    let id = Id::new(("acrylic_grain_tex", dark));
    if let Some(t) = ctx.data(|d| d.get_temp::<egui::TextureHandle>(id)) {
        return t;
    }
    const N: usize = 128;
    let mut seed: u32 = 0x9E37_79B9;
    let pixels: Vec<Color32> = (0..N * N)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            // Light specks on the dark theme, dark ones on the light theme.
            let a = (seed % 13) as u8;
            if dark {
                Color32::from_rgba_premultiplied(a, a, a, a)
            } else {
                Color32::from_rgba_premultiplied(0, 0, 0, a)
            }
        })
        .collect();
    let img = egui::ColorImage { size: [N, N], pixels };
    let t = ctx.load_texture("acrylic_grain", img, egui::TextureOptions::NEAREST_REPEAT);
    ctx.data_mut(|d| d.insert_temp(id, t.clone()));
    t
}

/// The grain over `rect` (rounded like the bubbles), one texel per screen pixel.
fn acrylic_grain_shape(ctx: &egui::Context, rect: egui::Rect) -> egui::Shape {
    let tex = acrylic_grain_texture(ctx);
    let ppp = ctx.pixels_per_point();
    let uv = egui::Rect::from_min_size(egui::Pos2::ZERO, rect.size() * ppp / 128.0);
    let radius = ctx.style().visuals.menu_corner_radius;
    egui::Shape::Rect(egui::epaint::RectShape::filled(rect.shrink(1.0), radius, Color32::WHITE).with_texture(tex.id(), uv))
}

/// Adds the acrylic grain under every tooltip (egui draws those itself, so the grain
/// goes on a layer just below them). Called once at the end of each frame.
pub fn paint_acrylic_grain(ctx: &egui::Context) {
    let rects: Vec<egui::Rect> = ctx.memory(|m| {
        m.areas()
            .visible_layer_ids()
            .into_iter()
            .filter(|l| l.order == egui::Order::Tooltip)
            .filter_map(|l| m.area_rect(l.id))
            .collect()
    });
    if rects.is_empty() {
        return;
    }
    let layer = egui::LayerId::new(egui::Order::Foreground, Id::new("acrylic_grain_layer"));
    ctx.move_to_top(layer);
    let painter = ctx.layer_painter(layer);
    for r in rects {
        painter.add(acrylic_grain_shape(ctx, r));
    }
}

/// How long a hover bubble takes to resize to new text.
pub const TIP_MORPH_SECS: f32 = 0.12;

/// Size of a hover bubble whose text changes while it is shown: it eases from the
/// size it has to the size the new text needs.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TipMorph {
    from: egui::Vec2,
    to: egui::Vec2,
    start: f64,
    last_pass: u64,
}

impl TipMorph {
    /// The state for this pass, given the size the text needs now. A bubble that was
    /// not shown in the previous pass starts at that size.
    pub fn next(prev: Option<Self>, target: egui::Vec2, now: f64, pass: u64) -> Self {
        match prev {
            Some(p) if p.last_pass.saturating_add(1) >= pass => {
                if (p.to - target).length() > 0.5 {
                    Self { from: p.size_at(now), to: target, start: now, last_pass: pass }
                } else {
                    Self { last_pass: pass, ..p }
                }
            }
            _ => Self { from: target, to: target, start: now, last_pass: pass },
        }
    }

    pub fn size_at(&self, now: f64) -> egui::Vec2 {
        let u = ((now - self.start) / f64::from(TIP_MORPH_SECS)).clamp(0.0, 1.0) as f32;
        self.from + (self.to - self.from) * crate::motion::ease_in_out(u)
    }

    pub fn animating(&self, now: f64) -> bool {
        now - self.start < f64::from(TIP_MORPH_SECS) && self.from != self.to
    }
}

/// Top-left corner of a bubble of `size` shown for the pointer at `pointer`: below and
/// to the right of it, above it when there is no room below, always inside `screen`.
pub fn tip_origin(pointer: egui::Pos2, size: egui::Vec2, screen: egui::Rect) -> egui::Pos2 {
    const GAP: f32 = 12.0;
    let x = pointer.x.min(screen.right() - size.x).max(screen.left());
    let below = pointer.y + GAP;
    let y = if below + size.y <= screen.bottom() { below } else { pointer.y - GAP - size.y };
    pos2(x, y.max(screen.top()))
}

/// A tooltip at the pointer whose bubble resizes smoothly when its text changes
/// (the values under a moving pointer). Same look as egui's tooltips.
pub fn morphing_tooltip_at_pointer(ctx: &egui::Context, id: Id, text: String) {
    let Some(pointer) = ctx.input(|i| i.pointer.hover_pos()) else {
        return;
    };
    let style = ctx.style();
    let color = style.visuals.text_color();
    let font = egui::TextStyle::Body.resolve(&style);
    let galley = ctx.fonts(|f| f.layout_no_wrap(text, font, color));
    let frame = Frame::popup(&style);
    let now = ctx.input(|i| i.time);
    let state_id = id.with("morph");
    let state = TipMorph::next(
        ctx.data(|d| d.get_temp::<TipMorph>(state_id)),
        galley.size(),
        now,
        ctx.cumulative_pass_nr(),
    );
    ctx.data_mut(|d| d.insert_temp(state_id, state));
    if state.animating(now) {
        ctx.request_repaint();
    }
    let size = state.size_at(now);
    let outer = size + frame.total_margin().sum();
    egui::Area::new(id)
        .kind(egui::UiKind::Popup)
        .order(egui::Order::Tooltip)
        .fixed_pos(tip_origin(pointer, outer, ctx.screen_rect()))
        .interactable(false)
        .show(ctx, |ui| {
            frame.show(ui, |ui| {
                let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
                ui.painter().with_clip_rect(rect).galley(rect.min, galley, color);
            });
        });
}

#[cfg(test)]
mod morph_tip_tests {
    use super::{tip_origin, TipMorph, TIP_MORPH_SECS};
    use egui::{pos2, vec2, Rect};

    const T: f64 = TIP_MORPH_SECS as f64;

    #[test]
    fn a_bubble_that_appears_takes_the_size_of_its_text_at_once() {
        let s = TipMorph::next(None, vec2(120.0, 40.0), 1.0, 10);
        assert_eq!(s.size_at(1.0), vec2(120.0, 40.0));
        assert!(!s.animating(1.0));
    }

    #[test]
    fn new_text_resizes_the_bubble_smoothly() {
        let s = TipMorph::next(None, vec2(120.0, 40.0), 1.0, 10);
        let s = TipMorph::next(Some(s), vec2(160.0, 60.0), 2.0, 11);
        assert_eq!(s.size_at(2.0), vec2(120.0, 40.0));
        let mid = s.size_at(2.0 + T / 2.0);
        assert!(mid.x > 120.0 && mid.x < 160.0 && mid.y > 40.0 && mid.y < 60.0);
        assert!(s.animating(2.0 + T / 2.0));
        assert_eq!(s.size_at(2.0 + T), vec2(160.0, 60.0));
        assert!(!s.animating(2.0 + T));
        // Same text next pass: the resize goes on undisturbed.
        let same = TipMorph::next(Some(s), vec2(160.0, 60.0), 2.0 + T / 2.0, 12);
        assert_eq!(same.size_at(2.0 + T / 2.0), mid);
    }

    #[test]
    fn a_change_during_a_resize_starts_from_the_current_size() {
        let s = TipMorph::next(None, vec2(100.0, 40.0), 1.0, 10);
        let s = TipMorph::next(Some(s), vec2(200.0, 40.0), 2.0, 11);
        let now = 2.0 + T / 2.0;
        let shown = s.size_at(now);
        let s = TipMorph::next(Some(s), vec2(150.0, 80.0), now, 12);
        assert_eq!(s.size_at(now), shown);
        assert_eq!(s.size_at(now + T), vec2(150.0, 80.0));
    }

    #[test]
    fn a_bubble_shown_again_after_hiding_does_not_resize_from_the_old_one() {
        let s = TipMorph::next(None, vec2(100.0, 40.0), 1.0, 10);
        let s = TipMorph::next(Some(s), vec2(220.0, 90.0), 5.0, 30);
        assert_eq!(s.size_at(5.0), vec2(220.0, 90.0));
    }

    #[test]
    fn the_bubble_sits_beside_the_pointer_and_inside_the_screen() {
        let screen = Rect::from_min_max(pos2(0.0, 0.0), pos2(800.0, 600.0));
        let size = vec2(200.0, 80.0);
        let o = tip_origin(pos2(100.0, 100.0), size, screen);
        assert_eq!(o.x, 100.0);
        assert!(o.y > 100.0);
        // No room below: above the pointer.
        let o = tip_origin(pos2(100.0, 580.0), size, screen);
        assert!(o.y + size.y < 580.0);
        // At the right edge: pushed left, still inside.
        let o = tip_origin(pos2(790.0, 100.0), size, screen);
        assert!(o.x + size.x <= 800.0 && o.x >= 0.0);
    }
}

#[cfg(test)]
mod fold_body_tests {
    use super::*;

    #[test]
    fn a_button_line_does_not_widen_its_card() {
        let ctx = egui::Context::default();
        let palette = FluentPalette::from_system(crate::platform::SystemTheme { dark_mode: true, accent_rgb: [0, 120, 212] });
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                let (left, right) = (ui.max_rect().left(), ui.max_rect().right());
                let r = flat_text_button_line(ui, &palette, Id::new("t_line"), "copy");
                assert!(r.rect.left() < left);
                assert_eq!((ui.min_rect().left(), ui.min_rect().right()), (left, right));
            });
        });
    }

    /// The "?" of an open row belongs to that row, also when rows with titles of their
    /// own are inside it.
    #[test]
    fn an_open_row_keeps_its_own_help_mark() {
        let ctx = egui::Context::default();
        let palette = FluentPalette::from_system(crate::platform::SystemTheme { dark_mode: true, accent_rgb: [0, 120, 212] });
        let id = Id::new("t_exp");
        fold_set(&ctx, &fold_key(id.with("expanded")), true);
        for frame in 0..40 {
            let input = egui::RawInput { time: Some(frame as f64 * 0.05), ..Default::default() };
            let _ = ctx.run(input, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    let top = ui.cursor().top();
                    let mut inside = false;
                    let mut on = true;
                    fluent_setting_expandable_toggle_row(ui, &palette, id, &mut on, "outer", None, false, false, |ui| {
                        inside = true;
                        fluent_setting_edit_row(ui, &palette, Id::new("t_in"), "inner", "", "edit");
                    });
                    let (row, ..) = ui.ctx().data(|d| d.get_temp::<(egui::Rect, egui::Pos2, egui::Rect)>(Id::new(ROW_TITLE_KEY))).unwrap();
                    assert!((row.top() - top).abs() < 1.0, "{row:?}");
                    assert!(frame < 39 || inside);
                });
            });
        }
    }

    /// Contents keep one id whether the body is folding or settled, so the state
    /// they keep (column widths of a table) does not switch while folding.
    #[test]
    fn contents_keep_their_id_while_folding() {
        let ctx = egui::Context::default();
        let id = Id::new("t_fold");
        let mut ids = Vec::new();
        let frame = |time: f64, open: bool| {
            let input = egui::RawInput { time: Some(time), ..Default::default() };
            let mut seen = None;
            let _ = ctx.run(input, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    animated_fold_body(ui, id, open, |ui| {
                        seen = Some(ui.id());
                        ui.label("contents");
                    });
                });
            });
            seen
        };
        for (i, open) in [true, true, false, false, true].into_iter().enumerate() {
            // Settled, then mid-animation, alternately.
            ids.push(frame(i as f64 * 10.0, open));
            ids.push(frame(i as f64 * 10.0 + 0.05, open));
        }
        let shown: Vec<Id> = ids.into_iter().flatten().collect();
        assert!(shown.len() >= 4);
        assert!(shown.iter().all(|x| *x == shown[0]), "{shown:?}");
    }
}

#[cfg(test)]
mod tip_tests {
    use super::*;

    /// The texts' owners are irrelevant here: how many explanations are open while the
    /// pointer rests on the spot `at` picks from the rects `add` returns.
    fn open_tips(add: impl Fn(&mut Ui, &FluentPalette) -> egui::Pos2) -> usize {
        let ctx = egui::Context::default();
        ctx.all_styles_mut(|s| s.interaction.selectable_labels = false);
        let palette = FluentPalette::from_system(crate::platform::SystemTheme { dark_mode: true, accent_rgb: [200, 90, 40] });
        let mut at = pos2(0.0, 0.0);
        let mut open = 0;
        for i in 0..12 {
            let input = egui::RawInput {
                time: Some(f64::from(i)),
                screen_rect: Some(egui::Rect::from_min_size(pos2(0.0, 0.0), vec2(900.0, 600.0))),
                events: if i < 3 { vec![egui::Event::PointerMoved(at)] } else { vec![] },
                ..Default::default()
            };
            let _ = ctx.run(input, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| at = add(ui, &palette));
                open = ctx.memory(|m| m.areas().visible_layer_ids()).iter().filter(|l| l.order == egui::Order::Tooltip).count();
            });
        }
        open
    }

    fn list_row(ui: &mut Ui, palette: &FluentPalette) -> egui::Rect {
        let r = ui
            .scope(|ui| fluent_setting_status_edit_row(ui, palette, Id::new("row"), "Entry nodes", "(none)", "Manage", true))
            .response;
        let rect = r.rect;
        r.help("What the list does");
        rect
    }

    #[test]
    fn a_switch_does_not_open_the_explanation_of_its_title() {
        assert_eq!(open_tips(|ui, p| list_row(ui, p).left_top() + vec2(20.0, 20.0)), 1, "title");
        // The locked switch has an explanation of its own: only that one.
        assert_eq!(open_tips(|ui, p| list_row(ui, p).right_center() - vec2(126.0, 0.0)), 1, "locked switch");
        assert_eq!(open_tips(|ui, p| list_row(ui, p).right_center() - vec2(50.0, 0.0)), 0, "button");
        let toggle = |ui: &mut Ui, p: &FluentPalette| {
            let mut on = true;
            let r = fluent_setting_toggle_row(ui, p, &mut on, "Safe logging");
            let rect = r.rect;
            r.help("Explanation");
            rect
        };
        assert_eq!(open_tips(|ui, p| toggle(ui, p).left_center() + vec2(20.0, 0.0)), 1, "title");
        assert_eq!(open_tips(|ui, p| toggle(ui, p).right_center() - vec2(50.0, 0.0)), 0, "switch");
        assert_eq!(open_tips(|ui, p| toggle(ui, p).center()), 0, "empty space");
        let compact = |ui: &mut Ui, p: &FluentPalette| {
            let mut on = true;
            let r = fluent_toggle(ui, p, &mut on, "Update automatically");
            let rect = r.rect;
            r.help("Explanation");
            rect
        };
        assert_eq!(open_tips(|ui, p| compact(ui, p).left_center() + vec2(20.0, 0.0)), 0, "compact switch");
        assert_eq!(open_tips(|ui, p| compact(ui, p).left_center() + vec2(70.0, 0.0)), 1, "compact title");
    }

    #[test]
    fn a_row_and_what_is_in_it_do_not_explain_themselves_together() {
        let nested = |outer_only: bool| {
            open_tips(move |ui, _| {
                let mut inner = egui::Rect::NOTHING;
                let r = ui
                    .horizontal(|ui| {
                        let l = ui.add(egui::Label::new("inner").sense(Sense::hover()));
                        inner = l.rect;
                        l.on_hover_text("inner tip");
                        ui.add_space(200.0);
                    })
                    .response;
                let end = r.rect.right_center() - vec2(20.0, 0.0);
                r.outer_tip("outer tip");
                if outer_only { end } else { inner.center() }
            })
        };
        assert_eq!(nested(false), 1);
        assert_eq!(nested(true), 1);
    }
}

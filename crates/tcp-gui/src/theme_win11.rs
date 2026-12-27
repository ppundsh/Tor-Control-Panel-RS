use egui::{Color32, CornerRadius, Stroke, Visuals};
use crate::platform::SystemTheme;

#[derive(Debug, Clone, Copy)]
pub struct FluentPalette {
    pub dark: bool,
    pub accent: Color32,
    pub accent_hover: Color32,
    pub bg_window: Color32,
    pub bg_card: Color32,
    pub bg_control: Color32,
    pub bg_control_hover: Color32,
    pub border_subtle: Color32,
    pub text_primary: Color32,
    pub text_secondary: Color32,
    pub status_ok: Color32,
    pub status_warn: Color32,
    pub status_err: Color32,
}

impl FluentPalette {
    pub fn from_system(sys: SystemTheme) -> Self {
        let [r, g, b] = sys.accent_rgb;
        let accent = Color32::from_rgb(r, g, b);
        let accent_hover = if sys.dark_mode {
            Color32::from_rgb(
                r.saturating_add(24),
                g.saturating_add(24),
                b.saturating_add(24),
            )
        } else {
            Color32::from_rgb(
                r.saturating_sub(20),
                g.saturating_sub(20),
                b.saturating_sub(20),
            )
        };

        if sys.dark_mode {
            Self {
                dark: true,
                accent,
                accent_hover,
                bg_window: Color32::from_rgb(24, 24, 24),
                bg_card: Color32::from_rgb(38, 38, 38),
                bg_control: Color32::from_rgb(55, 55, 55),
                // Windows 11: hover is a small step above the resting fill.
                bg_control_hover: Color32::from_rgb(62, 62, 62),
                border_subtle: crate::theme_win11::rgba(255, 255, 255, 22),
                text_primary: Color32::from_rgb(243, 243, 243),
                text_secondary: Color32::from_rgb(175, 175, 175),
                status_ok: Color32::from_rgb(108, 203, 95),
                status_warn: Color32::from_rgb(252, 225, 0),
                status_err: Color32::from_rgb(255, 153, 164),
            }
        } else {
            Self {
                dark: false,
                accent,
                accent_hover,
                bg_window: Color32::from_rgb(238, 238, 238),
                bg_card: Color32::from_rgb(252, 252, 252),
                bg_control: Color32::from_rgb(255, 255, 255),
                bg_control_hover: Color32::from_rgb(246, 246, 246),
                border_subtle: crate::theme_win11::rgba(0, 0, 0, 22),
                text_primary: Color32::from_rgb(26, 26, 26),
                text_secondary: Color32::from_rgb(96, 96, 96),
                status_ok: Color32::from_rgb(15, 123, 15),
                status_warn: Color32::from_rgb(157, 93, 0),
                status_err: Color32::from_rgb(196, 43, 28),
            }
        }
    }

    pub fn apply_to_ctx(&self, ctx: &egui::Context) {
        let mut visuals = if self.dark {
            Visuals::dark()
        } else {
            Visuals::light()
        };

        visuals.window_fill = self.bg_window;
        visuals.panel_fill = self.bg_window;
        visuals.extreme_bg_color = self.bg_control;
        visuals.faint_bg_color = self.bg_card;
        visuals.selection.bg_fill = self.accent;
        visuals.selection.stroke = Stroke::new(1.0_f32, Color32::WHITE);

        let r_sm = CornerRadius::same(6);
        visuals.widgets.noninteractive.bg_fill = self.bg_card;
        visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, self.border_subtle);
        visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, self.text_primary);
        visuals.widgets.noninteractive.corner_radius = r_sm;

        visuals.widgets.inactive.bg_fill = self.bg_control;
        visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, self.border_subtle);
        visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, self.text_primary);
        visuals.widgets.inactive.corner_radius = r_sm;

        visuals.widgets.hovered.bg_fill = self.bg_control_hover;
        visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, self.accent);
        visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, self.text_primary);
        visuals.widgets.hovered.corner_radius = r_sm;

        visuals.widgets.active.bg_fill = self.accent;
        visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, self.accent_hover);
        // Also the colour of `.strong()` text and headings: white only on the dark theme.
        let strong = if self.dark { Color32::WHITE } else { self.text_primary };
        visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, strong);
        visuals.widgets.active.corner_radius = r_sm;

        visuals.window_corner_radius = CornerRadius::same(8);
        // Bubbles and menus (tooltips, pinned hints, context menus): a translucent
        // "acrylic" look, as in Windows 11: a slightly see-through tint, a fine grain
        // (widgets::paint_acrylic_grain), a hairline border and a soft shadow. Dialogs
        // and cards have their own opaque frames.
        visuals.window_fill = if self.dark { rgba(44, 44, 44, 222) } else { rgba(249, 249, 249, 222) };
        visuals.window_stroke = Stroke::new(1.0_f32, self.border_subtle);
        visuals.menu_corner_radius = CornerRadius::same(8);
        visuals.popup_shadow = egui::Shadow {
            offset: [0, 4],
            blur: 18,
            spread: 0,
            color: Color32::from_black_alpha(if self.dark { 90 } else { 36 }),
        };
        visuals.interact_cursor = Some(egui::CursorIcon::PointingHand);
        ctx.set_visuals(visuals);
        ctx.all_styles_mut(|s| s.spacing.scroll.bar_width = crate::shell_layout::SCROLL_BAR_W);
        ctx.style_mut(|s| {
            s.animation_time = 0.12;
        });
        ctx.tessellation_options_mut(|o| {
            o.feathering = true;
            o.feathering_size_in_pixels = 1.0;
        });
    }
}

/// Loads Windows system Segoe UI / Microsoft JhengHei UI so Traditional Chinese renders crisply.
pub fn configure_win11_fonts(ctx: &egui::Context) {
    ctx.set_fonts(font_definitions());
}

fn font_definitions() -> egui::FontDefinitions {
    let mut fonts = egui::FontDefinitions::default();
    let candidates = [
        r"C:\Windows\Fonts\msjh.ttc",
        r"C:\Windows\Fonts\msyh.ttc",
        r"C:\Windows\Fonts\segoeui.ttf",
        r"C:\Windows\Fonts\seguisym.ttf",
        r"C:\Windows\Fonts\seguiemj.ttf",
    ];
    for (idx, path) in candidates.iter().enumerate() {
        if let Some(bytes) = crate::platform::fonts::map_file(path) {
            let name = format!("win_font_{idx}");
            fonts
                .font_data
                .insert(name.clone(), egui::FontData::from_static(bytes).into());
            fonts
                .families
                .entry(egui::FontFamily::Proportional)
                .or_default()
                .push(name.clone());
            fonts
                .families
                .entry(egui::FontFamily::Monospace)
                .or_default()
                .push(name);
        }
    }
    fonts
}

#[cfg(all(test, windows))]
mod font_tests {
    #[test]
    fn system_fonts_are_not_copied_into_memory() {
        let fonts = super::font_definitions();
        let system: Vec<_> = fonts.font_data.iter().filter(|(k, _)| k.starts_with("win_font_")).collect();
        assert!(!system.is_empty());
        for (name, data) in system {
            assert!(matches!(data.font, std::borrow::Cow::Borrowed(_)), "{name} is a copy");
        }
    }
}

/// Colour of the dormant state (status line, side bar dot; the tray icon's border uses
/// the same indigo).
pub fn dormant_color(dark: bool) -> Color32 {
    if dark {
        Color32::from_rgb(129, 140, 248)
    } else {
        Color32::from_rgb(79, 70, 229)
    }
}

/// A colour with transparency, premultiplied the way it is blended (in gamma space).
///
/// `Color32::from_rgba_unmultiplied` premultiplies in linear space, which with the
/// gamma-space blending of the renderer makes faint light overlays several times
/// brighter than their alpha says: white at alpha 15 drew like alpha 68. With this one,
/// the values follow the Windows 11 tokens they are taken from (e.g. 6 % white).
pub fn rgba(r: u8, g: u8, b: u8, a: u8) -> Color32 {
    let m = |c: u8| ((c as u16 * a as u16 + 127) / 255) as u8;
    Color32::from_rgba_premultiplied(m(r), m(g), m(b), a)
}

#[cfg(test)]
mod rgba_tests {
    #[test]
    fn faint_white_adds_what_its_alpha_says() {
        let c = super::rgba(255, 255, 255, 15);
        assert_eq!((c.r(), c.a()), (15, 15));
        assert_eq!(super::rgba(10, 20, 30, 255), super::Color32::from_rgb(10, 20, 30));
        assert_eq!(super::rgba(255, 255, 255, 0), super::Color32::TRANSPARENT);
    }
}

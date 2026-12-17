use crate::theme_win11::FluentPalette;
use egui::{Align2, Color32, FontId, Id, Pos2, Rect, Stroke, StrokeKind, Ui, Vec2};
use tcp_core::models::RouterFlags;

/// Draws a crisp, DPI-independent 18x12 vector country flag badge.
pub fn draw_country_flag(ui: &mut Ui, cc: &str) {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(18.0, 12.0), egui::Sense::hover());
    if !ui.is_rect_visible(rect) {
        return;
    }
    paint_country_flag(ui.painter(), rect, cc);
    let code = cc.trim().to_ascii_uppercase();
    if !code.is_empty() && code != "??" {
        resp.on_hover_text(format!("{} ({code})", country_name(cc)));
    }
}

/// Country codes in the flag sprite sheet, in tile order (20 tiles per row, 48x36 each).
/// Flags: flag-icons by Panayiotis Lipiridis (MIT License), rasterised.
const FLAG_SPRITE_CODES: &[&str] = &["ad", "ae", "af", "ag", "ai", "al", "am", "ao", "aq", "ar", "as", "at", "au", "aw", "ax", "az", "ba", "bb", "bd", "be", "bf", "bg", "bh", "bi", "bj", "bl", "bm", "bn", "bo", "bq", "br", "bs", "bt", "bv", "bw", "by", "bz", "ca", "cc", "cd", "cf", "cg", "ch", "ci", "ck", "cl", "cm", "cn", "co", "cp", "cr", "cu", "cv", "cw", "cx", "cy", "cz", "de", "dg", "dj", "dk", "dm", "do", "dz", "ec", "ee", "eg", "eh", "er", "es", "et", "eu", "fi", "fj", "fk", "fm", "fo", "fr", "ga", "gb", "gd", "ge", "gf", "gg", "gh", "gi", "gl", "gm", "gn", "gp", "gq", "gr", "gs", "gt", "gu", "gw", "gy", "hk", "hm", "hn", "hr", "ht", "hu", "ic", "id", "ie", "il", "im", "in", "io", "iq", "ir", "is", "it", "je", "jm", "jo", "jp", "ke", "kg", "kh", "ki", "km", "kn", "kp", "kr", "kw", "ky", "kz", "la", "lb", "lc", "li", "lk", "lr", "ls", "lt", "lu", "lv", "ly", "ma", "mc", "md", "me", "mf", "mg", "mh", "mk", "ml", "mm", "mn", "mo", "mp", "mq", "mr", "ms", "mt", "mu", "mv", "mw", "mx", "my", "mz", "na", "nc", "ne", "nf", "ng", "ni", "nl", "no", "np", "nr", "nu", "nz", "om", "pa", "pc", "pe", "pf", "pg", "ph", "pk", "pl", "pm", "pn", "pr", "ps", "pt", "pw", "py", "qa", "re", "ro", "rs", "ru", "rw", "sa", "sb", "sc", "sd", "se", "sg", "sh", "si", "sj", "sk", "sl", "sm", "sn", "so", "sr", "ss", "st", "sv", "sx", "sy", "sz", "tc", "td", "tf", "tg", "th", "tj", "tk", "tl", "tm", "tn", "to", "tr", "tt", "tv", "tw", "tz", "ua", "ug", "um", "un", "us", "uy", "uz", "va", "vc", "ve", "vg", "vi", "vn", "vu", "wf", "ws", "xk", "xx", "ye", "yt", "za", "zm", "zw"];
const FLAG_SPRITE_COLS: usize = 20;
static FLAG_SPRITE_PNG: &[u8] = include_bytes!("../../assets/flags_48x36.png");

fn flag_sprite(ctx: &egui::Context) -> Option<egui::TextureHandle> {
    let id = Id::new("flag_sprite_texture");
    if let Some(t) = ctx.data(|d| d.get_temp::<Option<egui::TextureHandle>>(id)) {
        return t;
    }
    let tex = image::load_from_memory(FLAG_SPRITE_PNG).ok().map(|img| {
        let rgba = img.to_rgba8();
        let size = [rgba.width() as usize, rgba.height() as usize];
        let color = egui::ColorImage::from_rgba_unmultiplied(size, rgba.as_raw());
        ctx.load_texture("flag_sprite", color, egui::TextureOptions::LINEAR)
    });
    ctx.data_mut(|d| d.insert_temp(id, tex.clone()));
    tex
}

/// A country flag as a square RGBA image (`size` x `size`, flag 4:3 centred on a
/// transparent background) for native menu icons; None for codes without a flag.
pub fn flag_icon_rgba(cc: &str, size: u32) -> Option<Vec<u8>> {
    static SHEET: std::sync::OnceLock<Option<image::RgbaImage>> = std::sync::OnceLock::new();
    let lc = cc.trim().to_ascii_lowercase();
    let idx = FLAG_SPRITE_CODES.iter().position(|c| *c == lc)?;
    let sheet = SHEET
        .get_or_init(|| image::load_from_memory(FLAG_SPRITE_PNG).ok().map(|i| i.to_rgba8()))
        .as_ref()?;
    let rows = FLAG_SPRITE_CODES.len().div_ceil(FLAG_SPRITE_COLS) as u32;
    let (cw, ch) = (sheet.width() / FLAG_SPRITE_COLS as u32, sheet.height() / rows);
    let (col, row) = ((idx % FLAG_SPRITE_COLS) as u32, (idx / FLAG_SPRITE_COLS) as u32);
    let tile = image::imageops::crop_imm(sheet, col * cw, row * ch, cw, ch).to_image();
    let fh = (size * 3 / 4).max(1);
    let flag = image::imageops::resize(&tile, size, fh, image::imageops::FilterType::Triangle);
    let mut out = image::RgbaImage::new(size, size);
    image::imageops::overlay(&mut out, &flag, 0, i64::from((size - fh) / 2));
    Some(out.into_raw())
}

/// Paints a country flag badge (4:3, centred) from the sprite sheet; codes without a
/// flag fall back to the drawn badge.
pub fn paint_country_flag(p: &egui::Painter, rect: Rect, cc: &str) {
    let lc = cc.trim().to_ascii_lowercase();
    if let Some(idx) = FLAG_SPRITE_CODES.iter().position(|c| *c == lc) {
        if let Some(tex) = flag_sprite(p.ctx()) {
            let [tw, th] = tex.size();
            let rows = FLAG_SPRITE_CODES.len().div_ceil(FLAG_SPRITE_COLS);
            let (cw, ch) = (tw as f32 / FLAG_SPRITE_COLS as f32, th as f32 / rows as f32);
            let (col, row) = ((idx % FLAG_SPRITE_COLS) as f32, (idx / FLAG_SPRITE_COLS) as f32);
            let uv = Rect::from_min_max(
                Pos2::new(col * cw / tw as f32, row * ch / th as f32),
                Pos2::new((col + 1.0) * cw / tw as f32, (row + 1.0) * ch / th as f32),
            );
            let h = rect.height();
            let w = (h * 4.0 / 3.0).min(rect.width());
            let dst = Rect::from_center_size(rect.center(), egui::vec2(w, h));
            p.image(tex.id(), dst, uv, Color32::WHITE);
            p.rect_stroke(dst, 1.0_f32, Stroke::new(0.5_f32, Color32::from_black_alpha(60)), egui::StrokeKind::Inside);
            return;
        }
    }
    paint_drawn_flag(p, rect, cc);
}

/// Drawn fallback badge (and the previous hand-drawn flags).
fn paint_drawn_flag(p: &egui::Painter, rect: Rect, cc: &str) {
    let code = cc.trim().to_ascii_uppercase();
    let r = 2.0_f32;

    let h_stripes = |colors: &[Color32]| {
        let n = colors.len() as f32;
        let sh = rect.height() / n;
        for (i, &col) in colors.iter().enumerate() {
            let y0 = rect.top() + (i as f32) * sh;
            let y1 = if i + 1 == colors.len() {
                rect.bottom()
            } else {
                y0 + sh
            };
            p.rect_filled(
                Rect::from_min_max(Pos2::new(rect.left(), y0), Pos2::new(rect.right(), y1)),
                0.0,
                col,
            );
        }
    };
    let v_stripes = |colors: &[Color32]| {
        let n = colors.len() as f32;
        let sw = rect.width() / n;
        for (i, &col) in colors.iter().enumerate() {
            let x0 = rect.left() + (i as f32) * sw;
            let x1 = if i + 1 == colors.len() {
                rect.right()
            } else {
                x0 + sw
            };
            p.rect_filled(
                Rect::from_min_max(Pos2::new(x0, rect.top()), Pos2::new(x1, rect.bottom())),
                0.0,
                col,
            );
        }
    };

    let red = Color32::from_rgb(213, 43, 30);
    let dark_red = Color32::from_rgb(178, 34, 52);
    let white = Color32::from_rgb(248, 249, 250);
    let blue = Color32::from_rgb(0, 82, 180);
    let dark_blue = Color32::from_rgb(0, 48, 135);
    let sky = Color32::from_rgb(55, 160, 224);
    let yellow = Color32::from_rgb(255, 205, 0);
    let black = Color32::from_rgb(24, 24, 24);
    let green = Color32::from_rgb(0, 146, 70);
    let orange = Color32::from_rgb(255, 140, 0);

    match code.as_str() {
        "DE" => h_stripes(&[black, red, yellow]),
        "NL" => h_stripes(&[Color32::from_rgb(174, 28, 40), white, Color32::from_rgb(33, 70, 139)]),
        "LU" => h_stripes(&[red, white, sky]),
        "RU" => h_stripes(&[white, blue, red]),
        "AT" => h_stripes(&[red, white, red]),
        "HU" => h_stripes(&[Color32::from_rgb(205, 42, 62), white, Color32::from_rgb(67, 111, 77)]),
        "BG" => h_stripes(&[white, green, red]),
        "LT" => h_stripes(&[yellow, green, red]),
        "EE" => h_stripes(&[blue, black, white]),
        "UA" => h_stripes(&[Color32::from_rgb(0, 87, 183), Color32::from_rgb(255, 215, 0)]),
        "PL" => h_stripes(&[white, Color32::from_rgb(220, 20, 60)]),
        "LV" => h_stripes(&[Color32::from_rgb(158, 48, 57), white, Color32::from_rgb(158, 48, 57)]),
        "ES" => h_stripes(&[red, yellow, yellow, red]),
        "FR" => v_stripes(&[dark_blue, white, red]),
        "IT" => v_stripes(&[green, white, red]),
        "BE" => v_stripes(&[black, yellow, red]),
        "RO" => v_stripes(&[dark_blue, yellow, red]),
        "MD" => v_stripes(&[blue, yellow, red]),
        "IE" => v_stripes(&[green, white, orange]),
        "PT" => v_stripes(&[green, red, red]),
        "US" => {
            h_stripes(&[dark_red, white, dark_red, white, dark_red, white, dark_red]);
            p.rect_filled(
                Rect::from_min_max(rect.min, Pos2::new(rect.left() + 8.5, rect.top() + 6.5)),
                0.0,
                dark_blue,
            );
        }
        "GB" => {
            p.rect_filled(rect, r, dark_blue);
            p.line_segment([rect.left_top(), rect.right_bottom()], Stroke::new(1.8_f32, white));
            p.line_segment([rect.right_top(), rect.left_bottom()], Stroke::new(1.8_f32, white));
            p.line_segment([rect.left_center(), rect.right_center()], Stroke::new(2.8_f32, white));
            p.line_segment([rect.center_top(), rect.center_bottom()], Stroke::new(2.8_f32, white));
            p.line_segment([rect.left_center(), rect.right_center()], Stroke::new(1.5_f32, red));
            p.line_segment([rect.center_top(), rect.center_bottom()], Stroke::new(1.5_f32, red));
        }
        "SE" => {
            p.rect_filled(rect, r, Color32::from_rgb(0, 106, 167));
            p.line_segment([Pos2::new(rect.left(), rect.center().y), Pos2::new(rect.right(), rect.center().y)], Stroke::new(2.2_f32, yellow));
            p.line_segment([Pos2::new(rect.left() + 6.0, rect.top()), Pos2::new(rect.left() + 6.0, rect.bottom())], Stroke::new(2.2_f32, yellow));
        }
        "FI" => {
            p.rect_filled(rect, r, white);
            p.line_segment([Pos2::new(rect.left(), rect.center().y), Pos2::new(rect.right(), rect.center().y)], Stroke::new(2.4_f32, dark_blue));
            p.line_segment([Pos2::new(rect.left() + 6.0, rect.top()), Pos2::new(rect.left() + 6.0, rect.bottom())], Stroke::new(2.4_f32, dark_blue));
        }
        "DK" => {
            p.rect_filled(rect, r, red);
            p.line_segment([Pos2::new(rect.left(), rect.center().y), Pos2::new(rect.right(), rect.center().y)], Stroke::new(2.0_f32, white));
            p.line_segment([Pos2::new(rect.left() + 6.0, rect.top()), Pos2::new(rect.left() + 6.0, rect.bottom())], Stroke::new(2.0_f32, white));
        }
        "NO" | "IS" => {
            let (bg, cross) = if code == "NO" { (red, dark_blue) } else { (blue, red) };
            p.rect_filled(rect, r, bg);
            p.line_segment([Pos2::new(rect.left(), rect.center().y), Pos2::new(rect.right(), rect.center().y)], Stroke::new(2.8_f32, white));
            p.line_segment([Pos2::new(rect.left() + 6.0, rect.top()), Pos2::new(rect.left() + 6.0, rect.bottom())], Stroke::new(2.8_f32, white));
            p.line_segment([Pos2::new(rect.left(), rect.center().y), Pos2::new(rect.right(), rect.center().y)], Stroke::new(1.4_f32, cross));
            p.line_segment([Pos2::new(rect.left() + 6.0, rect.top()), Pos2::new(rect.left() + 6.0, rect.bottom())], Stroke::new(1.4_f32, cross));
        }
        "CH" => {
            p.rect_filled(rect, r, red);
            p.line_segment([Pos2::new(rect.center().x - 3.5, rect.center().y), Pos2::new(rect.center().x + 3.5, rect.center().y)], Stroke::new(2.2_f32, white));
            p.line_segment([Pos2::new(rect.center().x, rect.center().y - 3.5), Pos2::new(rect.center().x, rect.center().y + 3.5)], Stroke::new(2.2_f32, white));
        }
        "CA" => {
            v_stripes(&[red, white, white, red]);
            p.circle_filled(rect.center(), 2.3_f32, red);
        }
        "JP" => {
            p.rect_filled(rect, r, white);
            p.circle_filled(rect.center(), 3.3_f32, red);
        }
        "TW" => {
            p.rect_filled(rect, r, Color32::from_rgb(254, 0, 0));
            p.rect_filled(Rect::from_min_max(rect.min, Pos2::new(rect.left() + 8.5, rect.top() + 6.5)), 0.0, Color32::from_rgb(0, 0, 149));
            p.circle_filled(Pos2::new(rect.left() + 4.2, rect.top() + 3.2), 1.8_f32, white);
        }
        "SG" => {
            h_stripes(&[red, white]);
            p.circle_filled(Pos2::new(rect.left() + 4.2, rect.top() + 3.0), 1.7_f32, white);
        }
        "CZ" => {
            h_stripes(&[white, red]);
            p.add(egui::Shape::convex_polygon(
                vec![rect.left_top(), Pos2::new(rect.left() + 8.5, rect.center().y), rect.left_bottom()],
                blue,
                Stroke::NONE,
            ));
        }
        "AU" => {
            p.rect_filled(rect, r, dark_blue);
            p.rect_filled(Rect::from_min_max(rect.min, Pos2::new(rect.left() + 8.0, rect.top() + 6.0)), 0.0, red);
            p.circle_filled(Pos2::new(rect.right() - 4.0, rect.center().y), 1.3_f32, white);
        }
        "KR" => {
            p.rect_filled(rect, r, white);
            p.circle_filled(rect.center(), 3.0_f32, red);
        }
        "HK" => {
            p.rect_filled(rect, r, Color32::from_rgb(222, 41, 16));
            p.circle_filled(rect.center(), 2.3_f32, white);
        }
        "HR" => {
            h_stripes(&[red, white, blue]);
        }
        "BR" => {
            p.rect_filled(rect, r, green);
            p.circle_filled(rect.center(), 3.0_f32, yellow);
            p.circle_filled(rect.center(), 1.6_f32, dark_blue);
        }
        "IN" => h_stripes(&[orange, white, green]),
        "TR" => {
            p.rect_filled(rect, r, red);
            p.circle_filled(Pos2::new(rect.center().x - 1.5, rect.center().y), 2.5_f32, white);
            p.circle_filled(Pos2::new(rect.center().x - 0.5, rect.center().y), 1.9_f32, red);
        }
        _ => {
            let hash = code.bytes().fold(0u32, |acc, b| acc.wrapping_mul(31).wrapping_add(b as u32));
            let bg = Color32::from_rgb(
                60 + ((hash & 0x3F) as u8),
                70 + (((hash >> 6) & 0x3F) as u8),
                100 + (((hash >> 12) & 0x3F) as u8),
            );
            p.rect_filled(rect, r, bg);
            let txt = if code.is_empty() { "--" } else { code.as_str() };
            p.text(
                rect.center(),
                Align2::CENTER_CENTER,
                txt,
                FontId::proportional(8.0),
                Color32::WHITE,
            );
        }
    }

    p.rect_stroke(
        rect,
        r,
        Stroke::new(0.8_f32, crate::theme_win11::rgba(128, 128, 128, 110)),
        StrokeKind::Inside,
    );
}

/// Draws compact Win11-style icon badges representing Tor router flags and capabilities.
pub fn draw_router_flag_badges(
    ui: &mut Ui,
    palette: &FluentPalette,
    flags: RouterFlags,
    has_v6: bool,
    is_bridge: bool,
    is_alive: bool,
) -> bool {
    let mut any_hovered = false;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 3.0;
        let mut badge = |sym: &str, col: Color32, tip: &str| {
            let bg = crate::theme_win11::rgba(col.r(), col.g(), col.b(), 34);
            let resp = egui::Frame::NONE
                .fill(bg)
                .stroke(Stroke::new(0.8_f32, crate::theme_win11::rgba(col.r(), col.g(), col.b(), 140)))
                .corner_radius(3.0)
                .inner_margin(egui::Margin::symmetric(3, 1))
                .show(ui, |ui| {
                    ui.label(egui::RichText::new(sym).size(10.5).color(col).strong());
                })
                .response
                .interact(egui::Sense::hover())
                .on_hover_text(tip);
            if resp.hovered() {
                any_hovered = true;
            }
        };

        if is_alive {
            badge("💓", palette.status_ok, crate::i18n::tr("flags.alive_orport_reachable"));
        }
        if flags.contains(RouterFlags::GUARD) {
            badge("🛡", palette.accent, crate::i18n::tr("flags.guard"));
        }
        if flags.contains(RouterFlags::EXIT) {
            badge("🚪", palette.status_ok, crate::i18n::tr("flags.exit"));
        }
        if flags.contains(RouterFlags::FAST) {
            badge("⚡", palette.status_warn, crate::i18n::tr("flags.fast"));
        }
        if flags.contains(RouterFlags::STABLE) {
            badge("🔒", Color32::from_rgb(56, 178, 172), crate::i18n::tr("flags.stable"));
        }
        if flags.contains(RouterFlags::HS_DIR) {
            badge("HS", Color32::from_rgb(168, 85, 247), crate::i18n::tr("flags.onion_service_directory_hsdir"));
        }
        if flags.contains(RouterFlags::CONFLUX) {
            badge("🔀", Color32::from_rgb(14, 165, 233), crate::i18n::tr("flags.conflux_support"));
        }
        if has_v6 {
            badge("v6", palette.text_secondary, crate::i18n::tr("flags.ipv6_support"));
        }
        if is_bridge || flags.contains(RouterFlags::BRIDGE) {
            badge("🌉", Color32::from_rgb(249, 115, 22), crate::i18n::tr("flags.bridge"));
        }
        if flags.contains(RouterFlags::AUTHORITY) {
            badge("★", Color32::from_rgb(234, 179, 8), crate::i18n::tr("flags.directory_authority"));
        }
        if flags.contains(RouterFlags::BAD_EXIT) {
            badge("⚠", palette.status_err, crate::i18n::tr("flags.bad_exit_badexit"));
        }
        if flags.contains(RouterFlags::MIDDLE_ONLY) {
            badge("M", palette.text_secondary, crate::i18n::tr("flags.middle_only_middleonly"));
        }
    });
    any_hovered
}

fn blend_color(a: Color32, b: Color32, t: f32) -> Color32 {
    crate::widgets::lerp_color(a, b, t)
}

/// Draws a flat Win11 anti-aliased three-dot (`•••`) icon button with shared hover highlight.
pub fn draw_ellipsis_button(ui: &mut Ui, palette: &FluentPalette, id: egui::Id) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(28.0, 26.0), egui::Sense::click());
    let hover_t = crate::motion::animate_bool_ease_in_out(ui.ctx(), id.with("hover"), resp.hovered());
    if ui.is_rect_visible(rect) {
        let p = ui.painter();
        if hover_t > 0.01 || resp.is_pointer_button_down_on() {
            let bg = blend_color(Color32::TRANSPARENT, palette.bg_control_hover, hover_t);
            let bdr = blend_color(Color32::TRANSPARENT, palette.accent, hover_t);
            p.rect(
                rect,
                egui::CornerRadius::same(6),
                bg,
                Stroke::new(1.0_f32, bdr),
                StrokeKind::Inside,
            );
        }
        let dot_col = blend_color(palette.text_secondary, palette.text_primary, hover_t);
        let c = rect.center();
        for dx in [-5.2_f32, 0.0, 5.2] {
            p.circle_filled(Pos2::new(c.x + dx, c.y), 1.45, dot_col);
        }
    }
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Localized country name for an ISO-3166-1 alpha-2 code (the upper-case code when
/// the country is not in the catalog).
pub fn country_name(cc: &str) -> String {
    let code = cc.trim().to_ascii_uppercase();
    let key = match code.as_str() {
        "AD" => "country.ad",
        "AE" => "country.ae",
        "AF" => "country.af",
        "AG" => "country.ag",
        "AL" => "country.al",
        "AM" => "country.am",
        "AO" => "country.ao",
        "AR" => "country.ar",
        "AT" => "country.at",
        "AU" => "country.au",
        "AZ" => "country.az",
        "BA" => "country.ba",
        "BB" => "country.bb",
        "BD" => "country.bd",
        "BE" => "country.be",
        "BF" => "country.bf",
        "BG" => "country.bg",
        "BH" => "country.bh",
        "BI" => "country.bi",
        "BJ" => "country.bj",
        "BN" => "country.bn",
        "BO" => "country.bo",
        "BR" => "country.br",
        "BS" => "country.bs",
        "BT" => "country.bt",
        "BW" => "country.bw",
        "BY" => "country.by",
        "BZ" => "country.bz",
        "CA" => "country.ca",
        "CD" => "country.cd",
        "CF" => "country.cf",
        "CG" => "country.cg",
        "CH" => "country.ch",
        "CI" => "country.ci",
        "CL" => "country.cl",
        "CM" => "country.cm",
        "CN" => "country.cn",
        "CO" => "country.co",
        "CR" => "country.cr",
        "CU" => "country.cu",
        "CV" => "country.cv",
        "CY" => "country.cy",
        "CZ" => "country.cz",
        "DE" => "country.de",
        "DJ" => "country.dj",
        "DK" => "country.dk",
        "DM" => "country.dm",
        "DO" => "country.do",
        "DZ" => "country.dz",
        "EC" => "country.ec",
        "EE" => "country.ee",
        "EG" => "country.eg",
        "ER" => "country.er",
        "ES" => "country.es",
        "ET" => "country.et",
        "FI" => "country.fi",
        "FJ" => "country.fj",
        "FR" => "country.fr",
        "GA" => "country.ga",
        "GB" => "country.gb",
        "GD" => "country.gd",
        "GE" => "country.ge",
        "GH" => "country.gh",
        "GM" => "country.gm",
        "GN" => "country.gn",
        "GR" => "country.gr",
        "GT" => "country.gt",
        "GW" => "country.gw",
        "GY" => "country.gy",
        "HK" => "country.hk",
        "HN" => "country.hn",
        "HR" => "country.hr",
        "HT" => "country.ht",
        "HU" => "country.hu",
        "ID" => "country.id",
        "IE" => "country.ie",
        "IL" => "country.il",
        "IN" => "country.in",
        "IQ" => "country.iq",
        "IR" => "country.ir",
        "IS" => "country.is",
        "IT" => "country.it",
        "JM" => "country.jm",
        "JO" => "country.jo",
        "JP" => "country.jp",
        "KE" => "country.ke",
        "KG" => "country.kg",
        "KH" => "country.kh",
        "KM" => "country.km",
        "KN" => "country.kn",
        "KP" => "country.kp",
        "KR" => "country.kr",
        "KW" => "country.kw",
        "KZ" => "country.kz",
        "LA" => "country.la",
        "LB" => "country.lb",
        "LC" => "country.lc",
        "LI" => "country.li",
        "LK" => "country.lk",
        "LR" => "country.lr",
        "LS" => "country.ls",
        "LT" => "country.lt",
        "LU" => "country.lu",
        "LV" => "country.lv",
        "LY" => "country.ly",
        "MA" => "country.ma",
        "MC" => "country.mc",
        "MD" => "country.md",
        "ME" => "country.me",
        "MG" => "country.mg",
        "MK" => "country.mk",
        "ML" => "country.ml",
        "MM" => "country.mm",
        "MN" => "country.mn",
        "MO" => "country.mo",
        "MR" => "country.mr",
        "MT" => "country.mt",
        "MU" => "country.mu",
        "MV" => "country.mv",
        "MW" => "country.mw",
        "MX" => "country.mx",
        "MY" => "country.my",
        "MZ" => "country.mz",
        "NA" => "country.na",
        "NE" => "country.ne",
        "NG" => "country.ng",
        "NI" => "country.ni",
        "NL" => "country.nl",
        "NO" => "country.no",
        "NP" => "country.np",
        "NZ" => "country.nz",
        "OM" => "country.om",
        "PA" => "country.pa",
        "PE" => "country.pe",
        "PG" => "country.pg",
        "PH" => "country.ph",
        "PK" => "country.pk",
        "PL" => "country.pl",
        "PR" => "country.pr",
        "PS" => "country.ps",
        "PT" => "country.pt",
        "PY" => "country.py",
        "QA" => "country.qa",
        "RO" => "country.ro",
        "RS" => "country.rs",
        "RU" => "country.ru",
        "RW" => "country.rw",
        "SA" => "country.sa",
        "SC" => "country.sc",
        "SD" => "country.sd",
        "SE" => "country.se",
        "SG" => "country.sg",
        "SI" => "country.si",
        "SK" => "country.sk",
        "SL" => "country.sl",
        "SM" => "country.sm",
        "SN" => "country.sn",
        "SO" => "country.so",
        "SR" => "country.sr",
        "SS" => "country.ss",
        "SV" => "country.sv",
        "SY" => "country.sy",
        "SZ" => "country.sz",
        "TD" => "country.td",
        "TG" => "country.tg",
        "TH" => "country.th",
        "TJ" => "country.tj",
        "TL" => "country.tl",
        "TM" => "country.tm",
        "TN" => "country.tn",
        "TR" => "country.tr",
        "TT" => "country.tt",
        "TW" => "country.tw",
        "TZ" => "country.tz",
        "UA" => "country.ua",
        "UG" => "country.ug",
        "US" => "country.us",
        "UY" => "country.uy",
        "UZ" => "country.uz",
        "VA" => "country.va",
        "VC" => "country.vc",
        "VE" => "country.ve",
        "VN" => "country.vn",
        "YE" => "country.ye",
        "ZA" => "country.za",
        "ZM" => "country.zm",
        "ZW" => "country.zw",
        "" => "country.unknown",
        _ => return code,
    };
    crate::i18n::tr(key).to_string()
}

/// Returns approximate `(longitude, latitude)` centroid in degrees for ISO-3166-1 alpha-2 country codes.
pub fn country_coords(cc: &str) -> Option<(f32, f32)> {
    let code = cc.trim().to_ascii_uppercase();
    let coords = match code.as_str() {
        "AD" => (1.5, 42.5),
        "AE" => (54.0, 24.0),
        "AF" => (66.0, 33.0),
        "AL" => (20.0, 41.0),
        "AM" => (45.0, 40.0),
        "AO" => (17.5, -12.5),
        "AR" => (-64.0, -34.0),
        "AT" => (14.5, 47.5),
        "AU" => (134.0, -25.0),
        "AZ" => (47.5, 40.5),
        "BA" => (17.7, 44.0),
        "BD" => (90.3, 24.0),
        "BE" => (4.5, 50.8),
        "BG" => (25.5, 42.7),
        "BH" => (50.5, 26.0),
        "BO" => (-65.0, -17.0),
        "BR" => (-51.0, -10.0),
        "BY" => (28.0, 53.7),
        "CA" => (-106.0, 56.0),
        "CH" => (8.2, 46.8),
        "CL" => (-71.0, -33.0),
        "CN" => (104.0, 35.0),
        "CO" => (-74.0, 4.5),
        "CR" => (-84.0, 10.0),
        "CY" => (33.0, 35.1),
        "CZ" => (15.5, 49.8),
        "DE" => (10.4, 51.1),
        "DK" => (9.5, 56.2),
        "DO" => (-70.2, 19.0),
        "DZ" => (2.6, 28.0),
        "EC" => (-78.5, -1.5),
        "EE" => (25.0, 58.6),
        "EG" => (30.8, 26.8),
        "ES" => (-3.7, 40.4),
        "FI" => (25.7, 62.5),
        "FR" => (2.2, 46.2),
        "GB" => (-2.0, 54.0),
        "GE" => (43.4, 42.3),
        "GH" => (-1.0, 7.9),
        "GR" => (21.8, 39.1),
        "HK" => (114.2, 22.3),
        "HR" => (15.2, 45.1),
        "HU" => (19.5, 47.2),
        "ID" => (113.9, -2.5),
        "IE" => (-8.2, 53.4),
        "IL" => (34.8, 31.0),
        "IN" => (78.9, 21.0),
        "IQ" => (43.7, 33.2),
        "IR" => (53.7, 32.4),
        "IS" => (-19.0, 64.9),
        "IT" => (12.6, 42.8),
        "JP" => (138.2, 36.2),
        "KE" => (37.9, 0.0),
        "KH" => (105.0, 12.6),
        "KR" => (127.8, 36.5),
        "KW" => (47.5, 29.3),
        "KZ" => (66.9, 48.0),
        "LB" => (35.8, 33.9),
        "LI" => (9.5, 47.1),
        "LK" => (80.7, 7.8),
        "LT" => (23.9, 55.2),
        "LU" => (6.1, 49.8),
        "LV" => (24.6, 56.9),
        "MA" => (-7.1, 31.8),
        "MD" => (28.4, 47.2),
        "ME" => (19.3, 42.7),
        "MK" => (21.7, 41.6),
        "MN" => (103.8, 46.8),
        "MO" => (113.5, 22.2),
        "MT" => (14.4, 35.9),
        "MX" => (-102.5, 23.6),
        "MY" => (101.9, 4.2),
        "NG" => (8.7, 9.1),
        "NL" => (5.3, 52.1),
        "NO" => (8.5, 60.5),
        "NP" => (84.1, 28.4),
        "NZ" => (174.9, -40.9),
        "OM" => (55.9, 21.5),
        "PA" => (-80.8, 8.5),
        "PE" => (-75.0, -9.2),
        "PH" => (121.8, 12.8),
        "PK" => (69.3, 30.4),
        "PL" => (19.1, 51.9),
        "PR" => (-66.6, 18.2),
        "PT" => (-8.2, 39.4),
        "PY" => (-58.4, -23.4),
        "QA" => (51.2, 25.3),
        "RO" => (25.0, 45.9),
        "RS" => (21.0, 44.0),
        "RU" => (65.0, 60.0),
        "SA" => (45.1, 23.9),
        "SE" => (16.5, 60.1),
        "SG" => (103.8, 1.35),
        "SI" => (14.9, 46.1),
        "SK" => (19.7, 48.7),
        "TH" => (100.9, 15.8),
        "TN" => (9.5, 33.9),
        "TR" => (35.2, 38.9),
        "TW" => (120.9, 23.7),
        "UA" => (31.2, 48.4),
        "US" => (-98.5, 39.8),
        "UY" => (-55.8, -32.5),
        "UZ" => (64.6, 41.4),
        "VE" => (-66.6, 6.4),
        "VN" => (108.3, 14.1),
        "ZA" => (22.9, -30.5),
        _ => return None,
    };
    Some(coords)
}

/// The part of the world a map shows, in degrees (equirectangular).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MapView {
    pub west: f32,
    pub east: f32,
    pub south: f32,
    pub north: f32,
}

impl MapView {
    /// The whole map: Antarctica and the far north are left out (no relays there).
    pub const WORLD: MapView = MapView { west: -170.0, east: 180.0, south: -50.0, north: 75.0 };
    /// Smallest span shown, so one or two nearby countries are not blown up.
    const MIN_LON_SPAN: f32 = 40.0;
    const PAD_LON: f32 = 10.0;
    const PAD_LAT: f32 = 7.0;

    /// The view that holds every `(lon, lat)` with a margin, shaped for a map
    /// `aspect` (width / height) wide, inside [`Self::WORLD`]. No points: the world.
    pub fn fit(points: &[(f32, f32)], aspect: f32) -> MapView {
        let w = Self::WORLD;
        if points.is_empty() {
            return w;
        }
        let (mut west, mut east, mut south, mut north) = (f32::MAX, f32::MIN, f32::MAX, f32::MIN);
        for &(lon, lat) in points {
            west = west.min(lon);
            east = east.max(lon);
            south = south.min(lat);
            north = north.max(lat);
        }
        let aspect = aspect.max(0.5);
        let mut lon_span = (east - west + 2.0 * Self::PAD_LON).max(Self::MIN_LON_SPAN);
        let mut lat_span = north - south + 2.0 * Self::PAD_LAT;
        // Same scale both ways where the world allows it.
        if lon_span / lat_span < aspect {
            lon_span = lat_span * aspect;
        } else {
            lat_span = lon_span / aspect;
        }
        lon_span = lon_span.min(w.east - w.west);
        lat_span = lat_span.min(w.north - w.south);
        let place = |center: f32, span: f32, lo: f32, hi: f32| -> (f32, f32) {
            let a = (center - span * 0.5).clamp(lo, hi - span);
            (a, a + span)
        };
        let (west, east) = place((west + east) * 0.5, lon_span, w.west, w.east);
        let (south, north) = place((south + north) * 0.5, lat_span, w.south, w.north);
        MapView { west, east, south, north }
    }
}

/// Projects `(lon, lat)` onto `map_rect` showing `view` (equirectangular).
pub fn project_lon_lat(map_rect: Rect, view: MapView, lon: f32, lat: f32) -> Pos2 {
    let x = map_rect.left() + (lon - view.west) / (view.east - view.west).max(1.0) * map_rect.width();
    let y = map_rect.top() + (view.north - lat) / (view.north - view.south).max(1.0) * map_rect.height();
    Pos2::new(x, y)
}

/// Draws a clean vector equirectangular world map background with grid lines and continents.
pub fn draw_world_map_background(
    painter: &egui::Painter,
    map_rect: Rect,
    view: MapView,
    land_fill: Color32,
    land_stroke: Color32,
    grid_col: Color32,
) {
    // Subtle graticule lines: every 30° (every 10° when zoomed in).
    let step = if view.east - view.west < 120.0 { 10 } else { 30 };
    for lon in (-180..=180).step_by(step) {
        let lon = lon as f32;
        let top = project_lon_lat(map_rect, view, lon, view.north);
        let bot = project_lon_lat(map_rect, view, lon, view.south);
        painter.line_segment([top, bot], Stroke::new(0.7_f32, grid_col));
    }
    for lat in (-90..=90).step_by(step) {
        let lat = lat as f32;
        let l = project_lon_lat(map_rect, view, view.west, lat);
        let r = project_lon_lat(map_rect, view, view.east, lat);
        painter.line_segment([l, r], Stroke::new(0.7_f32, grid_col));
    }

    // One mesh for every land fill, then the coastlines on top.
    let mut mesh = egui::Mesh::default();
    let mut lines: Vec<egui::Shape> = Vec::new();
    for poly in world_land() {
        let (w, e, so, n) = poly.bbox;
        if e < view.west || w > view.east || n < view.south || so > view.north {
            continue;
        }
        let base = mesh.vertices.len() as u32;
        let mut pts_all: Vec<Pos2> = Vec::with_capacity(poly.verts.len());
        for &(lon, lat) in &poly.verts {
            let pt = project_lon_lat(map_rect, view, lon, lat);
            mesh.colored_vertex(pt, land_fill);
            pts_all.push(pt);
        }
        for t in &poly.tris {
            mesh.add_triangle(base + u32::from(t[0]), base + u32::from(t[1]), base + u32::from(t[2]));
        }
        let mut start = 0usize;
        for &len in &poly.rings {
            let ring = pts_all[start..start + len as usize].to_vec();
            start += len as usize;
            lines.push(egui::Shape::closed_line(ring, Stroke::new(1.0_f32, land_stroke)));
        }
    }
    painter.add(egui::Shape::mesh(mesh));
    painter.extend(lines);
}

/// One land polygon of the map: vertices (lon, lat), ring lengths (outer ring first,
/// then holes), fill triangles and the bounding box (west, east, south, north).
struct LandPoly {
    verts: Vec<(f32, f32)>,
    rings: Vec<u16>,
    tris: Vec<[u16; 3]>,
    bbox: (f32, f32, f32, f32),
}

/// Land outlines from Natural Earth 1:110m (public domain), Antarctica left out,
/// coordinates in 1/100 degree with the fill already triangulated
/// (assets/world_land_110m.bin).
fn world_land() -> &'static [LandPoly] {
    static LAND: std::sync::OnceLock<Vec<LandPoly>> = std::sync::OnceLock::new();
    LAND.get_or_init(|| parse_world_land(include_bytes!("../../assets/world_land_110m.bin")).unwrap_or_default())
}

fn parse_world_land(data: &[u8]) -> Option<Vec<LandPoly>> {
    let mut pos = 0usize;
    let u16_at = |pos: &mut usize| -> Option<u16> {
        let v = u16::from_le_bytes(data.get(*pos..*pos + 2)?.try_into().ok()?);
        *pos += 2;
        Some(v)
    };
    let count = u16_at(&mut pos)?;
    let mut polys = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let ring_count = u16_at(&mut pos)?;
        let mut verts = Vec::new();
        let mut rings = Vec::with_capacity(ring_count as usize);
        for _ in 0..ring_count {
            let len = u16_at(&mut pos)?;
            rings.push(len);
            for _ in 0..len {
                let lon = u16_at(&mut pos)? as i16 as f32 / 100.0;
                let lat = u16_at(&mut pos)? as i16 as f32 / 100.0;
                verts.push((lon, lat));
            }
        }
        let tri_count = u16_at(&mut pos)?;
        let mut tris = Vec::with_capacity(tri_count as usize);
        for _ in 0..tri_count {
            let mut t = [0u16; 3];
            for i in &mut t {
                *i = u16_at(&mut pos)?;
                if usize::from(*i) >= verts.len() {
                    return None;
                }
            }
            tris.push(t);
        }
        let bbox = verts.iter().fold((f32::MAX, f32::MIN, f32::MAX, f32::MIN), |b, &(x, y)| {
            (b.0.min(x), b.1.max(x), b.2.min(y), b.3.max(y))
        });
        polys.push(LandPoly { verts, rings, tris, bbox });
    }
    (pos == data.len()).then_some(polys)
}

/// Builds a `LayoutJob` where only the leading icon is tinted with `icon_col` (no square border).
pub fn colored_icon_text(
    icon: &str,
    icon_col: Color32,
    text: &str,
    text_col: Color32,
) -> egui::text::LayoutJob {
    let mut job = egui::text::LayoutJob::default();
    job.append(
        icon,
        0.0,
        egui::TextFormat {
            font_id: FontId::proportional(13.5),
            color: icon_col,
            ..Default::default()
        },
    );
    if !text.is_empty() {
        job.append(
            &format!(" {text}"),
            0.0,
            egui::TextFormat {
                font_id: FontId::proportional(13.5),
                color: text_col,
                ..Default::default()
            },
        );
    }
    job
}

pub const COL_MIDDLE: Color32 = Color32::from_rgb(96, 165, 250);
pub const COL_STABLE: Color32 = Color32::from_rgb(56, 178, 172);
pub const COL_CONFLUX: Color32 = Color32::from_rgb(14, 165, 233);

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ToolIcon {
    Copy,
    Trash,
    RedX,
    Refresh,
    Scan,
    Shield,
    Clear,
}

/// Win11 Task Manager style borderless flat toolbar button with painted vector icon.
/// Rest: transparent. Hover: subtle highlight. Pressed: deeper fill. Disabled: grayed out.
pub fn draw_flat_tool_button(
    ui: &mut Ui,
    palette: &FluentPalette,
    id: egui::Id,
    icon: ToolIcon,
    label: &str,
    enabled: bool,
    font_size: f32,
) -> egui::Response {
    let text_col = if enabled {
        palette.text_primary
    } else {
        crate::theme_win11::rgba(
            palette.text_secondary.r(),
            palette.text_secondary.g(),
            palette.text_secondary.b(),
            110,
        )
    };
    let font_id = FontId::proportional(font_size);
    let galley = ui.painter().layout_no_wrap(label.to_string(), font_id, text_col);
    let icon_space = 18.0;
    let w = if label.is_empty() {
        28.0
    } else {
        10.0 + icon_space + 5.0 + galley.size().x + 10.0
    };
    let sense = if enabled {
        egui::Sense::click()
    } else {
        egui::Sense::hover()
    };
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, 28.0), sense);
    let hover_t = if enabled {
        crate::motion::animate_bool_ease_in_out(ui.ctx(), id.with("hover"), resp.hovered())
    } else {
        0.0
    };
    // The pressed look is drawn for every control by widgets::paint_press_feedback.
    if ui.is_rect_visible(rect) {
        let p = ui.painter();
        if hover_t > 0.01 {
            let hov_bg = crate::theme_win11::rgba(
                palette.bg_control_hover.r(),
                palette.bg_control_hover.g(),
                palette.bg_control_hover.b(),
                (170.0 * hover_t) as u8,
            );
            p.rect_filled(rect, egui::CornerRadius::same(6), hov_bg);
        }

        let ic = if label.is_empty() {
            rect.center()
        } else {
            Pos2::new(rect.left() + 18.0, rect.center().y)
        };
        let icon_col = if !enabled {
            text_col
        } else {
            match icon {
                ToolIcon::RedX => palette.status_err,
                ToolIcon::Shield => palette.accent,
                _ => blend_color(palette.text_secondary, palette.text_primary, hover_t),
            }
        };
        let st = Stroke::new(1.5_f32, icon_col);
        match icon {
            ToolIcon::Copy => {
                p.rect_stroke(
                    egui::Rect::from_min_size(Pos2::new(ic.x - 5.0, ic.y - 5.0), Vec2::new(7.5, 9.0)),
                    1.5,
                    st,
                    StrokeKind::Inside,
                );
                p.rect_stroke(
                    egui::Rect::from_min_size(Pos2::new(ic.x - 1.5, ic.y - 2.5), Vec2::new(7.5, 9.0)),
                    1.5,
                    st,
                    StrokeKind::Inside,
                );
            }
            ToolIcon::Trash => {
                p.line_segment([Pos2::new(ic.x - 5.5, ic.y - 4.0), Pos2::new(ic.x + 5.5, ic.y - 4.0)], st);
                p.line_segment([Pos2::new(ic.x - 2.0, ic.y - 6.0), Pos2::new(ic.x + 2.0, ic.y - 6.0)], st);
                p.rect_stroke(
                    egui::Rect::from_min_size(Pos2::new(ic.x - 4.0, ic.y - 4.0), Vec2::new(8.0, 9.5)),
                    1.5,
                    st,
                    StrokeKind::Inside,
                );
                p.line_segment([Pos2::new(ic.x - 1.5, ic.y - 1.5), Pos2::new(ic.x - 1.5, ic.y + 3.0)], st);
                p.line_segment([Pos2::new(ic.x + 1.5, ic.y - 1.5), Pos2::new(ic.x + 1.5, ic.y + 3.0)], st);
            }
            ToolIcon::Clear => {
                p.line_segment([Pos2::new(ic.x - 5.0, ic.y + 4.5), Pos2::new(ic.x + 5.0, ic.y + 4.5)], st);
                p.line_segment([Pos2::new(ic.x - 3.5, ic.y + 2.0), Pos2::new(ic.x + 3.5, ic.y - 5.0)], st);
                p.line_segment([Pos2::new(ic.x - 1.0, ic.y + 4.0), Pos2::new(ic.x + 5.0, ic.y - 2.0)], st);
            }
            ToolIcon::RedX => {
                let xs = Stroke::new(1.8_f32, icon_col);
                p.line_segment([Pos2::new(ic.x - 4.2, ic.y - 4.2), Pos2::new(ic.x + 4.2, ic.y + 4.2)], xs);
                p.line_segment([Pos2::new(ic.x - 4.2, ic.y + 4.2), Pos2::new(ic.x + 4.2, ic.y - 4.2)], xs);
            }
            ToolIcon::Refresh => {
                let r = 5.5_f32;
                let mut pts = Vec::with_capacity(18);
                let start = -0.35_f32;
                let end = 4.35_f32;
                for i in 0..=16 {
                    let a = start + (end - start) * (i as f32 / 16.0);
                    pts.push(Pos2::new(ic.x + r * a.cos(), ic.y + r * a.sin()));
                }
                p.add(egui::Shape::line(pts, st));
                let tip = Pos2::new(ic.x + r * start.cos(), ic.y + r * start.sin());
                p.line_segment([tip, Pos2::new(tip.x - 3.0, tip.y - 1.0)], st);
                p.line_segment([tip, Pos2::new(tip.x + 0.5, tip.y - 3.2)], st);
            }
            ToolIcon::Scan => {
                p.circle_stroke(Pos2::new(ic.x - 1.5, ic.y - 1.5), 4.5, st);
                p.line_segment([Pos2::new(ic.x + 1.8, ic.y + 1.8), Pos2::new(ic.x + 5.5, ic.y + 5.5)], st);
            }
            ToolIcon::Shield => {
                let pts = vec![
                    Pos2::new(ic.x, ic.y - 5.5),
                    Pos2::new(ic.x + 5.0, ic.y - 3.5),
                    Pos2::new(ic.x + 4.0, ic.y + 2.0),
                    Pos2::new(ic.x, ic.y + 5.8),
                    Pos2::new(ic.x - 4.0, ic.y + 2.0),
                    Pos2::new(ic.x - 5.0, ic.y - 3.5),
                    Pos2::new(ic.x, ic.y - 5.5),
                ];
                p.add(egui::Shape::line(pts, st));
            }
        }

        if !label.is_empty() {
            p.galley(
                Pos2::new(rect.left() + 10.0 + icon_space + 5.0, rect.center().y - galley.size().y * 0.5),
                galley,
                text_col,
            );
        }
    }

    if enabled {
        resp.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        resp
    }
}

/// Checks whether an uppercase ISO 3166-1 alpha-2 country code belongs to a geopolitical or geographic group.
pub fn country_group_contains(group_id: &str, cc: &str) -> bool {
    let c = cc.to_ascii_uppercase();
    let code = c.as_str();
    match group_id {
        "GRP:5EYES" => matches!(code, "US" | "GB" | "CA" | "AU" | "NZ"),
        "GRP:9EYES" => matches!(code, "US" | "GB" | "CA" | "AU" | "NZ" | "DK" | "FR" | "NL" | "NO"),
        "GRP:14EYES" => matches!(
            code,
            "US" | "GB" | "CA" | "AU" | "NZ" | "DK" | "FR" | "NL" | "NO" | "DE" | "BE" | "IT" | "ES" | "SE"
        ),
        "GRP:EU" => matches!(
            code,
            "AT" | "BE" | "BG" | "HR" | "CY" | "CZ" | "DK" | "EE" | "FI" | "FR"
                | "DE" | "GR" | "HU" | "IE" | "IT" | "LV" | "LT" | "LU" | "MT" | "NL"
                | "PL" | "PT" | "RO" | "SK" | "SI" | "ES" | "SE"
        ),
        "GRP:NA" => matches!(code, "US" | "CA" | "MX" | "CR" | "PA" | "GT" | "CU" | "DO" | "JM"),
        "GRP:SA" => matches!(code, "BR" | "AR" | "CL" | "CO" | "PE" | "VE" | "EC" | "UY" | "PY" | "BO"),
        "GRP:EU_GEO" => matches!(
            code,
            "AL" | "AD" | "AT" | "BY" | "BE" | "BA" | "BG" | "HR" | "CY" | "CZ"
                | "DK" | "EE" | "FI" | "FR" | "DE" | "GR" | "HU" | "IS" | "IE" | "IT"
                | "LV" | "LI" | "LT" | "LU" | "MT" | "MD" | "MC" | "ME" | "NL" | "MK"
                | "NO" | "PL" | "PT" | "RO" | "RU" | "SM" | "RS" | "SK" | "SI" | "ES"
                | "SE" | "CH" | "UA" | "GB"
        ),
        "GRP:AS" => matches!(
            code,
            "AF" | "AM" | "AZ" | "BH" | "BD" | "BT" | "BN" | "KH" | "CN" | "GE"
                | "HK" | "IN" | "ID" | "IR" | "IQ" | "IL" | "JP" | "JO" | "KZ" | "KW"
                | "KG" | "LA" | "LB" | "MO" | "MY" | "MV" | "MN" | "MM" | "NP" | "KP"
                | "OM" | "PK" | "PS" | "PH" | "QA" | "SA" | "SG" | "KR" | "LK" | "SY"
                | "TW" | "TJ" | "TH" | "TR" | "TM" | "AE" | "UZ" | "VN" | "YE"
        ),
        "GRP:OC" => matches!(code, "AU" | "NZ" | "FJ" | "PG" | "NC" | "PF"),
        "GRP:AF" => matches!(
            code,
            "DZ" | "AO" | "BJ" | "BW" | "BF" | "BI" | "CM" | "CV" | "CF" | "TD"
                | "KM" | "CG" | "CD" | "CI" | "DJ" | "EG" | "GQ" | "ER" | "SZ" | "ET"
                | "GA" | "GM" | "GH" | "GN" | "GW" | "KE" | "LS" | "LR" | "LY" | "MG"
                | "MW" | "ML" | "MR" | "MU" | "MA" | "MZ" | "NA" | "NE" | "NG" | "RW"
                | "ST" | "SN" | "SC" | "SL" | "SO" | "ZA" | "SS" | "SD" | "TZ" | "TG"
                | "TN" | "UG" | "ZM" | "ZW"
        ),
        _ => false,
    }
}

fn paint_tool_icon(p: &egui::Painter, icon: ToolIcon, ic: Pos2, icon_col: Color32) {
    let st = Stroke::new(1.5_f32, icon_col);
    match icon {
        ToolIcon::Copy => {
            p.rect_stroke(
                egui::Rect::from_min_size(Pos2::new(ic.x - 5.0, ic.y - 5.0), Vec2::new(7.5, 9.0)),
                1.5,
                st,
                StrokeKind::Inside,
            );
            p.rect_stroke(
                egui::Rect::from_min_size(Pos2::new(ic.x - 1.5, ic.y - 2.5), Vec2::new(7.5, 9.0)),
                1.5,
                st,
                StrokeKind::Inside,
            );
        }
        ToolIcon::Trash => {
            p.line_segment([Pos2::new(ic.x - 5.5, ic.y - 4.0), Pos2::new(ic.x + 5.5, ic.y - 4.0)], st);
            p.line_segment([Pos2::new(ic.x - 2.0, ic.y - 6.0), Pos2::new(ic.x + 2.0, ic.y - 6.0)], st);
            p.rect_stroke(
                egui::Rect::from_min_size(Pos2::new(ic.x - 4.0, ic.y - 4.0), Vec2::new(8.0, 9.5)),
                1.5,
                st,
                StrokeKind::Inside,
            );
            p.line_segment([Pos2::new(ic.x - 1.5, ic.y - 1.5), Pos2::new(ic.x - 1.5, ic.y + 3.0)], st);
            p.line_segment([Pos2::new(ic.x + 1.5, ic.y - 1.5), Pos2::new(ic.x + 1.5, ic.y + 3.0)], st);
        }
        ToolIcon::Clear => {
            p.line_segment([Pos2::new(ic.x - 5.0, ic.y + 4.5), Pos2::new(ic.x + 5.0, ic.y + 4.5)], st);
            p.line_segment([Pos2::new(ic.x - 3.5, ic.y + 2.0), Pos2::new(ic.x + 3.5, ic.y - 5.0)], st);
            p.line_segment([Pos2::new(ic.x - 1.0, ic.y + 4.0), Pos2::new(ic.x + 5.0, ic.y - 2.0)], st);
        }
        ToolIcon::RedX => {
            let xs = Stroke::new(1.8_f32, icon_col);
            p.line_segment([Pos2::new(ic.x - 4.2, ic.y - 4.2), Pos2::new(ic.x + 4.2, ic.y + 4.2)], xs);
            p.line_segment([Pos2::new(ic.x - 4.2, ic.y + 4.2), Pos2::new(ic.x + 4.2, ic.y - 4.2)], xs);
        }
        ToolIcon::Refresh => {
            let r = 5.5_f32;
            let mut pts = Vec::with_capacity(18);
            let start = -0.35_f32;
            let end = 4.35_f32;
            for i in 0..=16 {
                let a = start + (end - start) * (i as f32 / 16.0);
                pts.push(Pos2::new(ic.x + r * a.cos(), ic.y + r * a.sin()));
            }
            p.add(egui::Shape::line(pts, st));
            let tip = Pos2::new(ic.x + r * start.cos(), ic.y + r * start.sin());
            p.line_segment([tip, Pos2::new(tip.x - 3.0, tip.y - 1.0)], st);
            p.line_segment([tip, Pos2::new(tip.x + 0.5, tip.y - 3.2)], st);
        }
        ToolIcon::Scan => {
            p.circle_stroke(Pos2::new(ic.x - 1.5, ic.y - 1.5), 4.5, st);
            p.line_segment([Pos2::new(ic.x + 1.8, ic.y + 1.8), Pos2::new(ic.x + 5.5, ic.y + 5.5)], st);
        }
        ToolIcon::Shield => {
            let pts = vec![
                Pos2::new(ic.x, ic.y - 5.5),
                Pos2::new(ic.x + 5.0, ic.y - 3.5),
                Pos2::new(ic.x + 4.0, ic.y + 2.0),
                Pos2::new(ic.x, ic.y + 5.8),
                Pos2::new(ic.x - 4.0, ic.y + 2.0),
                Pos2::new(ic.x - 5.0, ic.y - 3.5),
                Pos2::new(ic.x, ic.y - 5.5),
            ];
            p.add(egui::Shape::line(pts, st));
        }
    }
}

/// Win11 Task Manager style flat menu button with painted vector icon and painted down-chevron (no unicode tofu).
pub fn draw_flat_menu_button(
    ui: &mut Ui,
    palette: &FluentPalette,
    id: egui::Id,
    icon: ToolIcon,
    label: &str,
    font_size: f32,
    is_open: bool,
) -> egui::Response {
    let fg = palette.text_primary;
    let font_id = egui::FontId::proportional(font_size);
    let galley = ui.painter().layout_no_wrap(label.to_string(), font_id, fg);
    let w = 10.0 + 16.0 + 6.0 + galley.size().x + 6.0 + 10.0 + 8.0;
    let h = 28.0;
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, h), egui::Sense::click());
    let hover_t = crate::motion::animate_bool_ease_in_out(ui.ctx(), id.with("h"), resp.hovered() || is_open);
    let open_t = crate::motion::spring_bool(ui.ctx(), id.with("open"), is_open);
    if ui.is_rect_visible(rect) {
        let p = ui.painter();
        let bg = if hover_t > 0.01 {
            crate::theme_win11::rgba(255, 255, 255, (18.0 * hover_t) as u8)
        } else {
            Color32::TRANSPARENT
        };
        if bg != Color32::TRANSPARENT {
            p.rect_filled(rect, egui::CornerRadius::same(5), bg);
        }
        let icon_center = Pos2::new(rect.left() + 18.0, rect.center().y);
        paint_tool_icon(p, icon, icon_center, fg);
        p.galley(
            Pos2::new(rect.left() + 32.0, rect.center().y - galley.size().y * 0.5),
            galley,
            fg,
        );
        crate::motion::paint_morph_chevron(
            p,
            Pos2::new(rect.right() - 12.0, rect.center().y),
            3.5,
            1.8,
            open_t,
            palette.text_secondary,
        );
    }
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Interactive `排 | 守 | 中 | 出` chip in the Relays table.
/// `kind`: 0 = Exclude, 1 = Guard, 2 = Middle, 3 = Exit.
pub fn draw_list_assign_chip(
    ui: &mut Ui,
    palette: &FluentPalette,
    id: egui::Id,
    kind: u8,
    active: bool,
    capable: bool,
) -> egui::Response {
    let sense = if capable || active {
        egui::Sense::click()
    } else {
        egui::Sense::hover()
    };
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(20.0, 18.0), sense);
    let hover_t = if capable || active {
        crate::motion::animate_bool_ease_in_out(ui.ctx(), id.with("h"), resp.hovered())
    } else {
        0.0
    };
    if ui.is_rect_visible(rect) {
        let p = ui.painter();
        let role_col = match kind {
            0 => palette.status_err,
            1 => palette.accent,
            2 => COL_MIDDLE,
            _ => palette.status_ok,
        };
        let icon_col = if kind == 0 {
            // Exclude button: NO outer border and NO background fill
            if active {
                palette.status_err
            } else if hover_t > 0.01 {
                crate::theme_win11::rgba(
                    palette.status_err.r(),
                    palette.status_err.g(),
                    palette.status_err.b(),
                    (165.0 + 90.0 * hover_t) as u8,
                )
            } else {
                crate::theme_win11::rgba(
                    palette.text_secondary.r(),
                    palette.text_secondary.g(),
                    palette.text_secondary.b(),
                    170,
                )
            }
        } else {
            let (fill, border, ic) = if !capable && !active {
                (
                    Color32::TRANSPARENT,
                    crate::theme_win11::rgba(120, 120, 120, 35),
                    crate::theme_win11::rgba(130, 130, 130, 62),
                )
            } else if active {
                (
                    crate::theme_win11::rgba(role_col.r(), role_col.g(), role_col.b(), 225),
                    role_col,
                    Color32::WHITE,
                )
            } else {
                let alpha_fill = (18.0 + hover_t * 42.0) as u8;
                let alpha_border = (105.0 + hover_t * 110.0) as u8;
                (
                    crate::theme_win11::rgba(role_col.r(), role_col.g(), role_col.b(), alpha_fill),
                    crate::theme_win11::rgba(role_col.r(), role_col.g(), role_col.b(), alpha_border),
                    role_col,
                )
            };
            p.rect(
                rect,
                egui::CornerRadius::same(4),
                fill,
                Stroke::new(if active { 1.5_f32 } else { 1.0_f32 }, border),
                egui::StrokeKind::Inside,
            );
            ic
        };
        let c = rect.center();
        let s = Stroke::new(if active { 1.6_f32 } else { 1.3_f32 }, icon_col);
        paint_role_glyph(p, c, kind, s);
    }
    if capable || active {
        resp.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        resp
    }
}

/// Glyph of a node role at `c` (about 11 px): 0 = exclude, 1 = guard (shield),
/// 2 = middle (linked nodes), 3 = exit (door with an arrow), 4 = rendezvous (meeting diamond).
pub fn paint_role_glyph(p: &egui::Painter, c: Pos2, kind: u8, s: Stroke) {
    match kind {
        0 => {
            // Exclude: circle with slash
            p.circle_stroke(c, 4.5, s);
            p.line_segment([Pos2::new(c.x - 3.0, c.y + 3.0), Pos2::new(c.x + 3.0, c.y - 3.0)], s);
        }
        1 => {
            // Guard: shield
            p.line_segment([Pos2::new(c.x, c.y - 5.0), Pos2::new(c.x + 4.5, c.y - 3.0)], s);
            p.line_segment([Pos2::new(c.x + 4.5, c.y - 3.0), Pos2::new(c.x + 3.5, c.y + 2.0)], s);
            p.line_segment([Pos2::new(c.x + 3.5, c.y + 2.0), Pos2::new(c.x, c.y + 5.0)], s);
            p.line_segment([Pos2::new(c.x, c.y + 5.0), Pos2::new(c.x - 3.5, c.y + 2.0)], s);
            p.line_segment([Pos2::new(c.x - 3.5, c.y + 2.0), Pos2::new(c.x - 4.5, c.y - 3.0)], s);
            p.line_segment([Pos2::new(c.x - 4.5, c.y - 3.0), Pos2::new(c.x, c.y - 5.0)], s);
        }
        2 => {
            // Middle: two linked nodes
            p.circle_stroke(Pos2::new(c.x - 2.6, c.y), 2.3, s);
            p.circle_stroke(Pos2::new(c.x + 2.6, c.y), 2.3, s);
            p.line_segment([Pos2::new(c.x - 0.5, c.y), Pos2::new(c.x + 0.5, c.y)], s);
        }
        4 => {
            // Rendezvous: diamond meeting point + center dot
            let top = Pos2::new(c.x, c.y - 4.8);
            let right = Pos2::new(c.x + 4.8, c.y);
            let bot = Pos2::new(c.x, c.y + 4.8);
            let left = Pos2::new(c.x - 4.8, c.y);
            p.line_segment([top, right], s);
            p.line_segment([right, bot], s);
            p.line_segment([bot, left], s);
            p.line_segment([left, top], s);
            p.circle_filled(c, 1.5, s.color);
        }
        _ => {
            // Exit: door + arrow out
            p.rect_stroke(
                egui::Rect::from_center_size(Pos2::new(c.x - 1.5, c.y), Vec2::new(5.5, 8.5)),
                egui::CornerRadius::same(1),
                s,
                egui::StrokeKind::Inside,
            );
            p.line_segment([Pos2::new(c.x, c.y), Pos2::new(c.x + 5.0, c.y)], s);
            p.line_segment([Pos2::new(c.x + 3.0, c.y - 2.2), Pos2::new(c.x + 5.0, c.y)], s);
            p.line_segment([Pos2::new(c.x + 3.0, c.y + 2.2), Pos2::new(c.x + 5.0, c.y)], s);
        }
    }
}

/// A node role as the filled chip of the Relays table (guard, middle, exit or rendezvous),
/// centred at `c`.
pub fn paint_role_badge(p: &egui::Painter, palette: &FluentPalette, c: Pos2, kind: u8) {
    let role_col = match kind {
        0 => palette.status_err,
        1 => palette.accent,
        2 => COL_MIDDLE,
        4 => {
            if palette.dark {
                Color32::from_rgb(176, 114, 245)
            } else {
                Color32::from_rgb(126, 62, 206)
            }
        }
        _ => palette.status_ok,
    };
    let rect = egui::Rect::from_center_size(c, Vec2::new(20.0, 18.0));
    p.rect(
        rect,
        egui::CornerRadius::same(4),
        crate::theme_win11::rgba(role_col.r(), role_col.g(), role_col.b(), 235),
        Stroke::new(1.5_f32, role_col),
        egui::StrokeKind::Inside,
    );
    paint_role_glyph(p, c, kind, Stroke::new(1.6_f32, Color32::WHITE));
}

pub fn signal_bars_color(bars: u8) -> Color32 {
    match bars {
        4 => Color32::from_rgb(34, 197, 94),
        3 => Color32::from_rgb(132, 204, 22),
        2 => Color32::from_rgb(245, 158, 11),
        _ => Color32::from_rgb(239, 68, 68),
    }
}

pub fn signal_bars_label(bars: u8) -> &'static str {
    crate::i18n::tr(match bars {
        4 => "signal.excellent",
        3 => "signal.good",
        2 => "signal.fair",
        _ => "signal.weak",
    })
}

/// Paints a DPI-independent 4-level Wi-Fi signal icon inside `rect`.
pub fn paint_wifi_signal(p: &egui::Painter, rect: Rect, bars: u8, dark: bool) {
    let active_col = signal_bars_color(bars);
    let inactive_col = if dark {
        crate::theme_win11::rgba(255, 255, 255, 42)
    } else {
        crate::theme_win11::rgba(0, 0, 0, 42)
    };
    let origin = Pos2::new(rect.center().x, rect.bottom() - 2.2);
    let dot_col = if bars >= 1 { active_col } else { inactive_col };
    p.circle_filled(Pos2::new(origin.x, origin.y - 0.6), 1.45, dot_col);

    let scale = (rect.height().min(rect.width()) / 14.0).clamp(0.75, 1.35);
    let start_ang = -std::f32::consts::FRAC_PI_4 * 3.0;
    let end_ang = -std::f32::consts::FRAC_PI_4;
    let steps = 10usize;
    for (idx, radius) in [(2u8, 4.0 * scale), (3u8, 7.0 * scale), (4u8, 10.0 * scale)] {
        let col = if bars >= idx { active_col } else { inactive_col };
        let st = Stroke::new(1.55_f32, col);
        let mut prev: Option<Pos2> = None;
        for s in 0..=steps {
            let t = s as f32 / steps as f32;
            let ang = start_ang + (end_ang - start_ang) * t;
            let pt = Pos2::new(origin.x + radius * ang.cos(), origin.y + radius * ang.sin());
            if let Some(p0) = prev {
                p.line_segment([p0, pt], st);
            }
            prev = Some(pt);
        }
    }
}

/// Paints a crisp 5-pointed star icon using triangulated sectors so concave outlines never artifact.
pub fn paint_favorite_star(
    p: &egui::Painter,
    center: Pos2,
    radius: f32,
    filled: bool,
    hovered: bool,
    palette: &FluentPalette,
) {
    let inner_r = radius * 0.43;
    let mut ring = Vec::with_capacity(10);
    for i in 0..5 {
        let outer_ang = -std::f32::consts::FRAC_PI_2 + (i as f32) * (std::f32::consts::TAU / 5.0);
        let inner_ang = outer_ang + std::f32::consts::TAU / 10.0;
        ring.push(Pos2::new(
            center.x + radius * outer_ang.cos(),
            center.y + radius * outer_ang.sin(),
        ));
        ring.push(Pos2::new(
            center.x + inner_r * inner_ang.cos(),
            center.y + inner_r * inner_ang.sin(),
        ));
    }

    let star_gold = Color32::from_rgb(245, 189, 25);
    if filled {
        let fill = if hovered {
            Color32::from_rgb(255, 206, 56)
        } else {
            star_gold
        };
        for i in 0..ring.len() {
            let a = ring[i];
            let b = ring[(i + 1) % ring.len()];
            p.add(egui::Shape::convex_polygon(vec![center, a, b], fill, Stroke::NONE));
        }
    }

    let stroke_col = if filled {
        star_gold
    } else if hovered {
        palette.text_primary
    } else {
        crate::theme_win11::rgba(
            palette.text_secondary.r(),
            palette.text_secondary.g(),
            palette.text_secondary.b(),
            165,
        )
    };
    let st = Stroke::new(if filled { 1.1_f32 } else { 1.2_f32 }, stroke_col);
    for i in 0..ring.len() {
        p.line_segment([ring[i], ring[(i + 1) % ring.len()]], st);
    }
}

#[cfg(test)]
mod flag_icon_tests {
    #[test]
    fn flag_icon_is_square_rgba() {
        let rgba = super::flag_icon_rgba("us", 32).expect("us flag");
        assert_eq!(rgba.len(), 32 * 32 * 4);
        // Top row is the transparent padding above the 4:3 flag.
        assert_eq!(rgba[3], 0);
        assert!(super::flag_icon_rgba("zz", 32).is_none());
    }
}

#[cfg(test)]
mod map_view_tests {
    use super::MapView;

    #[test]
    fn fits_points_inside_world() {
        // Germany, Netherlands, France: a European view, wider than tall.
        let v = MapView::fit(&[(10.4, 51.1), (5.3, 52.1), (2.2, 46.2)], 3.5);
        assert!(v.west <= 2.2 && v.east >= 10.4 && v.south <= 46.2 && v.north >= 52.1);
        assert!(v.east - v.west < 100.0);
        let w = MapView::WORLD;
        assert!(v.west >= w.west && v.east <= w.east && v.south >= w.south && v.north <= w.north);
        // US to Germany still fits; nothing: the whole map.
        let v = MapView::fit(&[(-98.5, 39.8), (10.4, 51.1)], 3.5);
        assert!(v.west <= -98.5 && v.east >= 10.4);
        assert_eq!(MapView::fit(&[], 3.5), w);
    }

    #[test]
    fn land_data_parses() {
        let land = super::world_land();
        assert!(land.len() > 100);
        let verts: usize = land.iter().map(|p| p.verts.len()).sum();
        assert!(verts > 4000);
        assert!(land.iter().all(|p| !p.tris.is_empty()));
    }
}

/// The circuit icon: two rings joined by a link. `detailed` (side bar): a relay node on
/// the link and short leads to an entry and an exit point on either side, like a path
/// through the network. `size` is the width of the plain version.
pub fn paint_circuit_icon(p: &egui::Painter, c: egui::Pos2, size: f32, col: Color32, detailed: bool) {
    let k = size / 14.0;
    let st = Stroke::new((1.4 * k).max(1.1), col);
    let (r, dx) = (2.7 * k, 3.9 * k);
    let a = egui::pos2(c.x - dx, c.y);
    let b = egui::pos2(c.x + dx, c.y);
    p.circle_stroke(a, r, st);
    p.circle_stroke(b, r, st);
    p.line_segment([egui::pos2(a.x + r, c.y), egui::pos2(b.x - r, c.y)], st);
    if detailed {
        // Relay node in the middle of the link.
        let d = 1.5 * k;
        let pts = vec![egui::pos2(c.x, c.y - d), egui::pos2(c.x + d, c.y), egui::pos2(c.x, c.y + d), egui::pos2(c.x - d, c.y)];
        p.add(egui::Shape::convex_polygon(pts, col, Stroke::NONE));
        // Leads out of both rings to small end points (entry below left, exit above right).
        let lead = 2.6 * k;
        let e1 = egui::pos2(a.x - r - lead * 0.6, c.y + lead);
        let e2 = egui::pos2(b.x + r + lead * 0.6, c.y - lead);
        p.line_segment([egui::pos2(a.x - r * 0.7, c.y + r * 0.7), e1], st);
        p.line_segment([egui::pos2(b.x + r * 0.7, c.y - r * 0.7), e2], st);
        p.circle_filled(e1, 1.2 * k, col);
        p.circle_filled(e2, 1.2 * k, col);
    }
}

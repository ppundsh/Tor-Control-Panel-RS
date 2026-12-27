//! Address book page: name, address, note, .onion alternative, group and preferred exit
//! country per entry; site icons, status checks, drag to reorder, click to open.

use crate::theme_win11::FluentPalette;
use crate::widgets::{
    fluent_button, fluent_card, fluent_card_divider, fluent_flat_text_button,
    fluent_flat_text_button_sized, fluent_primary_button, fluent_subcard_divider,
    fluent_text_edit,
};
use crate::widgets::HelpHint;
use egui::{Color32, Id, RichText, Ui};
use std::collections::{HashMap, HashSet};
use tcp_core::config::{AppConfig, Bookmark, BookmarkOpen};
use tcp_core::favicon::{check_onion, host_of, is_onion, onion_id, OnionCheck};

pub enum BookmarkAction {
    Save,
    /// Open the entry at this index.
    Open(usize),
    /// Download the icon of `host` now, from `fetch` (its .onion when it has one).
    DownloadIcon { host: String, fetch: String },
    /// Copy text (kept out of clipboard history).
    Copy(String),
    /// Check the status of these entries.
    CheckStatus(Vec<usize>),
    /// Go to the client authorization keys.
    GoOnionAuth,
}

/// Status of a site, from a descriptor fetch (.onion) or a request through Tor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BmStatus {
    Checking,
    OnionOnline,
    OnionOffline(String),
    Reachable(u16),
    BlocksTor(u16),
    Failed(String),
    /// The onion service needs a client authorization key (none set / wrong key).
    AuthMissing,
    AuthWrong,
}

pub struct BookmarksViewParams<'a> {
    pub cfg: &'a mut AppConfig,
    /// Host → icon texture (hosts without one show a letter).
    pub icons: &'a HashMap<String, egui::TextureHandle>,
    /// Icons cannot be fetched right now (Tor not connected).
    pub icons_waiting: bool,
    /// Host → last status check.
    pub status: &'a HashMap<String, BmStatus>,
    /// Host → .onion address announced by the site (Onion-Location).
    pub onion_hints: &'a HashMap<String, String>,
    /// Onion service ids with a client authorization key.
    pub auth_ids: &'a HashSet<String>,
    pub tor_running: bool,
}

/// Drag payload for reordering whole groups (the group name).
struct GroupDrag(String);

#[derive(Clone, Default)]
struct Draft {
    /// `None` = new entry.
    index: Option<usize>,
    b: Bookmark,
    /// Result of "Find the official .onion": text and whether it went well.
    detect: Option<(String, bool)>,
}

/// Temp data keys: an address to look up through Tor, and its answer
/// `(address, Ok(Some(onion)) | Ok(None) | Err(reason))`.
pub const DETECT_REQ: &str = "bookmark_detect_req";
pub const DETECT_RESULT: &str = "bookmark_detect_result";

/// Forgets what the page keeps about entries (the address book was locked).
pub fn forget_ui_state(ctx: &egui::Context) {
    ctx.data_mut(|d| {
        d.remove::<Draft>(Id::new("bookmark_draft"));
        d.remove::<String>(Id::new("bookmark_search"));
        d.remove::<(String, Result<Option<String>, String>)>(Id::new(DETECT_RESULT));
        d.remove::<String>(Id::new(DETECT_REQ));
    });
}

/// Puts the cursor in the master password field of the locked page (the tray menu
/// starts unlocking this way).
pub fn focus_unlock(ctx: &egui::Context) {
    ctx.data_mut(|d| d.insert_temp(Id::new("bm_unlock").with("focus"), true));
}

/// Master password (then Windows verification) or a security key; shared by the locked
/// page and General › Address book. With the password field empty, the button opens
/// with a security key.
fn unlock_controls(ui: &mut Ui, palette: &FluentPalette, id: Id) {
    use crate::app::book_lock::{request, ui_state, LockRequest};
    let st = ui_state(ui.ctx());
    let keys = !st.keys.is_empty() && st.keys_supported;
    let pw_id = id.with("pw");
    let mut pw: String = ui.ctx().data(|d| d.get_temp(pw_id)).unwrap_or_default();
    let mut go = None;
    ui.add_enabled_ui(!st.busy, |ui| {
        ui.horizontal(|ui| {
            if st.has_password {
                let r = fluent_text_edit(ui, palette, &mut pw, crate::i18n::tr("lock.password"), true, 260.0);
                if ui.ctx().data_mut(|d| d.remove_temp::<bool>(id.with("focus"))).is_some() {
                    r.request_focus();
                }
                if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) && !pw.is_empty() {
                    go = Some(true);
                }
                ui.add_space(8.0);
            }
            let use_key = pw.is_empty() && keys;
            let (label, width) = if use_key { (crate::i18n::tr("lock.use_key"), 150.0) } else { (crate::i18n::tr("lock.unlock"), 110.0) };
            ui.add_enabled_ui(use_key || !pw.is_empty(), |ui| {
                if fluent_primary_button(ui, palette, id.with("go"), label, width).clicked() {
                    go = Some(!use_key);
                }
            });
        });
    });
    match go {
        Some(true) => request(ui.ctx(), LockRequest::UnlockPassword(zeroize::Zeroizing::new(std::mem::take(&mut pw)))),
        Some(false) => request(ui.ctx(), LockRequest::UnlockKey),
        None => {}
    }
    ui.ctx().data_mut(|d| d.insert_temp(pw_id, pw.clone()));
    use zeroize::Zeroize;
    pw.zeroize();
}

/// "Waiting…" or the last result of a lock request.
fn lock_status(ui: &mut Ui, palette: &FluentPalette) {
    let st = crate::app::book_lock::ui_state(ui.ctx());
    if st.busy {
        ui.label(RichText::new(crate::i18n::tr("lock.waiting")).size(12.0).color(palette.text_secondary));
    } else if let Some((msg, ok)) = &st.message {
        ui.add(egui::Label::new(RichText::new(msg).size(12.0).color(if *ok { palette.status_ok } else { palette.status_warn })).wrap());
    }
}

/// [`lock_status`] in a settings card, where it starts with the row titles.
fn row_lock_status(ui: &mut Ui, palette: &FluentPalette) {
    row_inset(ui, |ui| lock_status(ui, palette));
}

/// Contents that start where the titles of the settings rows start.
fn row_inset(ui: &mut Ui, add: impl FnOnce(&mut Ui)) {
    egui::Frame::NONE
        .inner_margin(egui::Margin { left: crate::widgets::ROW_TEXT_INSET as i8, right: 0, top: 0, bottom: 0 })
        .show(ui, |ui| {
            ui.vertical(add);
        });
}

/// The page while the address book is locked.
pub fn render_locked(ui: &mut Ui, palette: &FluentPalette) {
    ui.heading(RichText::new(crate::i18n::tr("bookmarks.title")).size(22.0).strong());
    ui.add_space(6.0);
    fluent_card(ui, palette, |ui| {
        ui.label(RichText::new(crate::i18n::tr("lock.locked_title")).size(15.0).strong());
        ui.add(egui::Label::new(RichText::new(crate::i18n::tr("lock.locked_desc")).size(12.5).color(palette.text_secondary)).wrap());
        ui.add_space(8.0);
        unlock_controls(ui, palette, Id::new("bm_unlock"));
        lock_status(ui, palette);
    });
}

/// "Reset the address book" with its confirmation (when it cannot be opened).
fn reset_button(ui: &mut Ui, palette: &FluentPalette, busy: bool) {
    use crate::app::book_lock::{request, LockRequest};
    let reset_id = Id::new("bm_reset_confirm");
    ui.add_enabled_ui(!busy, |ui| {
        if fluent_flat_text_button(ui, palette, Id::new("bm_reset"), None, crate::i18n::tr("lock.forgot")).clicked() {
            ui.ctx().data_mut(|d| d.insert_temp(reset_id, true));
        }
    });
    if ui.ctx().data(|d| d.get_temp::<bool>(reset_id)).unwrap_or(false) {
        if let Some(yes) = crate::widgets::fluent_confirm_dialog(
            ui.ctx(),
            palette,
            Id::new("bm_reset_dialog"),
            crate::i18n::tr("lock.reset_title"),
            crate::i18n::tr("lock.reset_body"),
            crate::i18n::tr("lock.reset_confirm"),
            crate::i18n::tr("bookmarks.cancel"),
        ) {
            ui.ctx().data_mut(|d| d.remove::<bool>(reset_id));
            if yes {
                request(ui.ctx(), LockRequest::Reset);
            }
        }
    }
}

fn letter_icon(ui: &mut Ui, name: &str, size: f32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    let c = name.chars().find(|c| c.is_alphanumeric()).unwrap_or('?');
    let hue = (c as u32 % 12) as f32 / 12.0;
    let bg: Color32 = egui::ecolor::Hsva::new(hue, 0.45, 0.55, 1.0).into();
    ui.painter().rect_filled(rect, egui::CornerRadius::same(6), bg);
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        c.to_uppercase().to_string(),
        egui::FontId::proportional(size * 0.55),
        Color32::WHITE,
    );
}

/// Address with the start and end of an onion id emphasised (what to compare against a
/// trusted source; look-alike addresses usually share only the first characters). The
/// middle of the id is left out when the space asks for it.
fn address_label(ui: &mut Ui, palette: &FluentPalette, address: &str) {
    address_label_sized(ui, palette, address, 12.0, palette.accent);
}

/// [`address_label`] of another size; `plain` is the colour of an address without an id.
fn address_label_sized(ui: &mut Ui, palette: &FluentPalette, address: &str, size: f32, plain: Color32) {
    const ENDS: crate::ident::Ends = crate::ident::Ends { head: 8, tail: 6, mark_tail: true };
    let host = host_of(address).unwrap_or_default();
    let found = onion_id(&host).and_then(|id| address.to_ascii_lowercase().find(&id).map(|at| at..at + id.len()));
    let Some(id) = found else {
        ui.add(egui::Label::new(RichText::new(address).size(size).color(plain)).wrap().selectable(false));
        return;
    };
    let mono = egui::FontId::monospace(size);
    let shown = crate::ident::fit(address, &[id], ENDS, ui.available_width(), |s| {
        ui.painter().layout_no_wrap(s.to_owned(), mono.clone(), Color32::WHITE).size().x
    });
    let job = crate::ident::job(&shown, &mono, palette.text_secondary, palette.accent);
    ui.add(egui::Label::new(job).wrap().selectable(false));
}

fn onion_problem(host: &str) -> Option<&'static str> {
    if !is_onion(host) {
        return None;
    }
    match check_onion(host) {
        OnionCheck::Valid => None,
        OnionCheck::V2Retired => Some(crate::i18n::tr("bookmarks.onion_v2")),
        OnionCheck::Malformed => Some(crate::i18n::tr("bookmarks.onion_malformed")),
        OnionCheck::BadChecksum => Some(crate::i18n::tr("bookmarks.onion_checksum")),
    }
}

fn status_label(ui: &mut Ui, palette: &FluentPalette, st: &BmStatus) {
    let (txt, col) = match st {
        BmStatus::Checking => (crate::i18n::tr("bookmarks.st_checking").to_string(), palette.text_secondary),
        BmStatus::OnionOnline => (crate::i18n::tr("bookmarks.st_onion_online").to_string(), palette.status_ok),
        BmStatus::OnionOffline(r) => (crate::trf!("bookmarks.st_onion_offline", reason = r), palette.status_warn),
        BmStatus::Reachable(c) => (crate::trf!("bookmarks.st_reachable", code = c), palette.status_ok),
        BmStatus::BlocksTor(c) => (crate::trf!("bookmarks.st_blocks_tor", code = c), palette.status_warn),
        BmStatus::Failed(e) => (crate::trf!("bookmarks.st_failed", e = e), palette.status_warn),
        BmStatus::AuthMissing => (crate::i18n::tr("bookmarks.st_auth_missing").to_string(), palette.status_warn),
        BmStatus::AuthWrong => (crate::i18n::tr("bookmarks.st_auth_wrong").to_string(), palette.status_warn),
    };
    ui.label(RichText::new(format!("● {txt}")).size(11.5).color(col));
}

pub fn render(ui: &mut Ui, palette: &FluentPalette, p: BookmarksViewParams<'_>) -> Option<BookmarkAction> {
    let mut action = None;
    let BookmarksViewParams { cfg, icons, icons_waiting, status, onion_hints, auth_ids, tor_running } = p;
    let draft_id = Id::new("bookmark_draft");
    let search_id = Id::new("bookmark_search");
    let collapsed_id = Id::new("bookmark_collapsed_groups");
    // Written by the title bar's search field.
    let search = ui.ctx().data(|d| d.get_temp::<String>(search_id)).unwrap_or_default();
    // Folded groups are kept with the other fold states ("bm:<group>"), so they stay
    // folded after a restart.
    let mut collapsed: HashSet<String> = ui.ctx().data(|d| d.get_temp(collapsed_id)).unwrap_or_else(|| {
        crate::widgets::ui_folds(ui.ctx())
            .into_iter()
            .filter_map(|(k, closed)| k.strip_prefix("bm:").filter(|_| closed).map(str::to_string))
            .collect()
    });
    let collapsed_before = collapsed.clone();

    ui.heading(RichText::new(crate::i18n::tr("bookmarks.title")).size(22.0).strong());
    ui.add_space(6.0);

    // Action bar (matches Hidden Services: borderless flat buttons outside the cards).
    crate::reflow::wrapped(ui, |ui| {
        ui.spacing_mut().item_spacing.x = 10.0;
        if fluent_flat_text_button_sized(
            ui,
            palette,
            Id::new("bm_add"),
            Some("+"),
            crate::i18n::tr("bookmarks.add"),
            14.5,
        )
        .clicked()
        {
            ui.ctx().data_mut(|d| d.insert_temp(draft_id, Draft::default()));
        }
        let can_check = tor_running && !cfg.bookmarks.is_empty();
        let n = cfg.bookmarks.len();
        crate::widgets::row_group(ui, Id::new("bm_check_all_grp"), |ui| {
            ui.add_enabled_ui(can_check, |ui| {
                if fluent_flat_text_button_sized(
                    ui,
                    palette,
                    Id::new("bm_check_all"),
                    Some("🔎"),
                    crate::i18n::tr("bookmarks.check_all"),
                    14.5,
                )
                .on_hover_text(crate::i18n::tr("bookmarks.check_hint"))
                .clicked()
                {
                    action = Some(BookmarkAction::CheckStatus((0..n).collect()));
                }
            });
        });
        if matches!(cfg.book_lock, tcp_core::vault::BookLock::Open(_))
            && fluent_flat_text_button_sized(ui, palette, Id::new("bm_lock_now"), Some("🔒"), crate::i18n::tr("lock.lock_now"), 14.5)
                .on_hover_text(crate::i18n::tr("lock.lock_hint"))
                .clicked()
        {
            crate::app::book_lock::request(ui.ctx(), crate::app::book_lock::LockRequest::Lock);
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(
                RichText::new(crate::trf!("bookmarks.count", n = n))
                    .size(12.5)
                    .color(palette.text_secondary),
            );
            if icons_waiting && cfg.bookmark_icons_auto {
                ui.label(
                    RichText::new(crate::i18n::tr("bookmarks.icons_waiting"))
                        .size(12.0)
                        .color(palette.text_secondary),
                );
            }
        });
    });
    ui.add_space(8.0);

    if cfg.bookmarks.is_empty() {
        fluent_card(ui, palette, |ui| {
            ui.label(
                RichText::new(crate::i18n::tr("bookmarks.empty"))
                    .size(12.5)
                    .color(palette.text_secondary),
            );
        });
    } else {
        let filter = search.trim().to_lowercase();
        let filtering = !filter.is_empty();
        let matches = |b: &Bookmark| {
            !filtering
                || b.name.to_lowercase().contains(&filter)
                || b.address.to_lowercase().contains(&filter)
                || b.onion.to_lowercase().contains(&filter)
                || b.note.to_lowercase().contains(&filter)
                || b.group.to_lowercase().contains(&filter)
        };
        // Groups in order of first appearance.
        let mut groups: Vec<String> = Vec::new();
        for b in cfg.bookmarks.iter() {
            if !groups.contains(&b.group) {
                groups.push(b.group.clone());
            }
        }
        let mut move_req: Option<(usize, usize, String)> = None;
        let mut group_move: Option<(String, String, bool)> = None;
        let mut delete: Option<usize> = None;
        let mut set_onion: Option<(usize, String)> = None;
        let mut shown_groups = 0usize;

        for g in &groups {
            let members: Vec<usize> = (0..cfg.bookmarks.len())
                .filter(|&i| cfg.bookmarks[i].group == *g && matches(&cfg.bookmarks[i]))
                .collect();
            if members.is_empty() {
                continue;
            }
            if shown_groups > 0 {
                ui.add_space(10.0);
            }
            shown_groups += 1;

            let open = if filtering { true } else { !collapsed.contains(g) };
            let title = if g.is_empty() {
                crate::i18n::tr("bookmarks.ungrouped").to_string()
            } else {
                g.clone()
            };
            let gid = Id::new(("bm_ghead", g.as_str()));
            let fold_id = Id::new(("bm_gfold", g.as_str()));
            let body_t = crate::widgets::fold_anim_progress(ui.ctx(), fold_id, open);
            let visual_open = open || body_t > 0.01;
            let exp_t = crate::motion::spring_bool(ui.ctx(), fold_id.with("exp"), open);

            let card_rect = ui
                .scope(|ui| {
                    fluent_card(ui, palette, |ui| {
                        let hdr_rect_id = gid.with("hdr_rect");
                let prev_hdr = ui.ctx().data(|d| d.get_temp::<egui::Rect>(hdr_rect_id));
                let sense = if filtering {
                    egui::Sense::click()
                } else {
                    egui::Sense::click_and_drag()
                };
                let head = prev_hdr.map(|r| ui.interact(r, gid, sense));
                if !filtering && head.as_ref().is_some_and(egui::Response::drag_started) {
                    egui::DragAndDrop::set_payload(ui.ctx(), GroupDrag(g.clone()));
                }
                let dragging_me = head.as_ref().is_some_and(egui::Response::dragged)
                    && egui::DragAndDrop::has_payload_of_type::<GroupDrag>(ui.ctx());
                let hov_t = crate::motion::animate_bool_ease_in_out(
                    ui.ctx(),
                    gid.with("hov"),
                    head.as_ref().is_some_and(egui::Response::hovered) || dragging_me,
                );
                let bg_slot = ui.painter().add(egui::Shape::Noop);
                let hdr_row = ui.horizontal(|ui| {
                    ui.set_min_height(28.0);
                    ui.label(
                        RichText::new(&title)
                            .size(15.0)
                            .strong()
                            .color(palette.text_primary),
                    );
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(members.len().to_string())
                            .size(12.5)
                            .color(palette.text_secondary),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let (chev, _) =
                            ui.allocate_exact_size(egui::vec2(28.0, 20.0), egui::Sense::hover());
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
                    });
                });
                let hdr_rect = hdr_row.response.rect;
                let div_y = hdr_rect.bottom() + 10.0;
                let full_hdr_rect = egui::Rect::from_min_max(
                    egui::pos2(hdr_rect.left() - 14.0, hdr_rect.top() - 14.0),
                    egui::pos2(
                        hdr_rect.right() + 14.0,
                        if visual_open { div_y } else { hdr_rect.bottom() + 14.0 },
                    ),
                );
                ui.ctx().data_mut(|d| d.insert_temp(hdr_rect_id, full_hdr_rect));
                if hov_t > 0.01 {
                    let a = (if palette.dark { 14.0 } else { 12.0 }) * hov_t;
                    let col = if palette.dark {
                        crate::theme_win11::rgba(255, 255, 255, a as u8)
                    } else {
                        crate::theme_win11::rgba(0, 0, 0, a as u8)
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
                        .set(bg_slot, egui::Shape::rect_filled(full_hdr_rect, cr, col));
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
                        egui::Stroke::new(2.0_f32, cut_col),
                    );
                }
                if let Some(h) = head {
                    let _ = if dragging_me {
                        h.clone().on_hover_cursor(egui::CursorIcon::Grabbing)
                    } else {
                        h.clone().on_hover_cursor(egui::CursorIcon::PointingHand)
                    };
                    if !filtering && h.clicked() {
                        if open {
                            collapsed.insert(g.clone());
                        } else {
                            collapsed.remove(g);
                        }
                    }
                }
                if dragging_me {
                    if let Some(pos) = ui.ctx().pointer_interact_pos() {
                        egui::Area::new(Id::new("bm_gdrag_ghost"))
                            .order(egui::Order::Tooltip)
                            .fixed_pos(pos + egui::vec2(14.0, 4.0))
                            .interactable(false)
                            .show(ui.ctx(), |ui| {
                                egui::Frame::popup(ui.style()).show(ui, |ui| {
                                    ui.label(RichText::new(&title).size(13.0));
                                });
                            });
                    }
                }
                // Dropping a bookmark entry on a group header moves it to the end of that group.
                let pointer_in_hdr = ui
                    .input(|i| i.pointer.interact_pos())
                    .is_some_and(|p| full_hdr_rect.contains(p));
                if pointer_in_hdr {
                    if let Some(src) = egui::DragAndDrop::payload::<usize>(ui.ctx()) {
                        ui.painter().hline(
                            full_hdr_rect.x_range(),
                            div_y + 1.0,
                            egui::Stroke::new(2.0_f32, palette.accent),
                        );
                        if ui.input(|i| i.pointer.any_released()) {
                            let last = *members.last().unwrap_or(&0);
                            move_req = Some((*src, last + 1, g.clone()));
                            egui::DragAndDrop::clear_payload(ui.ctx());
                        }
                    }
                }
                if body_t > 0.01 {
                    ui.add_space((16.0 - ui.spacing().item_spacing.y).max(4.0) * body_t);
                }

                crate::widgets::animated_fold_body(ui, fold_id, open, |ui| {
                    ui.add_space(8.0);
                    for (mi, &idx) in members.iter().enumerate() {
                        let b = &cfg.bookmarks[idx];
                        let host = host_of(b.primary()).unwrap_or_default();
                        let alt_host = host_of(&b.onion).unwrap_or_default();
                        let row_h_id = Id::new(("bm_row_h", idx));
                        let prev_row_h = ui
                            .ctx()
                            .data(|d| d.get_temp::<f32>(row_h_id))
                            .unwrap_or(32.0)
                            .max(32.0);
                        let row = ui.scope_builder(
                            egui::UiBuilder::new().sense(egui::Sense::hover()),
                            |ui| {
                                let mut content_h = 32.0_f32;
                                let drag_id = Id::new(("bm_drag", idx));
                                let dragging_me = !filtering
                                    && egui::DragAndDrop::payload::<usize>(ui.ctx())
                                        .is_some_and(|p| *p == idx);
                                if dragging_me {
                                    ui.multiply_opacity(0.45);
                                }
                                ui.horizontal(|ui| {
                                    let icon_slot = ui.allocate_ui_with_layout(
                                        egui::vec2(28.0, prev_row_h),
                                        egui::Layout::centered_and_justified(egui::Direction::LeftToRight),
                                        |ui| {
                                            if let Some(tex) = icons.get(&host) {
                                                ui.add(
                                                    egui::Image::new((tex.id(), egui::vec2(28.0, 28.0)))
                                                        .corner_radius(6),
                                                );
                                            } else {
                                                letter_icon(
                                                    ui,
                                                    if b.name.is_empty() { &host } else { &b.name },
                                                    28.0,
                                                );
                                            }
                                        },
                                    );
                                    if !filtering {
                                        let drag_resp = ui.interact(
                                            icon_slot.response.rect,
                                            drag_id,
                                            egui::Sense::drag(),
                                        );
                                        if drag_resp.drag_started() {
                                            egui::DragAndDrop::set_payload(ui.ctx(), idx);
                                        }
                                        let _ = if dragging_me {
                                            drag_resp.on_hover_cursor(egui::CursorIcon::Grabbing)
                                        } else {
                                            drag_resp
                                                .on_hover_text(crate::i18n::tr("bookmarks.drag"))
                                                .on_hover_cursor(egui::CursorIcon::Grab)
                                        };
                                    }
                                    if dragging_me {
                                        if let Some(pos) = ui.ctx().pointer_interact_pos() {
                                            egui::Area::new(Id::new("bm_entry_drag_ghost"))
                                                .order(egui::Order::Tooltip)
                                                .fixed_pos(pos + egui::vec2(14.0, 10.0))
                                                .interactable(false)
                                                .show(ui.ctx(), |ui| {
                                                    ui.multiply_opacity(0.75);
                                                    egui::Frame::NONE
                                                        .fill(palette.bg_card)
                                                        .stroke(egui::Stroke::new(
                                                            1.0_f32,
                                                            palette.accent.gamma_multiply(0.85),
                                                        ))
                                                        .corner_radius(egui::CornerRadius::same(8))
                                                        .inner_margin(egui::Margin::symmetric(10, 7))
                                                        .show(ui, |ui| {
                                                            ui.set_max_width(280.0);
                                                            ui.horizontal(|ui| {
                                                                if let Some(tex) = icons.get(&host) {
                                                                    ui.add(
                                                                        egui::Image::new((
                                                                            tex.id(),
                                                                            egui::vec2(22.0, 22.0),
                                                                        ))
                                                                        .corner_radius(5),
                                                                    );
                                                                } else {
                                                                    letter_icon(
                                                                        ui,
                                                                        if b.name.is_empty() {
                                                                            &host
                                                                        } else {
                                                                            &b.name
                                                                        },
                                                                        22.0,
                                                                    );
                                                                }
                                                                ui.add_space(4.0);
                                                                ui.vertical(|ui| {
                                                                    ui.set_max_width(236.0);
                                                                    ui.spacing_mut().item_spacing.y = 1.0;
                                                                    let title = if b.name.is_empty() {
                                                                        b.primary().to_string()
                                                                    } else {
                                                                        b.name.clone()
                                                                    };
                                                                    ui.horizontal(|ui| {
                                                                        ui.add(
                                                                            egui::Label::new(
                                                                                RichText::new(title)
                                                                                    .size(12.5)
                                                                                    .strong()
                                                                                    .color(palette.text_primary),
                                                                            )
                                                                            .truncate(),
                                                                        );
                                                                        if is_onion(&host) || !b.onion.is_empty() {
                                                                            ui.label(RichText::new("🧅").size(10.5));
                                                                        }
                                                                    });
                                                                    if is_onion(&host) {
                                                                        address_label_sized(ui, palette, &b.address, 10.5, palette.text_secondary);
                                                                    } else if !b.address.is_empty() {
                                                                        ui.add(
                                                                            egui::Label::new(
                                                                                RichText::new(&b.address)
                                                                                    .size(10.5)
                                                                                    .color(palette.text_secondary),
                                                                            )
                                                                            .truncate(),
                                                                        );
                                                                    }
                                                                    if !b.onion.is_empty() {
                                                                        address_label_sized(ui, palette, &b.onion, 10.5, palette.text_secondary);
                                                                    }
                                                                    if !b.note.is_empty() {
                                                                        ui.add(
                                                                            egui::Label::new(
                                                                                RichText::new(&b.note)
                                                                                    .size(10.5)
                                                                                    .color(palette.text_secondary),
                                                                            )
                                                                            .truncate(),
                                                                        );
                                                                    }
                                                                });
                                                            });
                                                        });
                                                });
                                        }
                                    }
                                    ui.add_space(4.0);
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            let narrow = ui.available_width() < 700.0;
                                            let mut buttons = |ui: &mut Ui| {
                                                ui.spacing_mut().item_spacing.x = 2.0;
                                                if bm_icon_button(
                                                    ui,
                                                    palette,
                                                    Id::new(("bm_del", idx)),
                                                    "🗑",
                                                    crate::i18n::tr("bookmarks.delete"),
                                                )
                                                .clicked()
                                                {
                                                    delete = Some(idx);
                                                }
                                                if bm_icon_button(
                                                    ui,
                                                    palette,
                                                    Id::new(("bm_edit", idx)),
                                                    "✏",
                                                    crate::i18n::tr("bookmarks.edit"),
                                                )
                                                .clicked()
                                                {
                                                    ui.ctx().data_mut(|d| {
                                                        d.insert_temp(
                                                            draft_id,
                                                            Draft {
                                                                index: Some(idx),
                                                                b: b.clone(),
                                                                detect: None,
                                                            },
                                                        )
                                                    });
                                                }
                                                if bm_icon_button(
                                                    ui,
                                                    palette,
                                                    Id::new(("bm_copy", idx)),
                                                    "📋",
                                                    crate::i18n::tr("bookmarks.copy"),
                                                )
                                                .clicked()
                                                {
                                                    let src = if b.onion.is_empty() {
                                                        b.address.as_str()
                                                    } else {
                                                        b.onion.as_str()
                                                    };
                                                    action = Some(BookmarkAction::Copy(
                                                        tcp_core::favicon::open_url(src)
                                                            .unwrap_or_else(|| src.to_string()),
                                                    ));
                                                }
                                                ui.add_enabled_ui(tor_running, |ui| {
                                                    if bm_icon_button(
                                                        ui,
                                                        palette,
                                                        Id::new(("bm_check", idx)),
                                                        "🔎",
                                                        crate::i18n::tr("bookmarks.check_one"),
                                                    )
                                                    .clicked()
                                                    {
                                                        action = Some(BookmarkAction::CheckStatus(
                                                            vec![idx],
                                                        ));
                                                    }
                                                });
                                                let auth_needed =
                                                    [status.get(&host), status.get(&alt_host)]
                                                        .into_iter()
                                                        .flatten()
                                                        .any(|st| {
                                                            matches!(
                                                                st,
                                                                BmStatus::AuthMissing
                                                                    | BmStatus::AuthWrong
                                                            )
                                                        });
                                                if auth_needed
                                                    && fluent_flat_text_button(
                                                        ui,
                                                        palette,
                                                        Id::new(("bm_auth", idx)),
                                                        Some("🔑"),
                                                        crate::i18n::tr("bookmarks.go_auth"),
                                                    )
                                                    .clicked()
                                                {
                                                    action = Some(BookmarkAction::GoOnionAuth);
                                                }
                                            };
                                            let btns_w = if narrow {
                                                BUTTONS_PER_ROW as f32 * BUTTON_SLOT_W
                                            } else {
                                                let auth_needed = [status.get(&host), status.get(&alt_host)]
                                                    .into_iter()
                                                    .flatten()
                                                    .any(|st| matches!(st, BmStatus::AuthMissing | BmStatus::AuthWrong));
                                                if auth_needed {
                                                    4.0 * BUTTON_SLOT_W + 76.0
                                                } else {
                                                    4.0 * BUTTON_SLOT_W + 8.0
                                                }
                                            };
                                            ui.allocate_ui_with_layout(
                                                egui::vec2(btns_w, prev_row_h),
                                                if narrow {
                                                    egui::Layout::right_to_left(egui::Align::Center).with_main_wrap(true)
                                                } else {
                                                    egui::Layout::right_to_left(egui::Align::Center)
                                                },
                                                |ui| buttons(ui),
                                            );
                                            ui.add_space(8.0);
                                            let content_resp = ui.with_layout(
                                                egui::Layout::top_down(egui::Align::Min),
                                                |ui| {
                                                    ui.set_max_width(ui.available_width());
                                                    // 1. Title & status row (non-clickable)
                                                    crate::reflow::wrapped(ui, |ui| {
                                                        let title = if b.name.is_empty() {
                                                            b.primary().to_string()
                                                        } else {
                                                            b.name.clone()
                                                        };
                                                        ui.label(
                                                            RichText::new(title)
                                                                .size(14.0)
                                                                .strong()
                                                                .color(palette.text_primary),
                                                        );
                                                        if is_onion(&host) || !b.onion.is_empty() {
                                                            ui.label(
                                                                RichText::new("🧅").size(12.0),
                                                            )
                                                            .on_hover_text(crate::i18n::tr(
                                                                "bookmarks.badge_onion",
                                                            ));
                                                        }
                                                        let auth = onion_id(&host)
                                                            .into_iter()
                                                            .chain(onion_id(&alt_host))
                                                            .any(|id| auth_ids.contains(&id));
                                                        if auth {
                                                            ui.label(
                                                                RichText::new("🔑").size(12.0),
                                                            )
                                                            .on_hover_text(crate::i18n::tr(
                                                                "bookmarks.badge_auth",
                                                            ));
                                                        }
                                                        if !b.exit_country.is_empty() {
                                                            crate::widgets::row_group(ui, Id::new(("bm_exit_badge", idx)), |ui| {
                                                                crate::views::icons::draw_country_flag(
                                                                    ui,
                                                                    &b.exit_country,
                                                                );
                                                                ui.label(
                                                                    RichText::new(crate::i18n::tr(
                                                                        "bookmarks.badge_exit",
                                                                    ))
                                                                    .size(11.0)
                                                                    .color(palette.text_secondary),
                                                                );
                                                            });
                                                        }
                                                        if let Some(st) = status
                                                            .get(&host)
                                                            .or_else(|| status.get(&alt_host))
                                                        {
                                                            status_label(ui, palette, st);
                                                        }
                                                    });
                                                    // 2. Clickable URL region ONLY (tight rect, no tooltip)
                                                    if !b.address.is_empty() || !b.onion.is_empty() {
                                                        let url_bg_slot =
                                                            ui.painter().add(egui::Shape::Noop);
                                                        let url_scope = ui.vertical(|ui| {
                                                            ui.set_max_width(ui.available_width());
                                                            ui.style_mut()
                                                                .interaction
                                                                .selectable_labels = false;
                                                            ui.spacing_mut().item_spacing.y = 1.0;
                                                            if !b.address.is_empty() {
                                                                address_label(
                                                                    ui,
                                                                    palette,
                                                                    &b.address,
                                                                );
                                                            }
                                                            if !b.onion.is_empty() {
                                                                address_label(
                                                                    ui,
                                                                    palette,
                                                                    &b.onion,
                                                                );
                                                            }
                                                        });
                                                        let url_rect = url_scope
                                                            .response
                                                            .rect
                                                            .expand2(egui::vec2(5.0, 2.0));
                                                        let click = ui.interact(
                                                            url_rect,
                                                            Id::new(("bm_open", idx)),
                                                            egui::Sense::click(),
                                                        );
                                                        let url_hov_t =
                                                            crate::motion::animate_bool_ease_in_out(
                                                                ui.ctx(),
                                                                Id::new(("bm_open_h", idx)),
                                                                click.hovered(),
                                                            );
                                                        if url_hov_t > 0.01
                                                            && ui.is_rect_visible(url_rect)
                                                        {
                                                            let col = crate::theme_win11::rgba(
                                                                palette.bg_control_hover.r(),
                                                                palette.bg_control_hover.g(),
                                                                palette.bg_control_hover.b(),
                                                                (220.0 * url_hov_t) as u8,
                                                            );
                                                            ui.painter().set(
                                                                url_bg_slot,
                                                                egui::Shape::rect_filled(
                                                                    url_rect,
                                                                    egui::CornerRadius::same(4),
                                                                    col,
                                                                ),
                                                            );
                                                        }
                                                        if click.clicked() {
                                                            action =
                                                                Some(BookmarkAction::Open(idx));
                                                        }
                                                        let _ = click.on_hover_cursor(
                                                            egui::CursorIcon::PointingHand,
                                                        );
                                                    }
                                                    // 3. Warnings & notes below URL (non-clickable)
                                                    if let Some(problem) = onion_problem(&host)
                                                        .or_else(|| onion_problem(&alt_host))
                                                    {
                                                        ui.label(
                                                            RichText::new(format!("⚠ {problem}"))
                                                                .size(12.0)
                                                                .color(palette.status_warn),
                                                        );
                                                    }
                                                    if !b.note.is_empty() {
                                                        ui.add(
                                                            egui::Label::new(
                                                                RichText::new(&b.note)
                                                                    .size(12.0)
                                                                    .color(palette.text_secondary),
                                                            )
                                                            .wrap(),
                                                        );
                                                    }
                                                },
                                            );
                                            content_h = content_resp.response.rect.height().max(32.0);
                                        },
                                    );
                                });
                                if (content_h - prev_row_h).abs() > 0.5 {
                                    ui.ctx().request_repaint();
                                }
                                ui.ctx().data_mut(|d| d.insert_temp(row_h_id, content_h));
                                // Onion-Location: the site announced a .onion address.
                                if b.onion.is_empty() {
                                    if let Some(hint) = onion_hints.get(&host) {
                                        crate::reflow::wrapped_controls(ui, |ui| {
                                            ui.add_space(34.0);
                                            ui.label(
                                                RichText::new(crate::i18n::tr(
                                                    "bookmarks.onion_hint",
                                                ))
                                                .size(12.0)
                                                .color(palette.status_ok),
                                            );
                                            address_label(ui, palette, hint);
                                            if fluent_flat_text_button(
                                                ui,
                                                palette,
                                                Id::new(("bm_use_onion", idx)),
                                                Some("+"),
                                                crate::i18n::tr("bookmarks.onion_add"),
                                            )
                                            .clicked()
                                            {
                                                set_onion = Some((idx, hint.clone()));
                                            }
                                        });
                                    }
                                }
                            },
                        );
                        let resp = row.response;
                        if let (Some(pointer), Some(src)) = (
                            ui.input(|i| i.pointer.interact_pos()),
                            resp.dnd_hover_payload::<usize>(),
                        ) {
                            let rect = resp.rect;
                            let before = pointer.y < rect.center().y;
                            let y = if before { rect.top() - 2.0 } else { rect.bottom() + 2.0 };
                            if *src != idx {
                                ui.painter().hline(
                                    rect.x_range(),
                                    y,
                                    egui::Stroke::new(2.0_f32, palette.accent),
                                );
                            }
                            if let Some(src) = resp.dnd_release_payload::<usize>() {
                                let target = if before { idx } else { idx + 1 };
                                move_req = Some((*src, target, b.group.clone()));
                            }
                        }
                        if mi + 1 < members.len() {
                            ui.add_space(4.0);
                            fluent_subcard_divider(ui, palette);
                            ui.add_space(4.0);
                        }
                    }
                });
            });
                })
                .response
                .rect;

            // Dropping a GroupDrag anywhere on another parent group card reorders whole group cards.
            if ui
                .input(|i| i.pointer.interact_pos())
                .is_some_and(|p| card_rect.contains(p))
            {
                if let Some(src) = egui::DragAndDrop::payload::<GroupDrag>(ui.ctx()) {
                    if src.0 != *g {
                        let after = ui
                            .input(|i| i.pointer.interact_pos())
                            .is_some_and(|p| p.y > card_rect.center().y);
                        let y = if after {
                            card_rect.bottom() + 2.0
                        } else {
                            card_rect.top() - 2.0
                        };
                        ui.painter().hline(
                            card_rect.x_range(),
                            y,
                            egui::Stroke::new(2.0_f32, palette.accent),
                        );
                        if ui.input(|i| i.pointer.any_released()) {
                            group_move = Some((src.0.clone(), g.clone(), after));
                            egui::DragAndDrop::clear_payload(ui.ctx());
                        }
                    }
                }
            }
        }
        if let Some((from, to, group)) = move_req {
            if from < cfg.bookmarks.len() {
                let mut item = cfg.bookmarks.remove(from);
                item.group = group;
                let to = if to > from { to - 1 } else { to };
                cfg.bookmarks.insert(to.min(cfg.bookmarks.len()), item);
                action = Some(BookmarkAction::Save);
            }
        }
        if let Some((src, target, after)) = group_move {
            let (moving, mut rest): (Vec<Bookmark>, Vec<Bookmark>) =
                std::mem::take(&mut cfg.bookmarks).into_iter().partition(|b| b.group == src);
            let at = if after {
                rest.iter().rposition(|b| b.group == target).map(|i| i + 1)
            } else {
                rest.iter().position(|b| b.group == target)
            }
            .unwrap_or(rest.len());
            rest.splice(at..at, moving);
            cfg.bookmarks = rest;
            action = Some(BookmarkAction::Save);
        }
        if let Some((i, onion)) = set_onion {
            if let Some(b) = cfg.bookmarks.get_mut(i) {
                b.onion = onion;
                action = Some(BookmarkAction::Save);
            }
        }
        if let Some(i) = delete {
            if i < cfg.bookmarks.len() {
                cfg.bookmarks.remove(i);
                action = Some(BookmarkAction::Save);
            }
        }
    }
    ui.ctx().data_mut(|d| {
        d.insert_temp(search_id, search);
        d.insert_temp(collapsed_id, collapsed.clone());
    });
    if collapsed != collapsed_before {
        let mut folds = crate::widgets::ui_folds(ui.ctx());
        folds.retain(|k, _| !k.starts_with("bm:"));
        folds.extend(collapsed.iter().map(|g| (format!("bm:{g}"), true)));
        crate::widgets::set_ui_folds(ui.ctx(), folds);
    }

    // Add / edit dialog.
    if let Some(mut draft) = ui.ctx().data(|d| d.get_temp::<Draft>(draft_id)) {
        let mut close = false;
        let mut commit = false;
        let host = host_of(&draft.b.address);
        let alt = draft.b.onion.trim();
        let has_address = !draft.b.address.trim().is_empty();
        let alt_host = (!alt.is_empty()).then(|| host_of(alt)).flatten();
        let mut errors: Vec<&str> = Vec::new();
        if !draft.b.address.trim().is_empty()
            && (host.is_none() || tcp_core::favicon::open_url(&draft.b.address).is_none())
        {
            errors.push(crate::i18n::tr("bookmarks.invalid_address"));
        }
        if let Some(p) = host.as_deref().and_then(onion_problem) {
            errors.push(p);
        }
        if !alt.is_empty() {
            match &alt_host {
                Some(h) if is_onion(h) && tcp_core::favicon::open_url(alt).is_some() => {
                    if let Some(p) = onion_problem(h) {
                        errors.push(p);
                    }
                }
                _ => errors.push(crate::i18n::tr("bookmarks.alt_not_onion")),
            }
        }
        // Look-alike check: same first characters as another entry's onion id.
        let mut lookalike: Option<String> = None;
        for id in [host.as_deref().and_then(onion_id), alt_host.as_deref().and_then(onion_id)].into_iter().flatten() {
            for (i, other) in cfg.bookmarks.iter().enumerate() {
                if Some(i) == draft.index {
                    continue;
                }
                for oh in [host_of(&other.address), host_of(&other.onion)].into_iter().flatten() {
                    if let Some(oid) = onion_id(&oh) {
                        if oid != id && oid[..6] == id[..6] {
                            lookalike = Some(if other.name.is_empty() { other.primary().to_string() } else { other.name.clone() });
                        }
                    }
                }
            }
        }
        // A web address, a .onion address, or both.
        let ok = (has_address || alt_host.is_some()) && errors.is_empty();
        let existing_groups: Vec<String> = {
            let mut g: Vec<String> = cfg.bookmarks.iter().map(|b| b.group.clone()).filter(|g| !g.is_empty()).collect();
            g.sort();
            g.dedup();
            g
        };
        // The icon is keyed by the entry's main address; it is fetched from the .onion
        // address when there is a valid one.
        let icon_host = host_of(draft.b.primary());
        let icon_fetch = alt_host.clone().filter(|h| check_onion(h) == OnionCheck::Valid).or_else(|| icon_host.clone());
        let mut refetch = false;
        // Answer of a lookup started from this dialog.
        let detect_id = Id::new(DETECT_RESULT);
        if let Some((addr, res)) = ui.ctx().data(|d| d.get_temp::<(String, Result<Option<String>, String>)>(detect_id)) {
            if addr == draft.b.address.trim() {
                draft.detect = Some(match res {
                    Ok(Some(o)) => {
                        draft.b.onion = o;
                        (crate::i18n::tr("bookmarks.detect_found").to_string(), true)
                    }
                    Ok(None) => (crate::i18n::tr("bookmarks.detect_none").to_string(), false),
                    Err(e) => (crate::trf!("bookmarks.detect_failed", e = e), false),
                });
            }
            ui.ctx().data_mut(|d| d.remove::<(String, Result<Option<String>, String>)>(detect_id));
        }
        let mut detect_now: Option<String> = None;
        let title = if draft.index.is_some() { crate::i18n::tr("bookmarks.edit_title") } else { crate::i18n::tr("bookmarks.add_title") };
        crate::widgets::fluent_content_dialog(
            ui.ctx(),
            palette,
            Id::new("bm_dialog"),
            title,
            480.0,
            |ui| {
                let w = ui.available_width();
                ui.label(RichText::new(crate::i18n::tr("bookmarks.name")).size(13.0));
                fluent_text_edit(ui, palette, &mut draft.b.name, crate::i18n::tr("bookmarks.name_hint"), false, w);
                ui.add_space(6.0);
                ui.label(RichText::new(crate::i18n::tr("bookmarks.alt_onion")).size(13.0));
                fluent_text_edit(ui, palette, &mut draft.b.onion, crate::i18n::tr("bookmarks.alt_onion_hint"), false, w);
                ui.add_space(6.0);
                ui.label(RichText::new(crate::i18n::tr("bookmarks.address")).size(13.0));
                fluent_text_edit(ui, palette, &mut draft.b.address, "example.org", false, w);
                crate::reflow::wrapped(ui, |ui| {
                    let web = host.as_deref().is_some_and(|h| !is_onion(h));
                    ui.add_enabled_ui(web && tcp_core::favicon::open_url(&draft.b.address).is_some(), |ui| {
                        if fluent_flat_text_button(ui, palette, Id::new("bm_detect_onion"), Some("🧅"), crate::i18n::tr("bookmarks.detect_onion"))
                            .on_hover_text(crate::i18n::tr("bookmarks.detect_onion_hint"))
                            .clicked()
                        {
                            detect_now = Some(draft.b.address.trim().to_string());
                        }
                    });
                    if let Some((msg, ok)) = &draft.detect {
                        ui.label(RichText::new(msg).size(12.0).color(if *ok { palette.status_ok } else { palette.status_warn }));
                    }
                });
                ui.add_space(6.0);
                ui.label(RichText::new(crate::i18n::tr("bookmarks.group")).size(13.0));
                fluent_text_edit(ui, palette, &mut draft.b.group, crate::i18n::tr("bookmarks.group_hint"), false, w);
                if !existing_groups.is_empty() {
                    ui.add_space(6.0);
                    crate::reflow::wrapped(ui, |ui| {
                        ui.spacing_mut().item_spacing = egui::vec2(6.0, 6.0);
                        for g in &existing_groups {
                            if fluent_flat_text_button(ui, palette, Id::new(("bm_group_chip", g.as_str())), None, g).clicked() {
                                draft.b.group = g.clone();
                            }
                        }
                    });
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    crate::widgets::title_hint(ui, palette, crate::i18n::tr("bookmarks.exit_country"), 13.0, false, crate::i18n::tr("bookmarks.exit_country_hint"));
                });
                ui.horizontal(|ui| {
                    if fluent_text_edit(ui, palette, &mut draft.b.exit_country, crate::i18n::tr("bookmarks.exit_country_any"), false, 100.0).changed() {
                        draft.b.exit_country = draft.b.exit_country.chars().filter(|c| c.is_ascii_alphabetic()).take(2).collect::<String>().to_ascii_lowercase();
                    }
                    if draft.b.exit_country.len() == 2 {
                        crate::views::icons::draw_country_flag(ui, &draft.b.exit_country);
                        ui.label(RichText::new(crate::views::icons::country_name(&draft.b.exit_country)).size(12.5));
                    }
                });
                ui.add_space(6.0);
                ui.label(RichText::new(crate::i18n::tr("bookmarks.note")).size(13.0));
                fluent_text_edit(ui, palette, &mut draft.b.note, crate::i18n::tr("bookmarks.note_hint"), false, w);
                if let Some(h) = &icon_host {
                    ui.add_space(6.0);
                    ui.label(RichText::new(crate::i18n::tr("bookmarks.icon")).size(13.0));
                    ui.horizontal(|ui| {
                        if let Some(tex) = icons.get(h) {
                            ui.add(egui::Image::new((tex.id(), egui::vec2(28.0, 28.0))).corner_radius(6));
                        } else {
                            letter_icon(ui, if draft.b.name.is_empty() { h } else { &draft.b.name }, 28.0);
                        }
                        ui.add_space(6.0);
                        ui.add_enabled_ui(tor_running, |ui| {
                            if fluent_flat_text_button(ui, palette, Id::new("bm_dlg_refetch_icon"), Some("⬇"), crate::i18n::tr("bookmarks.download_icon"))
                                .on_hover_text(crate::i18n::tr(if tor_running { "bookmarks.download_icon_hint" } else { "bookmarks.icons_waiting" }))
                                .clicked()
                            {
                                refetch = true;
                            }
                        });
                    });
                }
                for e in &errors {
                    ui.add(egui::Label::new(RichText::new(format!("⚠ {e}")).size(12.0).color(palette.status_warn)).wrap());
                }
                if let Some(other) = &lookalike {
                    ui.add(
                        egui::Label::new(
                            RichText::new(crate::trf!("bookmarks.lookalike", other = other))
                                .size(12.0)
                                .color(palette.status_warn),
                        )
                        .wrap(),
                    );
                }
            },
            |ui| {
                ui.horizontal(|ui| {
                    ui.add_enabled_ui(ok, |ui| {
                        if fluent_primary_button(ui, palette, Id::new("bm_dlg_save"), crate::i18n::tr("bookmarks.save"), 120.0).clicked() {
                            commit = true;
                            close = true;
                        }
                    });
                    ui.add_space(8.0);
                    if fluent_button(ui, palette, Id::new("bm_dlg_cancel"), crate::i18n::tr("bookmarks.cancel"), 120.0).clicked() {
                        close = true;
                    }
                });
            },
        );
        if refetch {
            if let (Some(host), Some(fetch)) = (icon_host, icon_fetch) {
                action = Some(BookmarkAction::DownloadIcon { host, fetch });
            }
        }
        if let Some(addr) = detect_now {
            // The built-in list of official addresses answers without any request.
            if let Some(o) = tcp_core::favicon::known_onion(&addr) {
                draft.b.onion = o;
                draft.detect = Some((crate::i18n::tr("bookmarks.detect_known").to_string(), true));
            } else {
                draft.detect = Some((crate::i18n::tr("bookmarks.detect_running").to_string(), true));
                ui.ctx().data_mut(|d| d.insert_temp(Id::new(DETECT_REQ), addr));
            }
        }
        if commit {
            let mut entry = draft.b.clone();
            for f in [&mut entry.name, &mut entry.address, &mut entry.note, &mut entry.onion, &mut entry.group] {
                *f = f.trim().to_string();
            }
            match draft.index {
                Some(i) if i < cfg.bookmarks.len() => cfg.bookmarks[i] = entry,
                _ => cfg.bookmarks.push(entry),
            }
            action = Some(BookmarkAction::Save);
        }
        ui.ctx().data_mut(|d| {
            if close {
                d.remove::<Draft>(draft_id);
            } else {
                d.insert_temp(draft_id, draft);
            }
        });
    }
    action
}

/// Compact icon button used for bookmark row actions (`🗑`, `✏`, `📋`, `🔎`).
fn bm_icon_button(ui: &mut Ui, palette: &FluentPalette, id: Id, glyph: &str, tip: &str) -> egui::Response {
    ui.push_id(id, |ui| {
        let size = egui::vec2(28.0, 26.0);
        let (rect, resp) = ui.allocate_exact_size(size, egui::Sense::click());
        if ui.is_rect_visible(rect) {
            let p = ui.painter();
            if resp.hovered() && ui.is_enabled() {
                p.rect_filled(rect, egui::CornerRadius::same(5), palette.bg_control_hover);
            }
            let color = if ui.is_enabled() {
                palette.text_primary
            } else {
                palette.text_secondary
            };
            p.text(
                rect.center(),
                egui::Align2::CENTER_CENTER,
                glyph,
                egui::FontId::proportional(13.5),
                color,
            );
        }
        resp.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text(tip)
    })
    .inner
}

/// Row buttons per line when the window is narrow, and the width each takes.
const BUTTONS_PER_ROW: usize = 2;
const BUTTON_SLOT_W: f32 = 34.0;

/// Address book settings (how entries open, icons), shown as a
/// card on the General page. Returns true when a setting changed.
pub fn render_settings_card(ui: &mut Ui, palette: &FluentPalette, cfg: &mut AppConfig, tor_browser: Option<String>) -> bool {
    let mut settings_changed = false;
    fluent_card(ui, palette, |ui| {
        {
        {
            {
                crate::reflow::wrapped(ui, |ui| {
                    crate::widgets::row_group(ui, Id::new("bm_open_grp"), |ui| {
                        crate::widgets::row_label_hint(ui, palette, crate::i18n::tr("bookmarks.open_with"), crate::i18n::tr("bookmarks.open_with_hint"));
                        let opts = [
                            (BookmarkOpen::TorBrowser, crate::i18n::tr("bookmarks.open_tor_browser")),
                            (BookmarkOpen::DefaultBrowser, crate::i18n::tr("bookmarks.open_default")),
                            (BookmarkOpen::CopyOnly, crate::i18n::tr("bookmarks.open_copy")),
                        ];
                        if crate::widgets::fluent_dropdown(ui, palette, Id::new("bm_open_mode"), &mut cfg.bookmark_open, &opts, 240.0) {
                            settings_changed = true;
                        }
                    });
                });
                match cfg.bookmark_open {
                    BookmarkOpen::TorBrowser => {
                        // Location and connection of Tor Browser are set with the
                        // panel's own links (General › Language and system behaviour).
                        let (txt, col) = match &tor_browser {
                            Some(path) => (crate::trf!("bookmarks.tor_browser_found", path = path), palette.text_secondary),
                            None => (crate::i18n::tr("bookmarks.tor_browser_missing").to_string(), palette.status_warn),
                        };
                        ui.add(egui::Label::new(RichText::new(txt).size(12.0).color(col)).wrap());
                        ui.add(
                            egui::Label::new(
                                RichText::new(crate::i18n::tr("bookmarks.tor_browser_where")).size(12.0).color(palette.text_secondary),
                            )
                            .wrap(),
                        );
                    }
                    BookmarkOpen::DefaultBrowser => {
                        ui.add(
                            egui::Label::new(
                                RichText::new(crate::i18n::tr("bookmarks.open_default_warn"))
                                    .size(12.0)
                                    .color(palette.status_warn),
                            )
                            .wrap(),
                        );
                    }
                    BookmarkOpen::CopyOnly => {}
                }
                ui.add_space(4.0);
                if crate::widgets::fluent_setting_toggle_row(ui, palette, &mut cfg.bookmark_icons_auto, crate::i18n::tr("bookmarks.icons_auto")).changed() {
                    settings_changed = true;
                }
                ui.add_space(6.0);
                fluent_card_divider(ui, palette);
                ui.add_space(6.0);
                if master_password_section(ui, palette, cfg) {
                    settings_changed = true;
                }
            }
        }
        }
    });
    settings_changed
}

/// Password dialog of the master password: `change` sets or replaces the password of
/// the open address book, otherwise encryption is turned on with it.
#[derive(Clone, Default)]
struct PasswordDialog {
    change: bool,
    password: String,
    confirm: String,
}

/// A settings row laid out like `widgets::fluent_setting_edit_row`: title and summary
/// on the left, `controls` from the right. The first control should be a
/// `fluent_right_flat_button` (centred on the switches' axis) or leave 30 px like the
/// switches; further controls go to its left.
fn setting_row(ui: &mut Ui, palette: &FluentPalette, title: &str, summary: &str, controls: impl FnOnce(&mut Ui)) {
    egui::Frame::NONE
        .inner_margin(egui::Margin { left: crate::widgets::ROW_TEXT_INSET as i8, right: 0, top: 6, bottom: 6 })
        .show(ui, |ui| {
            crate::widgets::text_and_controls(
                ui,
                Id::new(("bm_setting_row", title)),
                |ui| {
                    ui.label(RichText::new(title).size(13.5).color(palette.text_primary));
                    if !summary.is_empty() {
                        ui.label(RichText::new(summary).size(12.0).color(palette.text_secondary));
                    }
                },
                controls,
            );
        });
}

/// "Address book encryption" switch, unlocking, the ways in (master password and
/// security keys) and the idle lock time (General › Address book). Returns whether a
/// setting changed.
fn master_password_section(ui: &mut Ui, palette: &FluentPalette, cfg: &mut AppConfig) -> bool {
    use crate::app::book_lock::{request, ui_state, LockRequest};
    use tcp_core::vault::BookLock;
    let mut changed = false;
    let st = ui_state(ui.ctx());
    let dlg_id = Id::new("bm_master_pw_dialog");
    let enable_id = Id::new("bm_enable_dialog");
    let is_on = cfg.book_lock.is_on();
    let open = matches!(cfg.book_lock, BookLock::Open(_));
    let mut on = is_on;
    ui.add_enabled_ui(!st.busy, |ui| {
        if crate::widgets::fluent_setting_toggle_row(ui, palette, &mut on, crate::i18n::tr("lock.master_password"))
            .help(crate::i18n::tr("lock.master_password_hint"))
            .changed()
        {
            if on {
                ui.ctx().data_mut(|d| d.insert_temp(enable_id, String::new()));
            } else if open {
                request(ui.ctx(), LockRequest::Disable);
            }
        }
    });
    if !is_on {
        row_lock_status(ui, palette);
    } else if !open {
        row_inset(ui, |ui| {
            ui.add(egui::Label::new(RichText::new(crate::i18n::tr("lock.settings_locked")).size(12.0).color(palette.text_secondary)).wrap());
            ui.add_space(4.0);
            unlock_controls(ui, palette, Id::new("bm_settings_unlock"));
            lock_status(ui, palette);
            ui.add_space(2.0);
            reset_button(ui, palette, st.busy);
        });
    } else {
        password_row(ui, palette, &st, dlg_id);
        security_keys_row(ui, palette, open, &st);
        if !st.has_password && st.keys.len() == 1 {
            row_inset(ui, |ui| {
                ui.add(egui::Label::new(RichText::new(crate::i18n::tr("lock.single_key_warn")).size(12.0).color(palette.status_warn)).wrap());
            });
        }
        row_lock_status(ui, palette);
        // Idle lock: the dropdown ends where the switches end (30 px from the right).
        egui::Frame::NONE
            .inner_margin(egui::Margin { left: crate::widgets::ROW_TEXT_INSET as i8, right: 0, top: 4, bottom: 4 })
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    crate::widgets::title_hint(ui, palette, crate::i18n::tr("lock.auto_lock"), 13.5, false, crate::i18n::tr("lock.auto_lock_hint"));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.add_space(30.0);
                        let opts: Vec<(u32, String)> =
                            tcp_core::config::BOOK_LOCK_MINUTES.iter().map(|&m| (m, crate::trf!("lock.minutes", n = m))).collect();
                        if crate::widgets::fluent_dropdown(ui, palette, Id::new("bm_lock_minutes"), &mut cfg.book_lock_minutes, &opts, 120.0) {
                            changed = true;
                        }
                    });
                });
            });
        ui.add_enabled_ui(!st.busy, |ui| {
            setting_row(ui, palette, crate::i18n::tr("lock.state_open"), "", |ui| {
                if crate::widgets::fluent_right_flat_button(ui, palette, Id::new("bm_lock_now2"), crate::i18n::tr("lock.lock_now")).clicked() {
                    request(ui.ctx(), LockRequest::Lock);
                }
            });
        });
    }
    enable_dialog(ui, palette, enable_id, dlg_id, &st);
    password_dialog(ui, palette, dlg_id, st.has_password);
    changed
}

/// The master password of the open address book: set, change or remove it (removing
/// needs a security key left to open it).
fn password_row(ui: &mut Ui, palette: &FluentPalette, st: &crate::app::book_lock::LockUi, dlg_id: Id) {
    use crate::app::book_lock::{request, LockRequest};
    let confirm_id = Id::new("bm_pw_remove_confirm");
    let mut confirming = ui.ctx().data(|d| d.get_temp::<bool>(confirm_id)).unwrap_or(false) && st.has_password;
    let summary = crate::i18n::tr(if st.has_password { "lock.password_set" } else { "lock.password_none" });
    ui.add_enabled_ui(!st.busy, |ui| {
        setting_row(ui, palette, crate::i18n::tr("lock.password"), summary, |ui| {
            if confirming {
                if crate::widgets::fluent_right_flat_button(ui, palette, Id::new("bm_pw_rm_cancel"), crate::i18n::tr("bookmarks.cancel")).clicked() {
                    confirming = false;
                }
                if fluent_flat_text_button(ui, palette, Id::new("bm_pw_rm_yes"), None, crate::i18n::tr("lock.key_remove")).clicked() {
                    request(ui.ctx(), LockRequest::RemovePassword);
                    confirming = false;
                }
                ui.label(RichText::new(crate::i18n::tr("lock.password_remove_confirm")).size(12.5).color(palette.status_warn));
            } else if st.has_password {
                if crate::widgets::fluent_right_flat_button(ui, palette, Id::new("bm_pw_change"), crate::i18n::tr("lock.password_change")).clicked() {
                    ui.ctx().data_mut(|d| d.insert_temp(dlg_id, PasswordDialog { change: true, ..Default::default() }));
                }
                let last = st.keys.is_empty();
                let r = ui.add_enabled_ui(!last, |ui| {
                    fluent_flat_text_button(ui, palette, Id::new("bm_pw_rm"), None, crate::i18n::tr("lock.key_remove"))
                });
                if r.inner.clicked() {
                    confirming = true;
                }
                if last {
                    r.response.on_hover_text(crate::i18n::tr("lock.last_way_in"));
                }
            } else if crate::widgets::fluent_right_flat_button(ui, palette, Id::new("bm_pw_set"), crate::i18n::tr("lock.password_add")).clicked() {
                ui.ctx().data_mut(|d| d.insert_temp(dlg_id, PasswordDialog { change: true, ..Default::default() }));
            }
        });
    });
    ui.ctx().data_mut(|d| d.insert_temp(confirm_id, confirming));
}

/// Turning encryption on: with a master password, or with a security key (named here).
fn enable_dialog(ui: &mut Ui, palette: &FluentPalette, id: Id, pw_dlg_id: Id, st: &crate::app::book_lock::LockUi) {
    use crate::app::book_lock::{request, LockRequest};
    let Some(mut name) = ui.ctx().data(|d| d.get_temp::<String>(id)) else { return };
    // Set by the body and the footer alike.
    let close = std::cell::Cell::new(false);
    crate::widgets::fluent_content_dialog(
        ui.ctx(),
        palette,
        Id::new("bm_enable_win"),
        crate::i18n::tr("lock.enable_title"),
        480.0,
        |ui| {
            ui.add(egui::Label::new(RichText::new(crate::i18n::tr("lock.enable_body")).size(12.5).color(palette.text_secondary)).wrap());
            ui.add_space(10.0);
            ui.label(RichText::new(crate::i18n::tr("lock.password")).size(14.0).strong());
            if fluent_flat_text_button(ui, palette, id.with("pw"), Some("✏"), crate::i18n::tr("lock.set_title")).clicked() {
                ui.ctx().data_mut(|d| d.insert_temp(pw_dlg_id, PasswordDialog::default()));
                close.set(true);
            }
            ui.add_space(8.0);
            fluent_card_divider(ui, palette);
            ui.add_space(8.0);
            crate::reflow::wrapped(ui, |ui| {
                crate::widgets::title_hint(ui, palette, crate::i18n::tr("lock.keys_title"), 14.0, true, crate::i18n::tr("lock.add_key_hint"));
            });
            if st.keys_supported {
                ui.horizontal(|ui| {
                    fluent_text_edit(ui, palette, &mut name, crate::i18n::tr("lock.key_name"), false, 240.0);
                    ui.add_space(8.0);
                    ui.add_enabled_ui(key_name_ok(&name), |ui| {
                        if fluent_primary_button(ui, palette, id.with("key"), crate::i18n::tr("lock.enable_key"), 140.0).clicked() {
                            request(ui.ctx(), LockRequest::EnableKey(name.trim().to_string()));
                            close.set(true);
                        }
                    });
                });
                if !name.is_empty() && !key_name_ok(&name) {
                    ui.label(RichText::new(crate::i18n::tr("lock.key_name_rule")).size(12.0).color(palette.status_warn));
                }
                ui.add(egui::Label::new(RichText::new(crate::i18n::tr("lock.single_key_warn")).size(12.0).color(palette.text_secondary)).wrap());
            } else {
                ui.label(RichText::new(crate::i18n::tr("lock.keys_unsupported")).size(12.0).color(palette.text_secondary));
            }
        },
        |ui| {
            ui.horizontal(|ui| {
                ui.add_space((ui.available_width() - 120.0).max(0.0));
                if fluent_button(ui, palette, id.with("cancel"), crate::i18n::tr("bookmarks.cancel"), 120.0).clicked() {
                    close.set(true);
                }
            });
        },
    );
    ui.ctx().data_mut(|d| {
        if close.get() {
            d.remove::<String>(id);
        } else {
            d.insert_temp(id, name);
        }
    });
}

/// Summary of the security keys, with the button that opens their management dialog.
fn security_keys_row(ui: &mut Ui, palette: &FluentPalette, open: bool, st: &crate::app::book_lock::LockUi) {
    let dlg_id = Id::new("bm_keys_dialog");
    let summary = if !st.keys_supported {
        crate::i18n::tr("lock.keys_unsupported").to_string()
    } else if st.keys.is_empty() {
        crate::i18n::tr("lock.keys_none").to_string()
    } else {
        let names: Vec<&str> = st.keys.iter().map(|k| key_label(&k.name)).collect();
        crate::trf!("lock.keys_summary", n = st.keys.len(), names = names.join("、"))
    };
    let mut clicked = false;
    ui.add_enabled_ui(open && st.keys_supported && !st.busy, |ui| {
        clicked = crate::widgets::fluent_setting_edit_row(
            ui,
            palette,
            Id::new("bm_keys_row"),
            crate::i18n::tr("lock.keys_title"),
            &summary,
            crate::i18n::tr("lock.keys_manage"),
        );
    });
    if clicked {
        ui.ctx().data_mut(|d| d.insert_temp(dlg_id, KeyDialog::default()));
    }
    if !open {
        // Locked meanwhile (e.g. the idle lock): the keys cannot be changed now.
        ui.ctx().data_mut(|d| d.remove::<KeyDialog>(dlg_id));
        return;
    }
    keys_dialog(ui, palette, dlg_id, st);
}

fn key_label(name: &str) -> &str {
    if name.is_empty() { crate::i18n::tr("lock.key_unnamed") } else { name }
}

/// A name the address book accepts for a security key.
fn key_name_ok(name: &str) -> bool {
    let n = name.trim();
    !n.is_empty() && n.chars().count() <= tcp_core::vault::MAX_KEY_NAME && !n.chars().any(char::is_control)
}

/// State of the security key dialog.
#[derive(Clone, Default)]
struct KeyDialog {
    new_name: String,
    /// Key being renamed: credential id and the new name.
    renaming: Option<(String, String)>,
    /// Key waiting for the confirmation of its removal.
    removing: Option<String>,
}

/// Lists the security keys: rename, remove, and add a new one.
fn keys_dialog(ui: &mut Ui, palette: &FluentPalette, dlg_id: Id, st: &crate::app::book_lock::LockUi) {
    use crate::app::book_lock::{request, LockRequest};
    let Some(mut dlg) = ui.ctx().data(|d| d.get_temp::<KeyDialog>(dlg_id)) else { return };
    let mut close = false;
    crate::widgets::fluent_content_dialog(
        ui.ctx(),
        palette,
        Id::new("bm_keys_win"),
        crate::i18n::tr("lock.keys_manage_title"),
        520.0,
        |ui| {
            ui.add(egui::Label::new(RichText::new(crate::i18n::tr("lock.keys_body")).size(12.5).color(palette.text_secondary)).wrap());
            ui.add_space(10.0);
            if st.keys.is_empty() {
                ui.label(RichText::new(crate::i18n::tr("lock.keys_empty")).size(12.5).color(palette.text_secondary));
            }
            ui.add_enabled_ui(!st.busy, |ui| {
                for (i, k) in st.keys.iter().enumerate() {
                    if i > 0 {
                        fluent_subcard_divider(ui, palette);
                    }
                    let kid = dlg_id.with(("key", i));
                    ui.horizontal(|ui| {
                        ui.set_min_height(32.0);
                        if let Some((rid, name)) = dlg.renaming.as_mut().filter(|(rid, _)| *rid == k.id) {
                            let rid = rid.clone();
                            fluent_text_edit(ui, palette, name, crate::i18n::tr("lock.key_name"), false, 240.0);
                            let ok = key_name_ok(name);
                            let new_name = name.trim().to_string();
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if fluent_flat_text_button(ui, palette, kid.with("rn_cancel"), None, crate::i18n::tr("bookmarks.cancel")).clicked() {
                                    dlg.renaming = None;
                                }
                                ui.add_enabled_ui(ok, |ui| {
                                    if fluent_flat_text_button(ui, palette, kid.with("rn_save"), None, crate::i18n::tr("bookmarks.save")).clicked() {
                                        request(ui.ctx(), LockRequest::RenameKey(rid.clone(), new_name.clone()));
                                        dlg.renaming = None;
                                    }
                                });
                            });
                        } else {
                            ui.label(RichText::new(format!("🔑  {}", key_label(&k.name))).size(13.5).color(palette.text_primary));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if dlg.removing.as_deref() == Some(k.id.as_str()) {
                                    if fluent_flat_text_button(ui, palette, kid.with("rm_cancel"), None, crate::i18n::tr("bookmarks.cancel")).clicked() {
                                        dlg.removing = None;
                                    }
                                    if fluent_flat_text_button(ui, palette, kid.with("rm_yes"), Some("🗑"), crate::i18n::tr("lock.key_remove")).clicked() {
                                        request(ui.ctx(), LockRequest::RemoveKey(k.id.clone()));
                                        dlg.removing = None;
                                    }
                                    ui.label(RichText::new(crate::i18n::tr("lock.key_remove_confirm")).size(12.5).color(palette.status_warn));
                                } else {
                                    let last = !st.has_password && st.keys.len() == 1;
                                    let r = ui.add_enabled_ui(!last, |ui| {
                                        fluent_flat_text_button(ui, palette, kid.with("rm"), Some("🗑"), crate::i18n::tr("lock.key_remove"))
                                    });
                                    if r.inner.clicked() {
                                        dlg.removing = Some(k.id.clone());
                                        dlg.renaming = None;
                                    }
                                    if last {
                                        r.response.on_hover_text(crate::i18n::tr("lock.last_way_in"));
                                    }
                                    if fluent_flat_text_button(ui, palette, kid.with("rn"), Some("✏"), crate::i18n::tr("lock.key_rename")).clicked() {
                                        dlg.renaming = Some((k.id.clone(), k.name.clone()));
                                        dlg.removing = None;
                                    }
                                }
                            });
                        }
                    });
                }
                ui.add_space(8.0);
                fluent_card_divider(ui, palette);
                ui.add_space(6.0);
                crate::reflow::wrapped(ui, |ui| {
                    crate::widgets::row_label_hint(ui, palette, crate::i18n::tr("lock.add_key"), crate::i18n::tr("lock.add_key_hint"));
                });
                ui.horizontal(|ui| {
                    fluent_text_edit(ui, palette, &mut dlg.new_name, crate::i18n::tr("lock.key_name"), false, 240.0);
                    ui.add_space(8.0);
                    ui.add_enabled_ui(key_name_ok(&dlg.new_name), |ui| {
                        if fluent_primary_button(ui, palette, dlg_id.with("add"), crate::i18n::tr("lock.key_add"), 110.0).clicked() {
                            request(ui.ctx(), LockRequest::AddKey(dlg.new_name.trim().to_string()));
                            dlg.new_name.clear();
                        }
                    });
                });
                if !dlg.new_name.is_empty() && !key_name_ok(&dlg.new_name) {
                    ui.label(RichText::new(crate::i18n::tr("lock.key_name_rule")).size(12.0).color(palette.status_warn));
                }
            });
            ui.add_space(6.0);
            lock_status(ui, palette);
        },
        |ui| {
            ui.horizontal(|ui| {
                ui.add_space((ui.available_width() - 120.0).max(0.0));
                if fluent_button(ui, palette, dlg_id.with("close"), crate::i18n::tr("lock.close"), 120.0).clicked() {
                    close = true;
                }
            });
        },
    );
    ui.ctx().data_mut(|d| {
        if close {
            d.remove::<KeyDialog>(dlg_id);
        } else {
            d.insert_temp(dlg_id, dlg);
        }
    });
}

/// Set or change the master password.
fn password_dialog(ui: &mut Ui, palette: &FluentPalette, dlg_id: Id, has_password: bool) {
    use crate::app::book_lock::{request, LockRequest};
    let Some(mut dlg) = ui.ctx().data(|d| d.get_temp::<PasswordDialog>(dlg_id)) else { return };
    let mut close = false;
    let mut go = false;
    // Set by the body, read by the footer drawn after it.
    let pw_ok = std::cell::Cell::new(false);
    let title = crate::i18n::tr(if dlg.change && has_password { "lock.change_password" } else { "lock.set_title" });
    crate::widgets::fluent_content_dialog(
        ui.ctx(),
        palette,
        Id::new("bm_master_pw_win"),
        title,
        440.0,
        |ui| {
            let w = ui.available_width();
            ui.add(egui::Label::new(RichText::new(crate::i18n::tr("lock.set_body")).size(12.5)).wrap());
            ui.add_space(10.0);
            ui.label(RichText::new(crate::i18n::tr("lock.password")).size(13.0));
            fluent_text_edit(ui, palette, &mut dlg.password, "", true, w);
            ui.add_space(8.0);
            ui.label(RichText::new(crate::i18n::tr("settings.secrets.password_again")).size(13.0));
            fluent_text_edit(ui, palette, &mut dlg.confirm, "", true, w);
            pw_ok.set(crate::widgets::password_strength(ui, palette, dlg_id.with("strength"), &dlg.password, &dlg.confirm));
        },
        |ui| {
            ui.horizontal(|ui| {
                ui.add_enabled_ui(pw_ok.get(), |ui| {
                    if fluent_primary_button(ui, palette, Id::new("bm_master_pw_go"), crate::i18n::tr("bookmarks.save"), 120.0).clicked() {
                        go = true;
                    }
                });
                ui.add_space(8.0);
                if fluent_button(ui, palette, Id::new("bm_master_pw_cancel"), crate::i18n::tr("bookmarks.cancel"), 120.0).clicked() {
                    close = true;
                }
            });
        },
    );
    if go {
        close = true;
        let pw = zeroize::Zeroizing::new(dlg.password.clone());
        request(ui.ctx(), if dlg.change { LockRequest::ChangePassword(pw) } else { LockRequest::EnablePassword(pw) });
    }
    ui.ctx().data_mut(|d| {
        if close {
            d.remove::<PasswordDialog>(dlg_id);
        } else {
            d.insert_temp(dlg_id, dlg.clone());
        }
    });
    use zeroize::Zeroize;
    dlg.password.zeroize();
    dlg.confirm.zeroize();
}

/// Tor Browser's location and connection, with the switch that opens the panel's own
/// links in it. Shown with the panel's lookups and links on the General page.
pub fn render_tor_browser_settings(ui: &mut Ui, palette: &FluentPalette, cfg: &mut AppConfig, tor_browser: Option<&str>) -> bool {
    let mut changed = crate::widgets::fluent_setting_toggle_row(
        ui,
        palette,
        &mut cfg.general.open_links_in_tor_browser,
        crate::i18n::tr("settings.general.open_links_in_tor_browser"),
    )
    .help(crate::i18n::tr("settings.general.open_links_in_tor_browser_hint"))
    .changed();
    ui.add_space(4.0);
    // Texts and the field start where the texts of the switches above start.
    let inset = crate::widgets::ROW_TEXT_INSET;
    ui.horizontal(|ui| {
        ui.add_space(inset);
        ui.label(RichText::new(crate::i18n::tr("bookmarks.tor_browser_path")).size(13.5));
    });
    ui.horizontal(|ui| {
        ui.add_space(inset);
        let w = (ui.available_width() - 130.0).max(160.0);
        changed |= fluent_text_edit(ui, palette, &mut cfg.tor_browser_path, crate::i18n::tr("bookmarks.tor_browser_auto"), false, w).lost_focus();
        ui.add_space(8.0);
        if fluent_flat_text_button(ui, palette, Id::new("bm_tb_browse"), Some("📂"), crate::i18n::tr("bookmarks.browse")).clicked() {
            if let Some(f) = rfd::FileDialog::new().add_filter("firefox.exe", &["exe"]).pick_file() {
                cfg.tor_browser_path = f.to_string_lossy().to_string();
                changed = true;
            }
        }
    });
    let (txt, col) = match tor_browser {
        Some(path) => (crate::trf!("bookmarks.tor_browser_found", path = path), palette.status_ok),
        None => (crate::i18n::tr("bookmarks.tor_browser_missing").to_string(), palette.status_warn),
    };
    crate::reflow::wrapped(ui, |ui| {
        ui.add_space(inset);
        ui.add(egui::Label::new(RichText::new(txt).size(12.0).color(col)).wrap());
    });
    ui.add_space(4.0);
    changed |= crate::widgets::fluent_setting_toggle_row(ui, palette, &mut cfg.tor_browser_use_panel_tor, crate::i18n::tr("bookmarks.use_panel_tor"))
        .help(crate::i18n::tr("bookmarks.use_panel_tor_hint"))
        .changed();
    changed
}

/// One bookmark in the tray menu: its index in the list and the menu text.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TrayBookmark {
    pub index: usize,
    pub label: String,
}

/// The tray menu's bookmarks: groups (in order of first appearance, each a submenu)
/// and the ungrouped entries, which follow the groups.
pub fn tray_menu_tree(list: &[Bookmark]) -> (Vec<(String, Vec<TrayBookmark>)>, Vec<TrayBookmark>) {
    let mut groups: Vec<(String, Vec<TrayBookmark>)> = Vec::new();
    let mut loose = Vec::new();
    for (index, b) in list.iter().enumerate() {
        let item = TrayBookmark {
            index,
            label: tray_menu_text(if b.name.trim().is_empty() { b.primary() } else { &b.name }),
        };
        if b.group.is_empty() {
            loose.push(item);
        } else if let Some((_, items)) = groups.iter_mut().find(|(g, _)| *g == b.group) {
            items.push(item);
        } else {
            groups.push((b.group.clone(), vec![item]));
        }
    }
    (groups, loose)
}

/// Text for a native menu: control characters become spaces, at most 60 characters,
/// and '&' is doubled so it shows instead of underlining the next letter.
pub fn tray_menu_text(s: &str) -> String {
    const MAX: usize = 60;
    let clean: String = s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let clean = clean.trim();
    let mut out: String = clean.chars().take(MAX).collect();
    if clean.chars().count() > MAX {
        out.push('…');
    }
    out.replace('&', "&&")
}

#[cfg(test)]
mod tray_menu_tests {
    use super::{tray_menu_tree, TrayBookmark};
    use tcp_core::config::Bookmark;

    fn bm(name: &str, address: &str, group: &str) -> Bookmark {
        Bookmark { name: name.into(), address: address.into(), group: group.into(), ..Default::default() }
    }

    #[test]
    fn groups_become_submenus_and_the_rest_follows_them() {
        let list = [
            bm("A", "a.org", ""),
            bm("B", "b.org", "News"),
            bm("", "c.org", "Tools"),
            bm("D", "d.org", "News"),
        ];
        let (groups, loose) = tray_menu_tree(&list);
        assert_eq!(
            groups,
            vec![
                ("News".to_string(), vec![TrayBookmark { index: 1, label: "B".into() }, TrayBookmark { index: 3, label: "D".into() }]),
                ("Tools".to_string(), vec![TrayBookmark { index: 2, label: "c.org".into() }]),
            ]
        );
        assert_eq!(loose, vec![TrayBookmark { index: 0, label: "A".into() }]);
    }

    #[test]
    fn an_entry_with_only_an_onion_is_labelled_by_it() {
        let only_onion = Bookmark { onion: "xyz.onion".into(), ..Default::default() };
        let (_, loose) = tray_menu_tree(&[only_onion]);
        assert_eq!(loose[0].label, "xyz.onion");
    }

    #[test]
    fn menu_text_cannot_carry_an_accelerator_or_run_on() {
        // Menu text: '&' would underline the next letter and a tab starts the
        // accelerator column; long names are cut.
        let (_, loose) = tray_menu_tree(&[bm("R&D\tlab\nx", "r.org", ""), bm(&"x".repeat(300), "y.org", "")]);
        assert_eq!(loose[0].label, "R&&D lab x");
        assert!(loose[1].label.chars().count() <= 61);
    }
}

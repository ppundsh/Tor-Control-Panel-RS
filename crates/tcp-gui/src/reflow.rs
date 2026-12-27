//! Eases what moves when another window width rearranges a page: controls that go to
//! another line, the rows below them, and cards that become taller or shorter.
//!
//! The page is laid out at its final place at once (clicks land where things end up);
//! only the drawing starts at the old place and is moved over with an ease-in-out curve.
//! Nothing is eased when the width did not change (scrolling, folding, new data).

use std::cell::RefCell;

use eframe::egui::{self, emath::TSTransform, layers::ShapeIdx, pos2, vec2, Id, LayerId, Pos2, Rect, Ui, Vec2};

/// Length of a move.
pub const SECS: f32 = 0.24;
/// Smaller differences are followed at once.
const JUMP: f32 = 4.0;
/// A jump of the width (window maximised, navigation pane changing its form) puts
/// everything in its new place at once; only a dragged window edge eases what it moves.
const WIDTH_JUMP: f32 = 60.0;
/// Sizes measured while drawing take effect up to this many passes later.
const SETTLE_PASSES: u64 = 3;

#[derive(Clone, Copy)]
struct Width {
    width: f32,
    changed: u64,
}

/// Where something was in the last pass, and the move it is in.
#[derive(Clone, Copy, Debug)]
struct Seen {
    at: Vec2,
    from: Vec2,
    start: f64,
    pass: u64,
}

impl Seen {
    /// The state for this pass. `moves`: whether the difference is one to ease.
    fn next(prev: Option<Self>, at: Vec2, now: f64, pass: u64, moves: impl Fn(Vec2) -> bool) -> Self {
        match prev {
            Some(p) if p.pass.saturating_add(2) >= pass => {
                let d = p.at - at;
                if moves(d) {
                    Self { at, from: p.offset(now) + d, start: now, pass }
                } else {
                    Self { at, pass, ..p }
                }
            }
            _ => Self { at, from: Vec2::ZERO, start: now, pass },
        }
    }

    /// How far from its place it is drawn.
    fn offset(&self, now: f64) -> Vec2 {
        let u = ((now - self.start) / f64::from(SECS)).clamp(0.0, 1.0) as f32;
        self.from * (1.0 - crate::motion::ease_in_out(u))
    }
}

/// A card being drawn.
struct Card {
    layer: LayerId,
    min: Pos2,
    /// Rows whose height changed: what is drawn after each is moved by the offset.
    shifts: Vec<(ShapeIdx, f32)>,
    /// Wrapped rows and groups being drawn in it; places are relative to the last one.
    rows: Vec<Pos2>,
}

thread_local! {
    static CARDS: RefCell<Vec<Card>> = const { RefCell::new(Vec::new()) };
}

/// Tells the width of the page's cards, every frame.
pub fn set_width(ctx: &egui::Context, width: f32) {
    let id = Id::new("reflow_width");
    let pass = ctx.cumulative_pass_nr();
    let prev: Option<Width> = ctx.data(|d| d.get_temp(id));
    let changed = match prev {
        Some(p) if (p.width - width).abs() <= 0.5 => p.changed,
        Some(p) if (p.width - width).abs() <= WIDTH_JUMP => pass,
        Some(_) => 0,
        None => 0,
    };
    ctx.data_mut(|d| d.insert_temp(id, Width { width, changed }));
}

fn rearranging(ctx: &egui::Context) -> bool {
    let w: Option<Width> = ctx.data(|d| d.get_temp(Id::new("reflow_width")));
    w.is_some_and(|w| w.changed > 0 && ctx.cumulative_pass_nr() <= w.changed + SETTLE_PASSES)
}

fn track(ctx: &egui::Context, id: Id, at: Vec2, moves: impl Fn(Vec2) -> bool) -> Vec2 {
    let id = id.with("reflow");
    let now = ctx.input(|i| i.time);
    let on = rearranging(ctx);
    let seen = Seen::next(ctx.data(|d| d.get_temp(id)), at, now, ctx.cumulative_pass_nr(), |d| on && moves(d));
    ctx.data_mut(|d| d.insert_temp(id, seen));
    let off = seen.offset(now);
    if off == Vec2::ZERO {
        return off;
    }
    ctx.request_repaint();
    off
}

/// Where the shapes drawn next begin; give it to [`end`].
pub fn begin(ui: &Ui) -> ShapeIdx {
    ui.ctx().graphics_mut(|g| g.entry(ui.layer_id()).next_idx())
}

fn move_shapes(ui: &Ui, start: ShapeIdx, off: Vec2) {
    if off != Vec2::ZERO {
        ui.ctx().graphics_mut(|g| {
            let list = g.entry(ui.layer_id());
            let end = list.next_idx();
            list.transform_range(start, end, TSTransform::from_translation(off));
        });
    }
}

/// Eases a control drawn since `start` at `rect` when it goes to another line of its row.
pub fn end(ui: &Ui, id: Id, start: ShapeIdx, rect: Rect) {
    end_from(ui, id, start, rect, false);
}

/// [`end`] for something that also goes to another row of its card.
pub fn end_in_card(ui: &Ui, id: Id, start: ShapeIdx, rect: Rect) {
    end_from(ui, id, start, rect, true);
}

fn end_from(ui: &Ui, id: Id, start: ShapeIdx, rect: Rect, in_card: bool) {
    let origin = CARDS.with_borrow(|c| {
        let card = c.last().filter(|c| c.layer == ui.layer_id())?;
        Some(if in_card { card.min } else { card.rows.last().copied().unwrap_or(card.min) })
    });
    if let Some(origin) = origin {
        let off = track(ui.ctx(), id, rect.min - origin, |d| d.y.abs() > JUMP);
        move_shapes(ui, start, off);
    }
}

fn in_row<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> R {
    let c = ui.cursor();
    let min = if ui.layout().prefer_right_to_left() { c.right_top() } else { c.left_top() };
    let layer = ui.layer_id();
    let here = CARDS.with_borrow_mut(|cards| match cards.last_mut() {
        Some(card) if card.layer == layer => {
            card.rows.push(min);
            true
        }
        _ => false,
    });
    let r = add(ui);
    if here {
        CARDS.with_borrow_mut(|cards| cards.last_mut().map(|c| c.rows.pop()));
    }
    r
}

/// Controls that move as one: `add` returns them and the area they take.
pub fn group<R>(ui: &mut Ui, id: Id, in_card: bool, add: impl FnOnce(&mut Ui) -> (R, Rect)) -> R {
    let start = begin(ui);
    let (r, rect) = in_row(ui, add);
    end_from(ui, id, start, rect, in_card);
    r
}

/// `Ui::horizontal_wrapped` whose following rows move over smoothly when it takes more or
/// fewer lines.
pub fn wrapped<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> egui::InnerResponse<R> {
    let id = ui.next_auto_id();
    let r = in_row(ui, |ui| ui.horizontal_wrapped(add));
    let layer = ui.layer_id();
    let outermost = CARDS.with_borrow(|c| c.last().is_some_and(|c| c.layer == layer && c.rows.is_empty()));
    if outermost {
        let off = track(ui.ctx(), id, vec2(0.0, r.response.rect.height()), |d| d.y.abs() > JUMP);
        if off != Vec2::ZERO {
            let at = begin(ui);
            CARDS.with_borrow_mut(|c| {
                if let Some(c) = c.last_mut() {
                    c.shifts.push((at, off.y));
                }
            });
        }
    }
    r
}

/// Height of buttons, fields and dropdowns in a row.
const CONTROL_H: f32 = 28.0;

/// [`wrapped`] for a row that begins with texts and also has controls: every line is as
/// high as a control from the start, so the texts are centred on the controls.
pub fn wrapped_controls<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> egui::InnerResponse<R> {
    let before = ui.spacing().interact_size.y;
    ui.spacing_mut().interact_size.y = CONTROL_H;
    let r = wrapped(ui, add);
    ui.spacing_mut().interact_size.y = before;
    r
}

/// Draws a card: `add` its contents and returns its area, `fill` its background for the
/// area it is shown at.
pub fn card(ui: &mut Ui, page_top: f32, add: impl FnOnce(&mut Ui) -> Rect, fill: impl FnOnce(Rect) -> egui::Shape) {
    let id = ui.next_auto_id().with("card");
    let left = ui.max_rect().left();
    let bg = ui.painter().add(egui::Shape::Noop);
    CARDS.with_borrow_mut(|c| {
        c.push(Card { layer: ui.layer_id(), min: ui.cursor().min, shifts: Vec::new(), rows: Vec::new() })
    });
    let rect = add(ui);
    let shifts = CARDS.with_borrow_mut(|c| c.pop()).map(|c| c.shifts).unwrap_or_default();
    for (at, dy) in shifts {
        move_shapes(ui, at, vec2(0.0, dy));
    }
    let ctx = ui.ctx().clone();
    let grown_h = track(&ctx, id.with("h"), vec2(0.0, rect.height()), |d| d.y.abs() > JUMP).y;
    let shown = Rect::from_min_size(rect.min, vec2(rect.width(), (rect.height() + grown_h).max(1.0)));
    ui.painter().set(bg, fill(shown));
    if grown_h != 0.0 {
        // What the card has not grown over yet stays hidden.
        ctx.graphics_mut(|g| {
            let list = g.entry(ui.layer_id());
            for i in bg.0..list.next_idx().0 {
                list.mutate_shape(ShapeIdx(i), |s| s.clip_rect = s.clip_rect.intersect(shown));
            }
        });
    }
    let at = rect.min - pos2(left, page_top);
    let off = track(&ctx, id.with("pos"), at, |d| d.y.abs() > JUMP);
    move_shapes(ui, bg, off);
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: f64 = SECS as f64;

    #[test]
    fn texts_before_a_taller_control_are_centred_on_it() {
        let ctx = egui::Context::default();
        let mut ys = (0.0, 0.0);
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                wrapped_controls(ui, |ui| {
                    let text = ui.label("text").rect;
                    let button = ui.allocate_space(vec2(60.0, CONTROL_H)).1;
                    ys = (text.center().y, button.center().y);
                });
            });
        });
        assert!((ys.0 - ys.1).abs() <= 1.0, "{ys:?}");
    }

    #[test]
    fn a_move_starts_at_the_old_place_and_is_not_linear() {
        let s = Seen::next(None, vec2(300.0, 0.0), 1.0, 10, |_| true);
        assert_eq!(s.offset(1.0), Vec2::ZERO);
        let s = Seen::next(Some(s), vec2(0.0, 30.0), 2.0, 11, |_| true);
        assert_eq!(s.offset(2.0), vec2(300.0, -30.0));
        assert_eq!(s.offset(2.0 + T), Vec2::ZERO);
        // Slow at both ends: less than a quarter of the way after a quarter of the time.
        let quarter = 1.0 - s.offset(2.0 + T * 0.25).x / 300.0;
        assert!(quarter > 0.0 && quarter < 0.15, "{quarter}");
        assert!((s.offset(2.0 + T * 0.5).x - 150.0).abs() < 0.5);
    }

    #[test]
    fn a_second_change_goes_on_from_where_it_is_drawn() {
        let s = Seen::next(None, vec2(0.0, 0.0), 1.0, 10, |_| true);
        let s = Seen::next(Some(s), vec2(0.0, 40.0), 2.0, 11, |_| true);
        let now = 2.0 + T * 0.5;
        let drawn = 40.0 + s.offset(now).y;
        let s = Seen::next(Some(s), vec2(0.0, 80.0), now, 12, |_| true);
        assert!((80.0 + s.offset(now).y - drawn).abs() < 0.01);
    }

    #[test]
    fn what_was_not_there_before_does_not_fly_in() {
        let s = Seen::next(None, vec2(0.0, 0.0), 1.0, 10, |_| true);
        let s = Seen::next(Some(s), vec2(0.0, 400.0), 9.0, 50, |_| true);
        assert_eq!(s.offset(9.0), Vec2::ZERO);
    }

    /// Tops of the button that wraps, the row below it and the next card as drawn, and
    /// the bottom of the first card's background.
    fn frame(ctx: &egui::Context, time: f64, w: f32, extra: f32) -> [f32; 4] {
        let input = egui::RawInput {
            time: Some(time),
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(900.0, 600.0))),
            ..Default::default()
        };
        let cols = [egui::Color32::RED, egui::Color32::GREEN, egui::Color32::BLUE, egui::Color32::GRAY];
        let out = ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                set_width(ctx, w);
                let ui = &mut ui.new_child(egui::UiBuilder::new().id_salt("page").max_rect(Rect::from_min_size(ui.cursor().min, vec2(w, 500.0))));
                let block = |ui: &mut Ui, size: Vec2, col| {
                    let start = begin(ui);
                    let (r, resp) = ui.allocate_exact_size(size, egui::Sense::hover());
                    ui.painter().rect_filled(r, 0.0, col);
                    (start, r, resp.id)
                };
                let top = ui.cursor().top();
                card(
                    ui,
                    top,
                    |ui| {
                        ui.scope(|ui| {
                            wrapped(ui, |ui| {
                                block(ui, vec2(200.0, 20.0), egui::Color32::BLACK);
                                let (s, r, id) = block(ui, vec2(200.0, 20.0), cols[0]);
                                end(ui, id, s, r);
                            });
                            ui.add_space(extra);
                            block(ui, vec2(100.0, 20.0), cols[1]);
                        })
                        .response
                        .rect
                    },
                    |r| egui::Shape::rect_filled(r, 0.0, cols[3]),
                );
                card(ui, top, |ui| block(ui, vec2(100.0, 20.0), cols[2]).1, |_| egui::Shape::Noop);
            });
        });
        let rect_of = |c| {
            out.shapes
                .iter()
                .find_map(|s| match &s.shape {
                    egui::Shape::Rect(r) if r.fill == c => Some(r.rect),
                    _ => None,
                })
                .unwrap()
        };
        [rect_of(cols[0]).top(), rect_of(cols[1]).top(), rect_of(cols[2]).top(), rect_of(cols[3]).bottom()]
    }

    #[test]
    fn a_narrower_page_moves_its_parts_over_smoothly() {
        let ctx = egui::Context::default();
        frame(&ctx, 0.0, 430.0, 0.0);
        let wide = frame(&ctx, 1.0, 430.0, 0.0);
        let start = frame(&ctx, 2.0, 380.0, 0.0);
        let mid = frame(&ctx, 2.0 + T * 0.5, 380.0, 0.0);
        let done = frame(&ctx, 2.0 + T, 380.0, 0.0);
        for i in 0..4 {
            assert!((start[i] - wide[i]).abs() < 0.6, "{i}: {start:?} {wide:?}");
            assert!(done[i] > wide[i] + 10.0, "{i}: {done:?} {wide:?}");
            assert!(mid[i] > wide[i] + 3.0 && mid[i] < done[i] - 3.0, "{i}: {mid:?}");
        }
    }

    /// Left and right edge of a card's background, as drawn, and how far right its
    /// contents are visible.
    fn edges(ctx: &egui::Context, time: f64, left: f32, right: f32) -> [f32; 3] {
        let input = egui::RawInput {
            time: Some(time),
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1600.0, 600.0))),
            ..Default::default()
        };
        let area = Rect::from_min_max(pos2(left, 20.0), pos2(right, 500.0));
        let out = ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                set_width(ctx, area.width());
                let ui = &mut ui.new_child(egui::UiBuilder::new().id_salt("page").max_rect(area));
                let add = |ui: &mut Ui| {
                    let r = ui.allocate_space(vec2(area.width(), 50.0)).1;
                    ui.painter().rect_filled(r, 0.0, egui::Color32::RED);
                    r
                };
                card(ui, 20.0, add, |r| egui::Shape::rect_filled(r, 0.0, egui::Color32::GRAY));
            });
        });
        let of = |c| out.shapes.iter().find(|s| matches!(&s.shape, egui::Shape::Rect(r) if r.fill == c)).unwrap();
        let bg = of(egui::Color32::GRAY).shape.visual_bounding_rect();
        [bg.left(), bg.right(), of(egui::Color32::RED).clip_rect.right().min(right)]
    }

    #[test]
    fn a_jump_of_the_width_is_not_eased() {
        // The navigation pane closes and opens, then the window is maximised.
        let ctx = egui::Context::default();
        edges(&ctx, 0.0, 238.0, 1108.0);
        for (t, left, right) in [(1.0, 78.0, 1108.0), (2.0, 238.0, 1108.0), (3.0, 238.0, 1500.0)] {
            assert_eq!(edges(&ctx, t, left, right), [left, right, right]);
        }
        // Neither is what the new width rearranges.
        let ctx = egui::Context::default();
        frame(&ctx, 0.0, 600.0, 0.0);
        let start = frame(&ctx, 1.0, 300.0, 0.0);
        assert_eq!(start, frame(&ctx, 1.0 + T, 300.0, 0.0));
    }

    #[test]
    fn new_content_at_the_same_width_is_not_eased() {
        let ctx = egui::Context::default();
        for t in 0..6 {
            frame(&ctx, f64::from(t), 600.0, 0.0);
        }
        let grown = frame(&ctx, 6.0, 600.0, 50.0);
        assert_eq!(grown, frame(&ctx, 7.0, 600.0, 50.0));
    }
}

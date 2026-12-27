//! Animated filter changes for lists: when the filter (or view) of a list changes,
//! rows that were already shown move from their old place to the new one, and rows
//! that appear slide in from the side of the new choice (right when the chosen
//! option lies to the right of the previous one, left otherwise) while fading in.

use eframe::egui::{self, epaint::ClippedShape, Id, Rect, Vec2};
use std::cell::RefCell;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

/// Length of the transition in seconds.
pub const DURATION: f64 = 0.28;

/// Stable key of a row.
pub fn key(v: &impl Hash) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    v.hash(&mut h);
    h.finish()
}

/// Offset and opacity of a row `t` (0..1, linear) into the transition.
/// `old`: the row's place in the previous list, if it was there; `shift`: how much
/// further down the list is scrolled than before the change.
#[allow(clippy::too_many_arguments)]
pub fn row_motion(old: Option<usize>, new: usize, t: f32, dir: f32, pitch: f32, travel: f32, slide: f32, shift: f32) -> (Vec2, f32) {
    let rest = 1.0 - crate::motion::ease_in_out(t);
    match old {
        Some(o) => {
            let dy = ((o as f32 - new as f32) * pitch + shift).clamp(-travel, travel);
            (Vec2::new(0.0, dy * rest), 1.0)
        }
        None => (Vec2::new(dir * slide * rest, 0.0), 1.0 - rest),
    }
}

/// What was shown last time, for comparing with the next filter.
#[derive(Clone)]
struct Track {
    sig: u64,
    order: i32,
    content: u64,
    keys: Arc<Vec<u64>>,
}

/// A transition in progress.
#[derive(Clone)]
struct Running {
    old: Arc<HashMap<u64, usize>>,
    start: f64,
    dir: f32,
    /// Scroll offset of the list when the filter changed.
    scroll: f32,
    /// What the rows that left looked like when last drawn (filled in once).
    ghosts: Option<Arc<Vec<Vec<ClippedShape>>>>,
}

/// Painted shapes of each row drawn in the last frame.
type RowShapes = Arc<HashMap<u64, Vec<ClippedShape>>>;

/// Updates the state for this frame. `sig`: the filter; `order`: position of the
/// chosen option (sets the direction); `content`: changes when the rows change for
/// another reason (new data), which is not animated.
#[allow(clippy::too_many_arguments)]
fn advance(
    track: Option<Track>,
    running: Option<Running>,
    sig: u64,
    order: i32,
    content: u64,
    now: f64,
    scroll: f32,
    keys: impl FnOnce() -> Vec<u64>,
) -> (Track, Option<Running>) {
    let running = running.filter(|r| now - r.start < DURATION);
    let Some(prev) = track else {
        return (Track { sig, order, content, keys: Arc::new(keys()) }, None);
    };
    if prev.sig == sig && prev.content == content {
        return (prev, running);
    }
    let next = Track { sig, order, content, keys: Arc::new(keys()) };
    if prev.sig == sig {
        return (next, running);
    }
    let old: HashMap<u64, usize> = prev.keys.iter().enumerate().map(|(i, k)| (*k, i)).collect();
    let dir = if order < prev.order { -1.0 } else { 1.0 };
    (next, Some(Running { old: Arc::new(old), start: now, dir, scroll, ghosts: None }))
}

/// One list's transition for this frame.
pub struct ListAnim {
    /// The transition and its progress (0..1).
    run: Option<(Running, f32)>,
    pitch: f32,
    viewport: Rect,
    scroll: f32,
    scroll_id: Id,
    ctx: egui::Context,
    shapes_id: Id,
    /// Shapes of the rows drawn this frame.
    drawn: RefCell<HashMap<u64, Vec<ClippedShape>>>,
    layer: Option<egui::LayerId>,
}

impl ListAnim {
    /// `id` names the list; see [`advance`] for the other arguments. `pitch` is the
    /// usual row height.
    pub fn begin(
        ctx: &egui::Context,
        id: Id,
        sig: u64,
        order: i32,
        content: u64,
        pitch: f32,
        keys: impl FnOnce() -> Vec<u64>,
    ) -> Self {
        let sid = id.with("list_anim");
        let now = ctx.input(|i| i.time);
        let (track, running) = ctx.data(|d| d.get_temp::<(Option<Track>, Option<Running>)>(sid)).unwrap_or((None, None));
        let scroll_id = id.with("list_anim_scroll");
        let last_scroll = ctx.data(|d| d.get_temp::<f32>(scroll_id)).unwrap_or(0.0);
        let (track, mut running) = advance(track, running, sig, order, content, now, last_scroll, keys);
        let shapes_id = id.with("list_anim_shapes");
        if let Some(r) = running.as_mut().filter(|r| r.ghosts.is_none()) {
            let last: RowShapes = ctx.data(|d| d.get_temp(shapes_id)).unwrap_or_default();
            let gone = departed(&r.old, &track.keys);
            r.ghosts = Some(Arc::new(gone.iter().filter_map(|k| last.get(k).cloned()).collect()));
        }
        let run = running.as_ref().map(|r| (r.clone(), ((now - r.start) / DURATION) as f32));
        if run.is_some() {
            ctx.request_repaint();
        }
        ctx.data_mut(|d| d.insert_temp(sid, (Some(track), running)));
        Self {
            run,
            pitch,
            viewport: Rect::EVERYTHING,
            scroll: last_scroll,
            scroll_id,
            ctx: ctx.clone(),
            shapes_id,
            drawn: RefCell::default(),
            layer: None,
        }
    }

    /// The list's visible area and scroll position, from the `Ui` the rows are added
    /// to (rows moving in from afar are clipped to the visible area).
    pub fn set_viewport(&mut self, ui: &egui::Ui) {
        self.viewport = within_list(ui);
        self.layer = Some(ui.layer_id());
        self.scroll = (self.viewport.top() - ui.max_rect().top()).max(0.0);
        let (id, v) = (self.scroll_id, self.scroll);
        ui.ctx().data_mut(|d| d.insert_temp(id, v));
    }

    /// Offset and opacity of row `idx` (key `key`), when it moves.
    pub fn motion(&self, idx: usize, key: u64) -> Option<(Vec2, f32)> {
        let (Running { old, dir, scroll: scroll0, .. }, t) = self.run.as_ref()?;
        let travel = self.viewport.height().clamp(self.pitch, 2000.0) + self.pitch;
        let slide = (self.viewport.width() * 0.4).clamp(40.0, 240.0);
        Some(row_motion(old.get(&key).copied(), idx, *t, *dir, self.pitch, travel, slide, self.scroll - scroll0))
    }

    /// Draws `add` for row `idx` at its place in the transition.
    pub fn paint<R>(&self, ui: &mut egui::Ui, idx: usize, key: u64, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
        let shift = self.row(ui, idx, key);
        let r = add(ui);
        shift.end(ui);
        r
    }

    /// Like [`Self::paint`] for rows drawn in a loop: call [`RowShift::end`] after
    /// adding the row.
    pub fn row(&self, ui: &mut egui::Ui, idx: usize, key: u64) -> RowShift<'_> {
        RowShift { shift: Shift::begin(ui, self.motion(idx, key), self.viewport), anim: self, key }
    }
}

impl Drop for ListAnim {
    /// Keeps this frame's rows (for rows that leave later) and draws the rows that
    /// left, sliding out.
    fn drop(&mut self) {
        let drawn: RowShapes = Arc::new(std::mem::take(self.drawn.get_mut()));
        self.ctx.data_mut(|d| d.insert_temp(self.shapes_id, drawn));
        let (Some(layer), Some((run, t))) = (self.layer, self.run.as_ref()) else {
            return;
        };
        let Some(ghosts) = run.ghosts.as_ref() else {
            return;
        };
        let slide = (self.viewport.width() * 0.4).clamp(40.0, 240.0);
        let (off, alpha) = ghost_motion(*t, run.dir, slide, self.scroll - run.scroll);
        for row in ghosts.iter() {
            paint_ghosts(&self.ctx, layer, row, off, alpha, self.viewport);
        }
    }
}

/// A row being drawn by [`ListAnim::row`].
pub struct RowShift<'a> {
    shift: Shift,
    anim: &'a ListAnim,
    key: u64,
}

impl RowShift<'_> {
    pub fn end(self, ui: &mut egui::Ui) {
        let shapes = self.shift.end_collect(ui);
        self.anim.drawn.borrow_mut().entry(self.key).or_default().extend(shapes);
    }
}

/// Moves what is painted between [`Shift::begin`] and [`Shift::end_collect`].
pub struct Shift {
    layer: egui::LayerId,
    start: usize,
    motion: Option<(Vec2, f32)>,
    opacity: f32,
    clip: Rect,
}

impl Shift {
    fn begin(ui: &mut egui::Ui, motion: Option<(Vec2, f32)>, clip: Rect) -> Self {
        let opacity = ui.opacity();
        if let Some((_, a)) = motion {
            ui.multiply_opacity(a);
        }
        let layer = ui.layer_id();
        let start = ui.ctx().graphics(|g| g.get(layer).map_or(0, |l| l.next_idx().0));
        Self { layer, start, motion, opacity, clip }
    }

    /// Moves what was drawn since [`Self::begin`] and returns the shapes as drawn.
    fn end_collect(self, ui: &mut egui::Ui) -> Vec<ClippedShape> {
        let (layer, start) = (self.layer, self.start);
        self.apply(ui);
        ui.ctx().graphics(|g| {
            g.get(layer).map_or_else(Vec::new, |l| l.all_entries().skip(start).cloned().collect())
        })
    }

    fn apply(self, ui: &mut egui::Ui) {
        let Some((off, _)) = self.motion else {
            return;
        };
        ui.set_opacity(self.opacity);
        let (clip, start) = (self.clip, self.start);
        ui.ctx().graphics_mut(|g| {
            let list = g.entry(self.layer);
            for i in start..list.next_idx().0 {
                list.mutate_shape(egui::layers::ShapeIdx(i), |cs| {
                    cs.shape.translate(off);
                    cs.clip_rect = cs.clip_rect.translate(off).intersect(clip);
                });
            }
        });
    }
}

/// Offset and opacity of content `t` (0..1) into a switch to an option on side `dir`.
pub fn switch_motion(t: f32, dir: f32, slide: f32) -> (Vec2, f32) {
    let rest = 1.0 - crate::motion::ease_in_out(t);
    (Vec2::new(dir * slide * rest, 0.0), 1.0 - rest)
}

/// Content that is replaced by a switch (segmented control, menu): the new content
/// slides in from the side of the chosen option while the old content slides out
/// the other way; when it was longer, the place it took closes meanwhile. Call
/// [`SwitchSlide::end`] after adding the content.
pub struct SwitchSlide {
    shift: Shift,
    shapes_id: Id,
    top: f32,
    clip: Rect,
    /// The old content, progress and direction while it leaves.
    ghost: Option<(Look, f32, f32)>,
}

/// Content as drawn, and its height.
type Look = (Arc<Vec<ClippedShape>>, f32);

/// State kept between frames: chosen option, start of the switch, direction, and
/// the old content.
type SwitchState = (i32, f64, f32, Option<Look>);

impl SwitchSlide {
    pub fn begin(ui: &mut egui::Ui, id: Id, order: i32) -> Self {
        let sid = id.with("switch_slide");
        let shapes_id = id.with("switch_shapes");
        let now = ui.ctx().input(|i| i.time);
        let (prev, start, dir, ghost) =
            ui.ctx().data(|d| d.get_temp::<SwitchState>(sid)).unwrap_or((order, f64::MIN, 1.0, None));
        let (start, dir, ghost) = if prev != order {
            let last = ui.ctx().data(|d| d.get_temp::<Look>(shapes_id));
            (now, if order < prev { -1.0 } else { 1.0 }, last)
        } else {
            (start, dir, ghost)
        };
        let t = ((now - start) / DURATION) as f32;
        let ghost = ghost.filter(|_| t < 1.0);
        ui.ctx().data_mut(|d| d.insert_temp(sid, (order, start, dir, ghost.clone())));
        let clip = within_list(ui);
        let motion = (t < 1.0).then(|| switch_motion(t, dir, switch_slide_len(clip)));
        if motion.is_some() {
            ui.ctx().request_repaint();
        }
        let top = ui.cursor().top();
        Self { shift: Shift::begin(ui, motion, clip), shapes_id, top, clip, ghost: ghost.map(|g| (g, t, dir)) }
    }

    /// Finishes the content: keeps how it looks (for the next switch) and draws the
    /// old content leaving, within the area of the new one.
    pub fn end(self, ui: &mut egui::Ui) {
        let layer = self.shift.layer;
        let shapes = Arc::new(self.shift.end_collect(ui));
        let id = self.shapes_id;
        let height = (ui.cursor().top() - self.top).max(0.0);
        ui.ctx().data_mut(|d| d.insert_temp::<Look>(id, (shapes, height)));
        if let Some(((old, old_height), t, dir)) = self.ghost {
            let extra = (old_height - height).max(0.0) * (1.0 - crate::motion::ease_in_out(t));
            if extra > 0.0 {
                ui.add_space(extra);
            }
            let bottom = ui.min_rect().bottom().max(self.top);
            let area = Rect::from_x_y_ranges(self.clip.x_range(), self.top..=bottom).intersect(self.clip);
            let (off, alpha) = ghost_motion(t, dir, switch_slide_len(self.clip), 0.0);
            paint_ghosts(ui.ctx(), layer, &old, off, alpha, area);
        }
    }
}

fn switch_slide_len(clip: Rect) -> f32 {
    (clip.width() * 0.25).clamp(40.0, 160.0)
}

/// Draws saved shapes moved by `off` at opacity `alpha`, within `area`.
fn paint_ghosts(ctx: &egui::Context, layer: egui::LayerId, shapes: &[ClippedShape], off: Vec2, alpha: f32, area: Rect) {
    for cs in shapes {
        let mut painter = egui::Painter::new(ctx.clone(), layer, cs.clip_rect.translate(off).intersect(area));
        painter.set_opacity(alpha);
        let mut shape = cs.shape.clone();
        shape.translate(off);
        painter.add(shape);
    }
}

/// The part of the screen moving rows may be drawn in: the visible part of the
/// list. A scroll area without horizontal scrolling keeps its parent's clip
/// sideways, so the list's own width bounds it too (rows sliding sideways stay
/// inside the card).
fn within_list(ui: &egui::Ui) -> Rect {
    bound(ui.clip_rect(), ui.max_rect())
}

fn bound(clip: Rect, own: Rect) -> Rect {
    let r = Rect::from_x_y_ranges(
        clip.left().max(own.left())..=clip.right().min(own.right()),
        clip.y_range(),
    );
    if r.is_positive() { r } else { clip }
}

/// Offset and opacity of a row that left the list, `t` into the transition: it
/// slides out to the side opposite the incoming rows and fades. `shift`: how much
/// further down the list is scrolled than when the row was last drawn.
pub fn ghost_motion(t: f32, dir: f32, slide: f32, shift: f32) -> (Vec2, f32) {
    let e = crate::motion::ease_in_out(t);
    (Vec2::new(-dir * slide * e, -shift), 1.0 - e)
}

/// Rows of the previous list that are not in the new one.
fn departed(old: &HashMap<u64, usize>, new: &[u64]) -> Vec<u64> {
    let keep: std::collections::HashSet<u64> = new.iter().copied().collect();
    old.keys().filter(|k| !keep.contains(k)).copied().collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_switch_keeps_the_old_content_until_it_has_left() {
        let ctx = egui::Context::default();
        let id = Id::new("t_switch");
        let frame = |time: f64, order: i32, text: &'static str| {
            let input = egui::RawInput { time: Some(time), ..Default::default() };
            let _ = ctx.run(input, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    let s = SwitchSlide::begin(ui, id, order);
                    ui.label(text);
                    s.end(ui);
                });
            });
        };
        let ghost = || {
            ctx.data(|d| d.get_temp::<SwitchState>(id.with("switch_slide")))
                .and_then(|st| st.3)
                .map(|g| g.0.len())
        };
        frame(0.0, 0, "built-in");
        assert_eq!(ghost(), None);
        frame(1.0, 1, "custom");
        assert!(ghost().is_some_and(|n| n > 0), "old content kept while leaving");
        frame(1.0 + DURATION + 0.01, 1, "custom");
        assert_eq!(ghost(), None, "dropped once the switch is over");
    }

    #[test]
    fn the_place_of_longer_old_content_closes_smoothly() {
        let ctx = egui::Context::default();
        let id = Id::new("t_switch_h");
        // Height taken in a frame: 200 points of content, or none.
        let frame = |time: f64, order: i32| {
            let mut h = 0.0;
            let input = egui::RawInput { time: Some(time), ..Default::default() };
            let _ = ctx.run(input, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    let top = ui.cursor().top();
                    let s = SwitchSlide::begin(ui, id, order);
                    if order == 1 {
                        ui.allocate_space(Vec2::new(100.0, 200.0));
                    }
                    s.end(ui);
                    h = ui.cursor().top() - top;
                });
            });
            h
        };
        let full = frame(0.0, 1);
        assert!(full >= 200.0);
        let steps: Vec<f32> = (0..=4).map(|i| frame(1.0 + DURATION * f64::from(i) / 4.0, 0)).collect();
        assert!(steps[0] > 190.0, "{steps:?}");
        assert!(steps.windows(2).all(|w| w[1] < w[0]), "{steps:?}");
        assert!(steps[4] < 1.0, "{steps:?}");
        // Back to the longer content: at once, its rows slide in.
        assert_eq!(frame(3.0, 1), full);
    }

    #[test]
    fn moving_rows_stay_within_the_list_sideways() {
        let r = |x0: f32, y0: f32, x1: f32, y1: f32| Rect::from_min_max(egui::pos2(x0, y0), egui::pos2(x1, y1));
        // The scroll area's clip is the whole panel sideways; the list is narrower.
        assert_eq!(bound(r(0.0, 100.0, 900.0, 400.0), r(60.0, 0.0, 860.0, 2000.0)), r(60.0, 100.0, 860.0, 400.0));
        // A list wider than its view (horizontal scrolling): the view bounds it.
        assert_eq!(bound(r(60.0, 100.0, 860.0, 400.0), r(-200.0, 0.0, 1200.0, 2000.0)), r(60.0, 100.0, 860.0, 400.0));
        // No overlap: keep the clip.
        assert_eq!(bound(r(0.0, 0.0, 10.0, 10.0), r(20.0, 0.0, 30.0, 10.0)), r(0.0, 0.0, 10.0, 10.0));
    }

    #[test]
    fn rows_that_leave_slide_out_the_other_way_and_fade() {
        assert_eq!(ghost_motion(0.0, 1.0, 100.0, 0.0), (Vec2::ZERO, 1.0));
        let (o, a) = ghost_motion(0.5, 1.0, 100.0, 0.0);
        assert!(o.x < 0.0 && o.x > -100.0 && a > 0.0 && a < 1.0);
        assert_eq!(ghost_motion(1.0, 1.0, 100.0, 0.0), (Vec2::new(-100.0, 0.0), 0.0));
        assert_eq!(ghost_motion(1.0, -1.0, 100.0, 0.0).0.x, 100.0);
        // Scrolled 30 further down: drawn 30 higher.
        assert_eq!(ghost_motion(0.0, 1.0, 100.0, 30.0).0.y, -30.0);
        assert_eq!(ghost_motion(9.0, 1.0, 100.0, 0.0).1, 0.0);
    }

    #[test]
    fn departed_rows_are_those_missing_from_the_new_list() {
        let old: HashMap<u64, usize> = [(1, 0), (2, 1), (3, 2)].into_iter().collect();
        let mut d = departed(&old, &[2, 4]);
        d.sort();
        assert_eq!(d, vec![1, 3]);
        assert!(departed(&old, &[3, 2, 1]).is_empty());
    }

    #[test]
    fn switched_content_slides_in_from_the_chosen_side() {
        assert_eq!(switch_motion(0.0, 1.0, 80.0), (Vec2::new(80.0, 0.0), 0.0));
        assert_eq!(switch_motion(0.0, -1.0, 80.0).0.x, -80.0);
        assert_eq!(switch_motion(1.0, -1.0, 80.0), (Vec2::ZERO, 1.0));
    }

    use super::*;

    #[test]
    fn rows_that_stay_move_from_their_old_place() {
        // Was row 5, now row 2: starts three rows lower, ends in place.
        let (o, a) = row_motion(Some(5), 2, 0.0, 1.0, 20.0, 1000.0, 100.0, 0.0);
        assert_eq!((o, a), (Vec2::new(0.0, 60.0), 1.0));
        let (o, _) = row_motion(Some(5), 2, 0.5, 1.0, 20.0, 1000.0, 100.0, 0.0);
        assert!(o.y > 0.0 && o.y < 60.0 && o.x == 0.0);
        assert_eq!(row_motion(Some(5), 2, 1.0, 1.0, 20.0, 1000.0, 100.0, 0.0).0, Vec2::ZERO);
        // From far away: no further than the travel limit.
        assert_eq!(row_motion(Some(900), 0, 0.0, 1.0, 20.0, 300.0, 100.0, 0.0).0.y, 300.0);
        assert_eq!(row_motion(Some(0), 900, 0.0, 1.0, 20.0, 300.0, 100.0, 0.0).0.y, -300.0);
        // Scrolled 40 further down since the change: the old place is 40 lower on screen.
        assert_eq!(row_motion(Some(5), 2, 0.0, 1.0, 20.0, 1000.0, 100.0, 40.0).0.y, 100.0);
    }

    #[test]
    fn new_rows_slide_in_from_the_side_of_the_choice_and_fade_in() {
        let (o, a) = row_motion(None, 3, 0.0, 1.0, 20.0, 1000.0, 100.0, 0.0);
        assert_eq!((o, a), (Vec2::new(100.0, 0.0), 0.0));
        let (o, _) = row_motion(None, 3, 0.0, -1.0, 20.0, 1000.0, 100.0, 0.0);
        assert_eq!(o.x, -100.0);
        let (o, a) = row_motion(None, 3, 0.5, 1.0, 20.0, 1000.0, 100.0, 0.0);
        assert!(o.x > 0.0 && o.x < 100.0 && a > 0.0 && a < 1.0);
        assert_eq!(row_motion(None, 3, 1.0, 1.0, 20.0, 1000.0, 100.0, 0.0), (Vec2::ZERO, 1.0));
        assert_eq!(row_motion(None, 3, 7.0, 1.0, 20.0, 1000.0, 100.0, 0.0), (Vec2::ZERO, 1.0));
    }

    #[test]
    fn a_filter_change_starts_a_transition_in_the_direction_of_the_choice() {
        let (t, r) = advance(None, None, 1, 0, 9, 0.0, 0.0, || vec![10, 20, 30]);
        assert!(r.is_none(), "nothing to animate on first show");
        // To an option further right: new rows come from the right.
        let (t2, r) = advance(Some(t.clone()), None, 2, 1, 9, 1.0, 0.0, || vec![20, 40]);
        let r = r.expect("started");
        assert_eq!((r.dir, r.start), (1.0, 1.0));
        assert_eq!(r.old.get(&30), Some(&2));
        assert_eq!(t2.keys.as_slice(), &[20, 40]);
        // Back to the left.
        let (_, r2) = advance(Some(t2.clone()), None, 1, 0, 9, 2.0, 0.0, || vec![10, 20, 30]);
        assert_eq!(r2.expect("started").dir, -1.0);
        // Same option, other filter (e.g. search text): from the right.
        let (_, r3) = advance(Some(t2.clone()), None, 3, 1, 9, 2.0, 0.0, || vec![20]);
        assert_eq!(r3.expect("started").dir, 1.0);
    }

    #[test]
    fn new_data_is_not_animated_and_transitions_end() {
        let (t, _) = advance(None, None, 1, 0, 9, 0.0, 0.0, || vec![1]);
        let (t, r) = advance(Some(t), None, 1, 0, 10, 0.1, 0.0, || vec![1, 2]);
        assert!(r.is_none());
        assert_eq!(t.keys.as_slice(), &[1, 2], "keys follow the data");
        let (t, r) = advance(Some(t), None, 2, 1, 10, 1.0, 0.0, || vec![2]);
        let (t, r) = advance(Some(t), r, 2, 1, 10, 1.0 + DURATION / 2.0, 0.0, || unreachable!("unchanged"));
        assert!(r.is_some(), "still running");
        let (_, r) = advance(Some(t), r, 2, 1, 10, 1.0 + DURATION, 0.0, || unreachable!("unchanged"));
        assert!(r.is_none(), "finished");
    }
}

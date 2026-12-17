//! Motion primitives for `tcp-gui`: damped spring `(380, 26)` for physical
//! displacements / morphing chevrons and cubic `ease-in-out` for calm transitions,
//! fades, layout widths, and hover tints.

use eframe::egui::{self, Color32, Id, Pos2, Stroke};

pub const SPRING_STIFFNESS: f32 = 380.0;
pub const SPRING_DAMPING: f32 = 26.0;
/// Critically damped (`zeta ~= 1.00`) damping for snappy transitions with zero overshoot.
pub const SPRING_CRIT_DAMPING: f32 = 39.0;

/// Standard cubic ease-in-out curve strictly bounded within `[0.0, 1.0]`.
#[inline]
pub fn ease_in_out(t: f32) -> f32 {
    let t = t.clamp(0.0, 1.0);
    if t < 0.5 {
        4.0 * t * t * t
    } else {
        1.0 - (-2.0 * t + 2.0).powi(3) * 0.5
    }
}

#[inline]
pub fn animate_bool_ease_in_out(ctx: &egui::Context, id: Id, value: bool) -> f32 {
    ease_in_out(ctx.animate_bool(id, value))
}

#[inline]
pub fn animate_bool_ease_in_out_time(
    ctx: &egui::Context,
    id: Id,
    value: bool,
    time: f32,
) -> f32 {
    ease_in_out(ctx.animate_bool_with_time(id, value, time))
}

#[inline]
pub fn animate_bool_responsive_ease_in_out(ctx: &egui::Context, id: Id, value: bool) -> f32 {
    ease_in_out(ctx.animate_bool_responsive(id, value))
}

#[derive(Clone, Copy)]
struct EaseValueState {
    from: f32,
    to: f32,
    cur: f32,
    start_time: f64,
}

/// Scalar `ease-in-out` transition over `duration` seconds. Interruptible mid-flight.
pub fn animate_value_ease_in_out(
    ctx: &egui::Context,
    id: Id,
    target: f32,
    duration: f32,
) -> f32 {
    let now = ctx.input(|i| i.time);
    let dur = duration.max(1e-4);
    let mut state = ctx
        .data(|d| d.get_temp::<EaseValueState>(id))
        .unwrap_or(EaseValueState {
            from: target,
            to: target,
            cur: target,
            start_time: now - f64::from(dur),
        });

    if (state.to - target).abs() > 1e-4 {
        state.from = state.cur;
        state.to = target;
        state.start_time = now;
    }

    let u = ((now - state.start_time) / f64::from(dur)).clamp(0.0, 1.0) as f32;
    state.cur = egui::lerp(state.from..=state.to, ease_in_out(u));
    ctx.data_mut(|d| d.insert_temp(id, state));
    if u < 1.0 {
        ctx.request_repaint();
    }
    state.cur
}

#[derive(Clone, Copy)]
struct SpringState {
    value: f32,
    velocity: f32,
    last_time: f64,
}

/// Advances a pure `(stiffness, damping)` spring step over `dt` seconds using 2ms sub-steps.
pub fn step_spring(
    mut value: f32,
    mut velocity: f32,
    target: f32,
    dt: f32,
    stiffness: f32,
    damping: f32,
) -> (f32, f32, bool) {
    let mut remaining = dt.clamp(0.0, 0.05);
    const SUBSTEP: f32 = 0.002;
    while remaining > 0.0 {
        let step = remaining.min(SUBSTEP);
        let acc = -stiffness * (value - target) - damping * velocity;
        velocity += acc * step;
        value += velocity * step;
        remaining -= step;
    }
    if (value - target).abs() < 0.001 && velocity.abs() < 0.015 {
        (target, 0.0, false)
    } else {
        (value, velocity, true)
    }
}

/// Resets a spring's position and zeroes velocity (e.g. when a modal opens fresh).
pub fn spring_reset(ctx: &egui::Context, id: Id, initial: f32) {
    let now = ctx.input(|i| i.time);
    ctx.data_mut(|d| {
        d.insert_temp(
            id,
            SpringState {
                value: initial,
                velocity: 0.0,
                last_time: now,
            },
        );
    });
}

/// Solves and persists a damped spring state, returning `(value, velocity)`.
pub fn spring_value_with_velocity(
    ctx: &egui::Context,
    id: Id,
    target: f32,
    stiffness: f32,
    damping: f32,
) -> (f32, f32) {
    let now = ctx.input(|i| i.time);
    let state = ctx
        .data(|d| d.get_temp::<SpringState>(id))
        .unwrap_or(SpringState {
            value: target,
            velocity: 0.0,
            last_time: now,
        });

    let dt = ((now - state.last_time) as f32).clamp(0.0, 0.05);
    let (next_val, next_vel, needs_repaint) = if dt > 0.0 {
        step_spring(state.value, state.velocity, target, dt, stiffness, damping)
    } else {
        let moving = (state.value - target).abs() >= 0.001 || state.velocity.abs() >= 0.015;
        (state.value, state.velocity, moving)
    };

    ctx.data_mut(|d| {
        d.insert_temp(
            id,
            SpringState {
                value: next_val,
                velocity: next_vel,
                last_time: now,
            },
        );
    });
    if needs_repaint {
        ctx.request_repaint();
    }
    (next_val, next_vel)
}

#[inline]
pub fn spring_value(ctx: &egui::Context, id: Id, target: f32) -> f32 {
    spring_value_with_velocity(ctx, id, target, SPRING_STIFFNESS, SPRING_DAMPING).0
}

#[inline]
pub fn spring_bool(ctx: &egui::Context, id: Id, on: bool) -> f32 {
    spring_value(ctx, id, if on { 1.0 } else { 0.0 })
}

#[inline]
pub fn spring_crit_value_with_velocity(ctx: &egui::Context, id: Id, target: f32) -> (f32, f32) {
    spring_value_with_velocity(ctx, id, target, SPRING_STIFFNESS, SPRING_CRIT_DAMPING)
}

#[inline]
pub fn spring_crit_bool(ctx: &egui::Context, id: Id, on: bool) -> f32 {
    spring_crit_value_with_velocity(ctx, id, if on { 1.0 } else { 0.0 }).0
}

/// Paints a symmetric chevron centered vertically at `center.y` that smoothly morphs
/// `v` (`open_t = 0.0`) -> flat horizontal line `—` (`open_t = 0.5`) -> `^` (`open_t = 1.0`).
pub fn paint_morph_chevron(
    painter: &egui::Painter,
    center: Pos2,
    half_w: f32,
    half_h: f32,
    open_t: f32,
    color: Color32,
) {
    let dir = egui::lerp(1.0..=-1.0, open_t);
    let st = Stroke::new(1.5_f32, color);
    let left = Pos2::new(center.x - half_w, center.y - half_h * dir);
    let tip = Pos2::new(center.x, center.y + half_h * dir);
    let right = Pos2::new(center.x + half_w, center.y - half_h * dir);
    painter.line_segment([left, tip], st);
    painter.line_segment([tip, right], st);
}

/// Returns the leading prefix of `pts` spanning `fraction` (`0.0..=1.0`) of its total
/// arc length, smoothly interpolating the final point along the active segment.
pub fn partial_polyline(pts: &[Pos2], fraction: f32) -> Vec<Pos2> {
    if pts.len() < 2 || fraction <= 0.0 {
        return Vec::new();
    }
    if fraction >= 1.0 {
        return pts.to_vec();
    }
    let total_len: f32 = pts.windows(2).map(|w| w[0].distance(w[1])).sum();
    if total_len <= 1e-6 {
        return Vec::new();
    }
    let want = total_len * fraction.clamp(0.0, 1.0);
    let mut out = Vec::with_capacity(pts.len());
    out.push(pts[0]);
    let mut acc = 0.0_f32;
    for w in pts.windows(2) {
        let d = w[0].distance(w[1]);
        if acc + d < want {
            out.push(w[1]);
            acc += d;
        } else {
            let local_t = if d > 1e-6 {
                ((want - acc) / d).clamp(0.0, 1.0)
            } else {
                0.0
            };
            out.push(w[0].lerp(w[1], local_t));
            break;
        }
    }
    out
}

/// Computes staged `(node_alphas, arc_progresses, is_animating)` for a circuit path
/// so each node fades in (`NODE_FADE`) and extends an arc toward the next hop (`LEG_DUR`).
pub fn map_circuit_anim_factors(num_nodes: usize, elapsed: f32) -> (Vec<f32>, Vec<f32>, bool) {
    if num_nodes == 0 {
        return (Vec::new(), Vec::new(), false);
    }
    let arcs_n = num_nodes.saturating_sub(1);
    if elapsed <= 0.0 {
        return (vec![0.0; num_nodes], vec![0.0; arcs_n], true);
    }
    const NODE_FADE: f32 = 0.18;
    const LEG_DUR: f32 = 0.30;
    const LEG_STEP: f32 = 0.28;
    const LEG_LEAD: f32 = 0.05;
    const NODE_ARRIVE_OFFSET: f32 = 0.22;

    let mut node_alphas = Vec::with_capacity(num_nodes);
    let mut arc_progs = Vec::with_capacity(arcs_n);
    node_alphas.push(ease_in_out((elapsed / NODE_FADE).clamp(0.0, 1.0)));

    for i in 0..arcs_n {
        let leg_start = i as f32 * LEG_STEP + LEG_LEAD;
        let p = ease_in_out(((elapsed - leg_start) / LEG_DUR).clamp(0.0, 1.0));
        arc_progs.push(p);
        let next_node_start = leg_start + NODE_ARRIVE_OFFSET;
        let a = ease_in_out(((elapsed - next_node_start) / NODE_FADE).clamp(0.0, 1.0));
        node_alphas.push(a);
    }
    let animating = node_alphas.iter().any(|&a| a < 1.0) || arc_progs.iter().any(|&p| p < 1.0);
    (node_alphas, arc_progs, animating)
}

/// Maps a critically damped spring progress `t` (`0.0 -> 1.0`) over `slide_w`
/// into `(old_dx, new_dx)` along `dir` (`+1.0` entering child, `-1.0` returning to parent)
/// with zero overshoot.
pub fn crit_spring_slide_dx(t: f32, slide_w: f32, dir: f32) -> (f32, f32) {
    let u = t.clamp(0.0, 1.0);
    (-dir * slide_w * u, dir * slide_w * (1.0 - u))
}

/// How visible a circuit on the circuit map is: `dim` is how far the map has dimmed
/// for a hovered circuit, `focus` how far this circuit is the hovered one. A circuit
/// the pointer has just left keeps some focus for a moment, so it fades out.
pub fn map_circuit_visibility(dim: f32, focus: f32) -> f32 {
    (1.0 - dim.clamp(0.0, 1.0) * (1.0 - focus.clamp(0.0, 1.0))).clamp(0.0, 1.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ease_in_out_bounds_and_monotonicity() {
        assert!((ease_in_out(-0.5) - 0.0).abs() < 1e-6);
        assert!((ease_in_out(0.0) - 0.0).abs() < 1e-6);
        assert!((ease_in_out(0.5) - 0.5).abs() < 1e-6);
        assert!((ease_in_out(1.0) - 1.0).abs() < 1e-6);
        assert!((ease_in_out(1.5) - 1.0).abs() < 1e-6);

        let mut prev = 0.0;
        for i in 1..=100 {
            let t = i as f32 / 100.0;
            let e = ease_in_out(t);
            assert!(e >= prev - 1e-6, "non-monotonic at t={t}");
            let sym = ease_in_out(1.0 - t);
            assert!(((e + sym) - 1.0).abs() < 1e-5, "asymmetric at t={t}");
            prev = e;
        }
    }

    #[test]
    fn spring_380_26_overshoots_gently_and_settles() {
        let mut x = 0.0;
        let mut v = 0.0;
        let mut peak = 0.0_f32;
        let mut settled = false;
        for _ in 0..35 {
            let (nx, nv, moving) =
                step_spring(x, v, 1.0, 1.0 / 60.0, SPRING_STIFFNESS, SPRING_DAMPING);
            x = nx;
            v = nv;
            peak = peak.max(x);
            if !moving {
                settled = true;
            }
        }
        assert!(peak > 1.03 && peak < 1.10, "unexpected overshoot peak: {peak}");
        assert!(settled, "spring did not settle within ~0.58s (x={x}, v={v})");
        assert!((x - 1.0).abs() < 1e-6);
    }

    #[test]
    fn spring_interruptible_reverses_smoothly() {
        let mut x = 0.0;
        let mut v = 0.0;
        for _ in 0..5 {
            (x, v, _) = step_spring(x, v, 1.0, 1.0 / 60.0, SPRING_STIFFNESS, SPRING_DAMPING);
        }
        assert!(v > 0.0 && x < 1.0);
        let mut settled = false;
        for _ in 0..45 {
            let moving;
            (x, v, moving) =
                step_spring(x, v, 0.0, 1.0 / 60.0, SPRING_STIFFNESS, SPRING_DAMPING);
            if !moving {
                settled = true;
                break;
            }
        }
        assert!(settled, "spring failed to settle back to 0.0 (x={x}, v={v})");
        assert!(x.abs() < 1e-6);
    }

    #[test]
    fn partial_polyline_slices_by_arc_length() {
        let pts = [
            Pos2::new(0.0, 0.0),
            Pos2::new(10.0, 0.0),
            Pos2::new(10.0, 10.0),
        ];
        assert!(partial_polyline(&pts, 0.0).is_empty());
        assert_eq!(partial_polyline(&pts, 1.0), pts);

        let quarter = partial_polyline(&pts, 0.25);
        assert_eq!(quarter.len(), 2);
        assert!((quarter[1].x - 5.0).abs() < 1e-5 && quarter[1].y.abs() < 1e-5);

        let three_quarter = partial_polyline(&pts, 0.75);
        assert_eq!(three_quarter.len(), 3);
        assert!((three_quarter[2].x - 10.0).abs() < 1e-5 && (three_quarter[2].y - 5.0).abs() < 1e-5);
    }

    #[test]
    fn map_circuit_anim_factors_stages_nodes_and_arcs() {
        let (nodes0, arcs0, anim0) = map_circuit_anim_factors(3, 0.0);
        assert!(anim0);
        assert_eq!(nodes0, vec![0.0, 0.0, 0.0]);
        assert_eq!(arcs0, vec![0.0, 0.0]);

        let (nodes_mid, arcs_mid, anim_mid) = map_circuit_anim_factors(3, 0.20);
        assert!(anim_mid);
        assert!((nodes_mid[0] - 1.0).abs() < 1e-5);
        assert!(arcs_mid[0] > 0.0 && arcs_mid[0] < 1.0);
        assert!((arcs_mid[1] - 0.0).abs() < 1e-5);
        assert!((nodes_mid[2] - 0.0).abs() < 1e-5);

        let (nodes_end, arcs_end, anim_end) = map_circuit_anim_factors(3, 1.2);
        assert!(!anim_end);
        assert_eq!(nodes_end, vec![1.0, 1.0, 1.0]);
        assert_eq!(arcs_end, vec![1.0, 1.0]);
    }

    #[test]
    fn crit_spring_380_39_settles_with_zero_bounce() {
        let slide_w = 800.0;
        let mut x = 0.0;
        let mut v = 0.0;
        let mut peak = 0.0_f32;
        let mut settled = false;
        let (old0, new0) = crit_spring_slide_dx(0.0, slide_w, 1.0);
        assert!((old0 - 0.0).abs() < 1e-5);
        assert!((new0 - slide_w).abs() < 1e-5);

        for _ in 0..35 {
            let (nx, nv, moving) =
                step_spring(x, v, 1.0, 1.0 / 60.0, SPRING_STIFFNESS, SPRING_CRIT_DAMPING);
            x = nx;
            v = nv;
            peak = peak.max(x);
            let (_, new_dx) = crit_spring_slide_dx(x, slide_w, 1.0);
            assert!(new_dx >= -1e-4, "horizontal slide must not overshoot: {new_dx}");
            if !moving {
                settled = true;
                break;
            }
        }
        assert!(peak <= 1.001, "unexpected overshoot peak: {peak}");
        assert!(settled, "crit spring did not settle within ~0.58s (x={x}, v={v})");
        let (old_end, new_end) = crit_spring_slide_dx(x, slide_w, 1.0);
        assert!((old_end + slide_w).abs() < 1e-3);
        assert!(new_end.abs() < 1e-3);

        // Returning to parent (-1.0) reverses signs symmetrically.
        let (old_back, new_back) = crit_spring_slide_dx(0.5, slide_w, -1.0);
        assert!(old_back > 0.0 && new_back < 0.0);
    }
}

#[cfg(test)]
mod map_focus_tests {
    use super::map_circuit_visibility;

    #[test]
    fn the_circuit_left_by_the_pointer_fades_out() {
        // Nothing hovered: every circuit shows.
        assert_eq!(map_circuit_visibility(0.0, 0.0), 1.0);
        // One circuit hovered: the others are hidden, the hovered one shows.
        assert_eq!(map_circuit_visibility(1.0, 0.0), 0.0);
        assert_eq!(map_circuit_visibility(1.0, 1.0), 1.0);
        // The pointer moved straight to another circuit: the old one is still
        // fading out instead of vanishing at once.
        let v = map_circuit_visibility(1.0, 0.5);
        assert!(v > 0.0 && v < 1.0);
    }
}

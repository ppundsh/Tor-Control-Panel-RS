//! How the window's shell (navigation pane and title bar search) adapts to its width,
//! after Windows 11's NavigationView and Task Manager.

/// Smallest window size.
pub const MIN_WINDOW: [f32; 2] = [500.0, 560.0];
/// Width of the expanded navigation pane, and of its icon-only form.
pub const PANE_W: f32 = 220.0;
pub const RAIL_W: f32 = 60.0;
/// Room around a page's cards, the same on both sides.
pub const CONTENT_PAD: f32 = 18.0;
/// Height of the title bar.
pub const TITLE_H: f32 = 44.0;
/// Width of the strip along the window's edges that resizes it. The right one is wider:
/// it is easier to catch without reaching the page's scroll bar.
const RESIZE_EDGE: f32 = 5.0;
const RESIZE_EDGE_RIGHT: f32 = 8.0;
/// The page's scroll bar keeps this far from the window edge, clear of the strip that
/// resizes the window.
pub const SCROLL_EDGE: f32 = 10.0;
/// Width of a scroll bar under the pointer.
pub const SCROLL_BAR_W: f32 = 6.0;
/// Least width a search field in the title bar is useful at.
const MIN_FIELD_W: f32 = 200.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NavMode {
    /// The pane takes its own column; the menu button switches it to icons.
    Expanded,
    /// Icons only; the menu button opens the pane over the content.
    Compact,
    /// No column; the menu button is in the title bar and opens the pane over the content.
    Minimal,
}

/// The pane's form at a window width (NavigationView's own breakpoints).
pub fn nav_mode(window_w: f32) -> NavMode {
    if window_w >= 1008.0 {
        NavMode::Expanded
    } else if window_w > 640.0 {
        NavMode::Compact
    } else {
        NavMode::Minimal
    }
}

/// Width of a page's cards in a content area this wide. The scroll bar takes no width:
/// it sits in the right-hand margin.
pub fn page_width(content_w: f32) -> f32 {
    (content_w - 2.0 * CONTENT_PAD).max(240.0)
}

/// The edges (left, right, top, bottom) whose resize strip the pointer is on. Beside the
/// title bar the right strip is narrow, to leave the close button its width.
pub fn resize_edges(screen: egui::Rect, pos: egui::Pos2) -> (bool, bool, bool, bool) {
    let right = if pos.y > screen.top() + TITLE_H { RESIZE_EDGE_RIGHT } else { RESIZE_EDGE };
    (
        pos.x <= screen.left() + RESIZE_EDGE,
        pos.x >= screen.right() - right,
        pos.y <= screen.top() + RESIZE_EDGE,
        pos.y >= screen.bottom() - RESIZE_EDGE,
    )
}

/// Whether a card this wide has room for a second column. Without the pane's column
/// (minimal form) the cards get wider again while the window gets narrower: they stay
/// stacked there, so a shrinking window changes the arrangement only once.
pub fn two_columns(window_w: f32, card_w: f32, min_card_w: f32) -> bool {
    nav_mode(window_w) != NavMode::Minimal && card_w >= min_card_w
}

/// Width of the title bar's search field when `space` is free for it; `None` when it
/// has to fold into a button.
pub fn search_field_width(space: f32) -> Option<f32> {
    (space >= MIN_FIELD_W).then(|| (space * 0.55).clamp(240.0, 440.0).min(space))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shrinking_window_stacks_the_columns_only_once() {
        let beside = |w: i32, min: f32| {
            let w = w as f32;
            let pane = match nav_mode(w) {
                NavMode::Expanded => PANE_W,
                NavMode::Compact => RAIL_W,
                NavMode::Minimal => 0.0,
            };
            two_columns(w, page_width(w - pane) - 28.0, min)
        };
        // The status card's tiles and the traffic card's share bar.
        for min in [560.0, 540.0] {
            let changes = (500..1400).filter(|w| beside(*w, min) != beside(w + 1, min)).count();
            assert_eq!(changes, 1);
            assert!(!beside(500, min) && beside(1400, min));
        }
    }

    #[test]
    fn the_pane_follows_the_window_width() {
        assert_eq!(nav_mode(1120.0), NavMode::Expanded);
        assert_eq!(nav_mode(1008.0), NavMode::Expanded);
        assert_eq!(nav_mode(1007.0), NavMode::Compact);
        assert_eq!(nav_mode(641.0), NavMode::Compact);
        assert_eq!(nav_mode(640.0), NavMode::Minimal);
        assert_eq!(nav_mode(MIN_WINDOW[0]), NavMode::Minimal);
    }

    #[test]
    fn the_cards_have_the_same_margin_on_both_sides() {
        for w in [500.0, 581.0, 900.0, 1700.0] {
            assert_eq!(w - CONTENT_PAD - page_width(w), CONTENT_PAD, "{w}");
        }
        // The scroll bar fits between the cards and the edge that resizes the window.
        const { assert!(SCROLL_EDGE + SCROLL_BAR_W <= CONTENT_PAD) };
    }

    #[test]
    fn no_point_of_the_scroll_bar_resizes_the_window() {
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(900.0, 700.0));
        let right_edge = |x: f32, y: f32| resize_edges(screen, egui::pos2(x, y)).1;
        let bar = 900.0 - SCROLL_EDGE;
        assert!(!right_edge(bar, 300.0) && !right_edge(bar - SCROLL_BAR_W, 300.0));
        assert!(right_edge(893.0, 300.0) && right_edge(900.0, 300.0));
        // Beside the close button.
        assert!(!right_edge(893.0, 20.0) && right_edge(896.0, 20.0));
    }

    #[test]
    fn the_search_field_folds_when_there_is_no_room() {
        assert_eq!(search_field_width(1000.0), Some(440.0));
        assert_eq!(search_field_width(600.0), Some(330.0));
        assert_eq!(search_field_width(300.0), Some(240.0));
        assert_eq!(search_field_width(199.0), None);
        assert_eq!(search_field_width(f32::NAN), None);
        // Never wider than the room it has, and never narrower than useful.
        for w in 0..2000 {
            if let Some(f) = search_field_width(w as f32) {
                assert!(f <= w as f32 && f >= MIN_FIELD_W, "{w}: {f}");
            }
        }
    }
}

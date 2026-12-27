//! Long random texts (fingerprints, keys, onion addresses, hashes): the middle is left
//! out as far as the space asks for it, and the first characters are highlighted.

use crate::theme_win11::FluentPalette;
use eframe::egui::{self, text::LayoutJob, Color32, FontId, TextFormat, Ui};
use std::ops::Range;

/// Shortest text taken for a random one.
const MIN_LEN: usize = 32;

/// What of a random text always stays visible, and what of it is highlighted.
#[derive(Clone, Copy)]
pub struct Ends {
    pub head: usize,
    pub tail: usize,
    pub mark_tail: bool,
}

pub const ENDS: Ends = Ends { head: 5, tail: 4, mark_tail: false };

/// The random texts within `text`: letters and digits without a break, and the value of
/// a `cert=` parameter.
pub fn runs(text: &str) -> Vec<Range<usize>> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let cert = b[i..].starts_with(b"cert=");
        if cert {
            i += 5;
        }
        let start = i;
        while i < b.len() && (b[i].is_ascii_alphanumeric() || (cert && matches!(b[i], b'+' | b'/' | b'='))) {
            if !cert && i > start && b[i..].starts_with(b"cert=") {
                break;
            }
            i += 1;
        }
        if i - start >= MIN_LEN && b[start..i].iter().any(u8::is_ascii_digit) {
            out.push(start..i);
        }
        if i == start {
            i += 1;
        }
    }
    out
}

/// A text as shown, with the parts to highlight.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shown {
    pub text: String,
    pub marks: Vec<Range<usize>>,
    /// Something was left out.
    pub cut: bool,
}

/// `text` with at most `keep` characters of each random text.
fn shorten(text: &str, runs: &[Range<usize>], ends: Ends, keep: usize) -> Shown {
    let keep = keep.max(ends.head + ends.tail);
    let mut out = Shown { text: String::new(), marks: Vec::new(), cut: false };
    let mut at = 0;
    for r in runs {
        out.text.push_str(&text[at..r.start]);
        let from = out.text.len();
        let run = &text[r.clone()];
        // One character less is no gain: the "…" takes its place.
        if run.len() > keep + 1 {
            let tail = (keep / 2).max(ends.tail).min(keep - ends.head);
            out.text.push_str(&run[..keep - tail]);
            out.text.push('…');
            out.text.push_str(&run[run.len() - tail..]);
            out.cut = true;
        } else {
            out.text.push_str(run);
        }
        out.marks.push(from..from + ends.head);
        if ends.mark_tail {
            out.marks.push(out.text.len() - ends.tail..out.text.len());
        }
        at = r.end;
    }
    out.text.push_str(&text[at..]);
    out
}

/// `text` with its random texts shortened as little as needed for `max_w`.
pub fn fit(text: &str, runs: &[Range<usize>], ends: Ends, max_w: f32, width: impl Fn(&str) -> f32) -> Shown {
    let longest = runs.iter().map(|r| r.len()).max().unwrap_or(0);
    let min = ends.head + ends.tail;
    if longest <= min {
        return shorten(text, runs, ends, min);
    }
    // No line has room for more than this of one text.
    let (mut lo, mut hi) = (min, longest.min(512));
    let all = shorten(text, runs, ends, hi);
    if width(&all.text) <= max_w {
        return all;
    }
    while hi - lo > 1 {
        let mid = (lo + hi) / 2;
        if width(&shorten(text, runs, ends, mid).text) <= max_w {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    shorten(text, runs, ends, lo)
}

/// The shortest form of `text`.
pub fn shortest(text: &str) -> Shown {
    shorten(text, &runs(text), ENDS, 0)
}

/// `shown` in `base`, the highlighted parts in `mark`.
pub fn job(shown: &Shown, font: &FontId, base: Color32, mark: Color32) -> LayoutJob {
    let format = |color| TextFormat { font_id: font.clone(), color, ..Default::default() };
    let mut job = LayoutJob::default();
    let mut at = 0;
    for m in &shown.marks {
        if m.start < at {
            continue;
        }
        job.append(&shown.text[at..m.start], 0.0, format(base));
        job.append(&shown.text[m.clone()], 0.0, format(mark));
        at = m.end;
    }
    job.append(&shown.text[at..], 0.0, format(base));
    job
}

/// `text` fitted to `max_w`, and whether something was left out.
pub fn fitted(ui: &Ui, palette: &FluentPalette, text: &str, font: FontId, base: Color32, max_w: f32) -> (LayoutJob, bool) {
    let shown = fit(text, &runs(text), ENDS, max_w, |s| {
        ui.painter().layout_no_wrap(s.to_owned(), font.clone(), Color32::WHITE).size().x
    });
    (job(&shown, &font, base, palette.accent), shown.cut)
}

/// One line of `text` in the space there is. The hover text has all of it when
/// something was left out.
pub fn label(ui: &mut Ui, palette: &FluentPalette, text: &str, size: f32, base: Color32) -> egui::Response {
    let max_w = ui.available_width();
    label_within(ui, palette, text, size, base, max_w)
}

/// [`label`] in at most `max_w`.
pub fn label_within(ui: &mut Ui, palette: &FluentPalette, text: &str, size: f32, base: Color32, max_w: f32) -> egui::Response {
    let (job, cut) = fitted(ui, palette, text, FontId::monospace(size), base, max_w);
    let r = ui.add(egui::Label::new(job).truncate().selectable(!cut));
    if cut {
        r.on_hover_text(egui::RichText::new(text).monospace())
    } else {
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FP: &str = "31EC3B9A38E197863647E7DBDE90771887C3E259";

    fn fit_chars(text: &str, max: usize) -> Shown {
        fit(text, &runs(text), ENDS, max as f32, |s| s.chars().count() as f32)
    }

    #[test]
    fn only_random_texts_are_found() {
        assert_eq!(runs(FP), vec![0..40]);
        assert_eq!(runs(&format!("${FP}, {{us}}, ${FP}")), vec![1..41, 50..90]);
        let cert = "obfs4 1.2.3.4:443 cert=RqUOIGSlNgQ/abcd+EFGHijklMNOPqrst0123 iat-mode=0";
        let r = runs(cert);
        assert_eq!(r.len(), 1);
        assert!(cert[r[0].clone()].starts_with("RqUOI") && cert[r[0].clone()].ends_with("0123"));
        for t in ["", "accept *:80, reject *:*", "節點清單", "https://example.com/a/rather/long/path/of/words/12345", "cert=", "Averyveryveryveryverylongwordwithoutdigits"] {
            assert!(runs(t).is_empty(), "{t}");
        }
    }

    #[test]
    fn the_middle_goes_as_the_space_gets_smaller() {
        assert_eq!(fit_chars(FP, 40), shorten(FP, &runs(FP), ENDS, 40));
        assert_eq!((fit_chars(FP, 40).text.as_str(), fit_chars(FP, 40).cut), (FP, false));
        assert_eq!(fit_chars(FP, 12).text, "31EC3B…3E259");
        // The ends stay however little space there is.
        assert_eq!(fit_chars(FP, 1).text, "31EC3…E259");
        let mut before = 0;
        for w in 10..=41 {
            let n = fit_chars(FP, w).text.chars().count();
            assert!(n <= w && n >= before, "{w}: {n}");
            before = n;
        }
        assert_eq!(shortest(&format!("${FP}, {{us}}")).text, "$31EC3…E259, {us}");
    }

    #[test]
    fn the_ends_are_highlighted() {
        let ends = Ends { head: 8, tail: 6, mark_tail: true };
        let id = "abcdefgh234567abcdefgh234567abcdefgh234567abcdefgh234567";
        let text = format!("http://{id}.onion/x");
        let id_at = std::iter::once(7..63).collect::<Vec<_>>();
        for w in [10, 30, 100] {
            let s = fit(&text, &id_at, ends, w as f32, |s| s.chars().count() as f32);
            let marks: Vec<&str> = s.marks.iter().map(|m| &s.text[m.clone()]).collect();
            assert_eq!(marks, ["abcdefgh", "234567"], "{w}: {}", s.text);
        }
    }

    #[test]
    fn any_text_is_taken() {
        let long = "A1".repeat(200_000);
        let t0 = std::time::Instant::now();
        assert!(fit_chars(&long, 50).text.chars().count() <= 50);
        assert!(t0.elapsed().as_secs() < 2);
        for t in ["…", "網橋cert=網橋", "\0\0", "cert=cert=cert=", &format!("網{FP}橋{FP}"), &format!("{FP}cert={FP}")] {
            for w in [0, 5, 20, 500] {
                let s = fit_chars(t, w);
                let _ = job(&s, &FontId::monospace(12.0), Color32::WHITE, Color32::RED);
            }
        }
    }
}

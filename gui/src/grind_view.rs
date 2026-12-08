//! The fancy grind's live readout: a coverage bar per target length with its
//! rates and ETAs, the attempt count, and the (collapsible) heatmap with its
//! zoom chain.
//!
//! Coverage is the progress measure. Each window's value is effectively
//! random, so the order in which a space gets discovered is a random shuffle
//! and the target is equally likely to sit anywhere in it: the share of the
//! space seen so far is the chance a single target would have turned up by
//! now, and at 100% it certainly has.

use crate::clock::{self, Rates};
use crate::coverage::{Coverage, GrindStats};
use eframe::egui::{
    self, Align2, CollapsingHeader, Color32, ColorImage, FontId, Rect, Sense, Stroke,
    TextureHandle, TextureOptions, pos2, vec2,
};
use std::time::Duration;

/// Coverage milestones the ETAs count down to. 100% is never one: the last
/// few values take unboundedly long to turn up.
const MILESTONES: [f64; 3] = [0.5, 0.9, 0.99];

/// Widest a heatmap is drawn.
const MAP_MAX: f32 = 640.0;

const BAR: Color32 = Color32::from_rgb(0x2a, 0x78, 0xd6);
const UNSEEN_LIGHT: Color32 = Color32::from_rgb(0xe6, 0xe5, 0xe1);
const UNSEEN_DARK: Color32 = Color32::from_rgb(0x2b, 0x2b, 0x29);

/// What the timer thread has measured, as of this frame.
pub struct Timing {
    pub active: Duration,
    pub rates: Option<Rates>,
    /// The grind has ended: show totals, not ETAs.
    pub finished: bool,
}

/// The heatmap's view state, kept across frames.
#[derive(Default)]
pub struct HeatmapState {
    /// Which target length is shown.
    pub pick: usize,
    /// The open zoom chain: (target, levels open).
    zoom: Option<(usize, usize)>,
    /// One texture per map drawn: the main map, then each zoom level.
    textures: Vec<TextureHandle>,
}

impl HeatmapState {
    /// Open target `t`'s zoom chain `levels` deep, as clicking its rings would.
    #[cfg(test)]
    pub fn open_zoom(&mut self, t: usize, levels: usize) {
        self.zoom = Some((t, levels));
    }
}

/// The whole readout. `chance` is the per-attempt hit probability.
pub fn show(
    ui: &mut egui::Ui,
    stats: &GrindStats,
    chance: f64,
    timing: &Timing,
    state: &mut HeatmapState,
) {
    for (i, cov) in stats.coverage.iter().enumerate() {
        coverage_bar(
            ui,
            stats,
            cov,
            timing,
            timing.rates.as_ref().and_then(|r| r.unique.get(i).copied()),
        );
        ui.add_space(2.0);
    }

    let tries = stats.tries();
    let mut line = format!("{} tries", count(tries as f64));
    if let Some(r) = &timing.rates
        && !timing.finished
    {
        line += &format!(" · {}/s", count(r.tries));
    }
    if chance > 0.0 {
        line += &format!(" · expected ≈ {}", count(1.0 / chance));
    }
    line += &format!(" · active {}", clock::human(timing.active));
    ui.monospace(line);
    if chance <= 0.0 {
        ui.colored_label(
            Color32::from_rgb(220, 80, 80),
            "no fragment fits in this digest — the grind cannot hit",
        );
    }

    CollapsingHeader::new("Heatmap")
        .id_salt("fancy_heatmap")
        .show(ui, |ui| heatmap(ui, stats, state));
}

/// One target length: how much of its space has been seen, how fast new
/// fragments are turning up, and when the milestones fall.
fn coverage_bar(
    ui: &mut egui::Ui,
    stats: &GrindStats,
    cov: &Coverage,
    timing: &Timing,
    unique_rate: Option<f64>,
) {
    let unique = cov.unique();
    let seen = (unique / cov.space()).clamp(0.0, 1.0);

    let width = ui.available_width().min(MAP_MAX);
    let (rect, response) = ui.allocate_exact_size(vec2(width, 18.0), Sense::hover());
    let painter = ui.painter_at(rect);
    let visuals = ui.visuals();
    painter.rect_filled(rect, 4.0, visuals.extreme_bg_color);
    painter.rect_filled(rect.with_max_x(rect.left() + width * seen as f32), 4.0, BAR);
    painter.text(
        rect.center(),
        Align2::CENTER_CENTER,
        format!("{} of the {}-digit space", pct(seen), cov.nibbles),
        FontId::proportional(12.0),
        visuals.strong_text_color(),
    );
    response.on_hover_text(format!(
        "{}\nThe share of the space seen is the chance one target would have \
         turned up by now. New fragments come more slowly as it fills: \
         fragments/s = windows/s × the share still unseen.",
        cov.targets.join(", ")
    ));

    let approx = if cov.exact() { "" } else { "≈ " };
    let mut line = format!(
        "{}-digit: {approx}{} of {} seen",
        cov.nibbles,
        count(unique),
        space(cov.nibbles),
    );
    if timing.finished {
        ui.monospace(line);
        return;
    }
    line += &match unique_rate {
        Some(r) => format!(" · {approx}{} new/s", count(r)),
        None => " · measuring…".to_string(),
    };
    let windows = timing
        .rates
        .as_ref()
        .map_or(0.0, |r| r.tries * stats.windows_per_try(cov.nibbles));
    for goal in MILESTONES {
        let eta = match clock::time_to(seen, goal, cov.space(), windows) {
            Some(d) if d.is_zero() => "reached".to_string(),
            Some(d) => format!("in {}", clock::human(d)),
            None => "…".to_string(),
        };
        line += &format!(" · {} {eta}", pct(goal));
    }
    ui.monospace(line);
}

/// One map's worth of drawing input.
struct Map {
    side: usize,
    fractions: Vec<f32>,
    /// Cells to ring, each with whether clicking it zooms.
    targets: Vec<(usize, bool)>,
    size: f32,
}

/// What a drawn map reports back.
struct Drawn {
    rect: Rect,
    /// Screen rect of each ring, in `Map::targets` order.
    rings: Vec<Rect>,
    /// The ring clicked this frame, by index into `Map::targets`.
    clicked: Option<usize>,
    /// The cell under the pointer.
    hovered: Option<usize>,
    response: egui::Response,
}

/// The fragment space as a square grid, shaded by how much of each cell's
/// range has been seen, with the target cells ringed. Clicking a ring opens a
/// zoomed map of that cell below, and so on down to one cell per fragment.
fn heatmap(ui: &mut egui::Ui, stats: &GrindStats, state: &mut HeatmapState) {
    if stats.coverage.is_empty() {
        return;
    }
    state.pick = state.pick.min(stats.coverage.len() - 1);
    if stats.coverage.len() > 1 {
        let before = state.pick;
        ui.horizontal_wrapped(|ui| {
            for (i, c) in stats.coverage.iter().enumerate() {
                ui.selectable_value(
                    &mut state.pick,
                    i,
                    format!("{} digits: {}", c.nibbles, c.targets.join(", ")),
                );
            }
        });
        if state.pick != before {
            state.zoom = None;
        }
    }
    let cov = &stats.coverage[state.pick];
    let dark = ui.visuals().dark_mode;

    // The main map.
    let main = Map {
        side: cov.side(),
        fractions: cov.fractions(),
        targets: cov
            .targets
            .iter()
            .enumerate()
            .map(|(t, frag)| (cov.cell_of(frag), !cov.chain(t).is_empty()))
            .collect(),
        size: ui.available_width().min(MAP_MAX),
    };
    let drawn = draw_map(ui, &main, &mut state.textures, 0, dark);
    if let Some(cell) = drawn.hovered {
        let (lo, hi) = cov.cell_range(cell);
        hover(
            drawn.response,
            &lo,
            &hi,
            main.fractions[cell],
            main.targets.iter().any(|&(c, z)| c == cell && z),
        );
    }
    if let Some(t) = drawn.clicked {
        state.zoom = Some((t, 1));
    }
    legend(ui, &main.fractions, cov.per_cell() > 1.0, cov.exact(), dark);

    // The open zoom chain, one level under the next.
    let Some((t, open)) = state.zoom else { return };
    let mut parent = drawn.rings[t];
    for level in 0..open.min(cov.chain(t).len()) {
        let z = &cov.chain(t)[level];
        let side = 1usize << (2 * z.step);
        let below = cov.nibbles - z.prefix - z.step;
        ui.add_space(10.0);
        let mut close = false;
        ui.horizontal(|ui| {
            ui.strong(format!(
                "{}… — each cell {}",
                &cov.targets[t][..z.prefix],
                if below == 0 {
                    "is one fragment".to_string()
                } else {
                    format!("covers {} fragments", count(16f64.powi(below as i32)))
                }
            ));
            close = ui
                .small_button("close")
                .on_hover_text("close this zoom and the ones under it")
                .clicked();
        });
        if close {
            state.zoom = (level > 0).then_some((t, level));
            return;
        }
        let cell_px = (MAP_MAX / side as f32).clamp(8.0, 24.0);
        let map = Map {
            side,
            fractions: cov.zoom_fractions(t, level),
            targets: vec![(
                cov.zoom_target_cell(t, level),
                level + 1 < cov.chain(t).len(),
            )],
            size: (cell_px * side as f32).min(ui.available_width()),
        };
        let drawn = draw_map(ui, &map, &mut state.textures, level + 1, dark);

        // The callout: lines from the ring that was clicked to this map's
        // top corners, so it reads as that cell blown up.
        let ink = Stroke::new(1.0, ui.visuals().strong_text_color().gamma_multiply(0.5));
        ui.painter()
            .line_segment([parent.left_bottom(), drawn.rect.left_top()], ink);
        ui.painter()
            .line_segment([parent.right_bottom(), drawn.rect.right_top()], ink);

        if let Some(cell) = drawn.hovered {
            let (lo, hi) = cov.zoom_range(t, level, cell);
            hover(
                drawn.response,
                &lo,
                &hi,
                map.fractions[cell],
                cell == map.targets[0].0 && map.targets[0].1,
            );
        }
        if drawn.clicked.is_some() {
            state.zoom = Some((t, level + 2));
        }
        parent = drawn.rings[0];
    }
}

/// Paint one map and its target rings, and report clicks and hovers.
fn draw_map(
    ui: &mut egui::Ui,
    map: &Map,
    textures: &mut Vec<TextureHandle>,
    slot: usize,
    dark: bool,
) -> Drawn {
    let max = map.fractions.iter().copied().fold(0.0f32, f32::max);
    let colours: Vec<Color32> = map.fractions.iter().map(|&f| shade(f, max, dark)).collect();
    // Build the image at the size it is shown, each cell a block of identical
    // pixels. Scaling a one-texel-per-cell image up relies on the renderer
    // honouring NEAREST filtering, and the wgpu path smooths it anyway, which
    // turns cells into soft blobs.
    let px = (map.size * ui.ctx().pixels_per_point()).round().max(1.0) as usize;
    let mut pixels = Vec::with_capacity(px * px);
    for y in 0..px {
        let row = y * map.side / px;
        for x in 0..px {
            pixels.push(colours[row * map.side + x * map.side / px]);
        }
    }
    let image = ColorImage::new([px, px], pixels);
    if let Some(tex) = textures.get_mut(slot) {
        tex.set(image, TextureOptions::NEAREST);
    } else {
        let tex = ui.ctx().load_texture(
            format!("fancy_heatmap_{slot}"),
            image,
            TextureOptions::NEAREST,
        );
        textures.push(tex);
    }
    let tex = &textures[slot.min(textures.len() - 1)];

    let (rect, response) = ui.allocate_exact_size(vec2(map.size, map.size), Sense::click());
    let painter = ui.painter_at(rect.expand(12.0));
    painter.image(
        tex.id(),
        rect,
        Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0)),
        Color32::WHITE,
    );

    // Rings: black outside white, which stands out on every Turbo colour.
    let cell_px = map.size / map.side as f32;
    let mut rings = Vec::new();
    for &(cell, _) in &map.targets {
        let (row, col) = (cell / map.side, cell % map.side);
        let centre = rect.min + vec2((col as f32 + 0.5) * cell_px, (row as f32 + 0.5) * cell_px);
        let faint = Stroke::new(1.0, Color32::WHITE.gamma_multiply(0.35));
        painter.line_segment(
            [pos2(rect.left(), centre.y), pos2(rect.right(), centre.y)],
            faint,
        );
        painter.line_segment(
            [pos2(centre.x, rect.top()), pos2(centre.x, rect.bottom())],
            faint,
        );
        let ring = Rect::from_center_size(centre, vec2(cell_px.max(10.0), cell_px.max(10.0)));
        painter.rect_stroke(
            ring,
            1.0,
            Stroke::new(4.0, Color32::BLACK),
            egui::StrokeKind::Outside,
        );
        painter.rect_stroke(
            ring,
            1.0,
            Stroke::new(2.0, Color32::WHITE),
            egui::StrokeKind::Outside,
        );
        rings.push(ring);
    }

    let pointer = response.hover_pos();
    let on_ring = |p: egui::Pos2| {
        rings
            .iter()
            .zip(&map.targets)
            .position(|(r, &(_, zooms))| zooms && r.expand(4.0).contains(p))
    };
    if pointer.is_some_and(|p| on_ring(p).is_some()) {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    let clicked = if response.clicked() {
        response.interact_pointer_pos().and_then(on_ring)
    } else {
        None
    };
    let hovered = pointer.map(|p| {
        let col = (((p.x - rect.left()) / cell_px) as usize).min(map.side - 1);
        let row = (((p.y - rect.top()) / cell_px) as usize).min(map.side - 1);
        row * map.side + col
    });
    Drawn {
        rect,
        rings,
        clicked,
        hovered,
        response,
    }
}

fn hover(response: egui::Response, lo: &str, hi: &str, fraction: f32, zooms: bool) {
    let range = if lo == hi {
        lo.to_string()
    } else {
        format!("{lo} – {hi}")
    };
    let tail = if zooms { "\nclick to zoom in" } else { "" };
    response.on_hover_text(format!("{range}\n{} seen{tail}", pct(fraction as f64)));
}

/// What the shades mean right now, and the two special marks.
fn legend(ui: &mut egui::Ui, fractions: &[f32], ranged: bool, exact: bool, dark: bool) {
    let max = fractions.iter().copied().fold(0.0f32, f32::max);
    ui.horizontal(|ui| {
        let (bar, _) = ui.allocate_exact_size(vec2(160.0, 10.0), Sense::hover());
        let steps = 48;
        for i in 0..steps {
            let x0 = bar.left() + bar.width() * i as f32 / steps as f32;
            let x1 = bar.left() + bar.width() * (i + 1) as f32 / steps as f32;
            ui.painter().rect_filled(
                Rect::from_min_max(pos2(x0, bar.top()), pos2(x1, bar.bottom())),
                0.0,
                turbo(scale((i as f32 + 0.5) / steps as f32)),
            );
        }
        ui.weak(if ranged {
            format!(
                "0 to {} of a cell's fragments seen{}",
                pct(max as f64),
                if exact { "" } else { " (estimated)" },
            )
        } else {
            "seen".to_string()
        });
    });
    ui.horizontal(|ui| {
        let (sw, _) = ui.allocate_exact_size(vec2(10.0, 10.0), Sense::hover());
        ui.painter()
            .rect_filled(sw, 0.0, if dark { UNSEEN_DARK } else { UNSEEN_LIGHT });
        ui.weak("nothing seen");
        let (sw, _) = ui.allocate_exact_size(vec2(10.0, 10.0), Sense::hover());
        ui.painter().rect_stroke(
            sw,
            1.0,
            Stroke::new(3.0, Color32::BLACK),
            egui::StrokeKind::Inside,
        );
        ui.painter().rect_stroke(
            sw.shrink(1.0),
            1.0,
            Stroke::new(1.5, Color32::WHITE),
            egui::StrokeKind::Inside,
        );
        ui.weak("target — click its ring to zoom in");
    });
}

/// Where on Turbo the scale starts. Turbo's very bottom is near-black, too
/// close to the dark theme's "nothing seen" gray; from here it is clearly blue.
const SCALE_FLOOR: f32 = 0.08;

/// A cell's colour: neutral when nothing landed, else along Turbo in
/// proportion to the busiest cell (so a sparse map is still readable; the
/// legend says what the top of the scale is).
fn shade(f: f32, max: f32, dark: bool) -> Color32 {
    if f <= 0.0 || max <= 0.0 {
        return if dark { UNSEEN_DARK } else { UNSEEN_LIGHT };
    }
    turbo(scale(f / max))
}

/// A 0..=1 share mapped onto the used stretch of Turbo.
fn scale(t: f32) -> f32 {
    SCALE_FLOOR + (1.0 - SCALE_FLOOR) * t.clamp(0.0, 1.0)
}

/// Google's Turbo colormap (Mikhailov, 2019), from its polynomial fit: a full
/// spectrum, dark blue through cyan, green and yellow to dark red, with even
/// perceived steps (no bright cyan/yellow bands to read as false hotspots).
fn turbo(t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0) as f64;
    let poly = |c: [f64; 6]| {
        let v = c[0] + t * (c[1] + t * (c[2] + t * (c[3] + t * (c[4] + t * c[5]))));
        (v.clamp(0.0, 1.0) * 255.0).round() as u8
    };
    Color32::from_rgb(
        poly([
            0.13572138,
            4.61539260,
            -42.66032258,
            132.13108234,
            -152.94239396,
            59.28637943,
        ]),
        poly([
            0.09140261,
            2.19418839,
            4.84296658,
            -14.18503333,
            4.27729857,
            2.82956604,
        ]),
        poly([
            0.10667330,
            12.64194608,
            -60.58204836,
            110.36276771,
            -89.90310912,
            27.34824973,
        ]),
    )
}

/// A count with thousands separators, or in scientific form past 10^15.
pub fn count(n: f64) -> String {
    if !n.is_finite() {
        return "∞".into();
    }
    if n >= 1e15 {
        return format!("{n:.3e}");
    }
    let digits = format!("{:.0}", n.round());
    let mut out = String::new();
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

/// Size of a `k`-digit space: written out while it is readable.
fn space(k: usize) -> String {
    if k <= 12 {
        count(16f64.powi(k as i32))
    } else {
        format!("16^{k}")
    }
}

/// A share as a percentage, with as many digits as a small one needs.
pub fn pct(f: f64) -> String {
    let v = f * 100.0;
    if v == 0.0 {
        "0%".into()
    } else if v >= 10.0 {
        format!("{v:.1}%")
    } else if v >= 0.01 {
        format!("{v:.3}%")
    } else {
        format!("{v:.2e}%")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_group_by_thousands() {
        assert_eq!(count(0.0), "0");
        assert_eq!(count(999.0), "999");
        assert_eq!(count(65536.0), "65,536");
        assert_eq!(count(4294967296.0), "4,294,967,296");
        assert_eq!(count(f64::INFINITY), "∞");
        assert!(count(1e20).contains('e'));
    }

    #[test]
    fn small_percentages_keep_their_digits() {
        assert_eq!(pct(0.0), "0%");
        assert_eq!(pct(0.5), "50.0%");
        assert_eq!(pct(0.00028), "0.028%");
        assert!(pct(1e-9).contains('e'));
    }

    #[test]
    fn turbo_runs_from_blue_to_dark_red() {
        let (lo, mid, hi) = (turbo(scale(0.0)), turbo(0.5), turbo(1.0));
        assert!(lo.b() > lo.r() && lo.b() > lo.g(), "{lo:?}");
        assert!(mid.g() > mid.b(), "{mid:?}");
        assert!(hi.r() > hi.g() && hi.r() > hi.b(), "{hi:?}");
    }

    #[test]
    fn shading_separates_unseen_from_barely_seen() {
        assert_eq!(shade(0.0, 1.0, false), UNSEEN_LIGHT);
        assert_eq!(shade(0.0, 1.0, true), UNSEEN_DARK);
        assert_eq!(shade(1e-6, 1.0, false), turbo(scale(1e-6)));
        assert_eq!(shade(1.0, 1.0, false), turbo(1.0));
        // The lowest shade is clearly apart from the dark theme's unseen gray.
        let low = shade(1e-6, 1.0, true);
        let gap = |a: u8, b: u8| (a as i32 - b as i32).abs();
        assert!(gap(low.b(), UNSEEN_DARK.b()) > 60, "{low:?}");
    }
}

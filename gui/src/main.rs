//! A GUI front end for DeepFlate, exposing exactly what the CLI exposes.
//!
//! The three embed commands collapse into one form, because they differ only in
//! what the cover is: nothing (`bare`), raw bytes (`cover`), or an existing
//! DEFLATE stream (`wedge`). `variants` has a different shape — no message, a
//! count, many output files — so it gets its own mode.
//!
//! Deliberately absent: any way to extract a message. DeflateDefector's `--rip`
//! is the single source of truth for that, and a second implementation here
//! could pass while the real one fails.

#![forbid(unsafe_code)]

mod clock;
mod coverage;
mod grind_view;
mod job;
mod odds;
mod theme;

use coverage::GrindStats;
use deepflate::variate::fancy::{HashKind, Placement};
use job::{Cover, Job, Stats};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex};

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_inner_size([700.0, 560.0])
            .with_min_inner_size([560.0, 420.0])
            .with_title("DeepFlate")
            // Matches StartupWMClass in the .desktop launcher so GNOME/Wayland
            // ties the window to its icon in the dock, app grid, and alt-tab.
            .with_app_id("deepflate")
            .with_icon(window_icon()),
        ..Default::default()
    };
    eframe::run_native(
        "DeepFlate",
        options,
        Box::new(|cc| {
            theme::follow_system(cc.egui_ctx.clone());
            Ok(Box::<App>::default())
        }),
    )
}

/// The taskbar / title-bar icon: the anglerfish, baked in as raw RGBA (194×194)
/// so no PNG decoder is pulled into the build. See `assets/deepflate-icon.png`.
fn window_icon() -> std::sync::Arc<eframe::egui::IconData> {
    const RGBA: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/icon.rgba"));
    std::sync::Arc::new(eframe::egui::IconData {
        rgba: RGBA.to_vec(),
        width: 194,
        height: 194,
    })
}

#[derive(PartialEq)]
enum Mode {
    Embed,
    Watermark,
}

/// The Watermark tab has two shapes: N interchangeable files (`variants`), or one
/// checksum-ground winner (`fancy`).
#[derive(PartialEq)]
enum WmMode {
    Variants,
    Fancy,
}

/// A running (or finished) fancy grind. The grind runs on its own thread so the
/// window stays responsive; this is the UI's handle to it.
struct FancyRun {
    /// The thread's single message: how the grind ended.
    rx: Receiver<Result<String, String>>,
    cancel: Arc<AtomicBool>,
    /// While set, every worker sleeps between attempts, handing its core back.
    paused: Arc<AtomicBool>,
    /// What the grind has seen, updated by the thread on every attempt. `None`
    /// for a run rejected before it started.
    stats: Option<Arc<GrindStats>>,
    /// Active grinding time and rates, kept by a timer thread.
    meter: Option<Arc<Mutex<clock::Meter>>>,
    /// The chance one attempt hits, for the odds bar.
    chance: f64,
    /// `None` while grinding; `Some` once the thread reports a result.
    outcome: Option<Result<String, String>>,
}

/// A `FancyRun` that never ran — carrying an outcome straight away, for input
/// errors we catch before spawning a thread.
fn finished(outcome: Result<String, String>) -> FancyRun {
    let (_tx, rx) = std::sync::mpsc::channel();
    FancyRun {
        rx,
        cancel: Arc::new(AtomicBool::new(false)),
        paused: Arc::new(AtomicBool::new(false)),
        stats: None,
        meter: None,
        chance: 0.0,
        outcome: Some(outcome),
    }
}

#[derive(PartialEq, Clone, Copy)]
enum CoverKind {
    None,
    Raw,
    Compressed,
}

struct App {
    mode: Mode,
    cover_kind: CoverKind,
    cover: Option<PathBuf>,
    message: Option<PathBuf>,
    output: Option<PathBuf>,
    wm_cover: Option<PathBuf>,
    wm_prefix: Option<PathBuf>,
    count: usize,
    limit_mib: usize,
    status: Result<Option<Stats>, String>,
    /// The anglerfish backdrop, uploaded to the GPU on first paint.
    background: Option<eframe::egui::TextureHandle>,
    // Watermark tab: variants vs fancy, and the fancy inputs + running grind.
    wm_mode: WmMode,
    fancy_fragments: String,
    fancy_hash: HashKind,
    fancy_at: Placement,
    fancy_max_tries: u64,
    /// Ignore `fancy_max_tries` and grind until a hit, a Stop, or no variants.
    fancy_uncapped: bool,
    /// Wedge a message into every variant as the grind goes, so the winner
    /// carries both (see `fancy::Search::message`).
    fancy_wedge: bool,
    fancy_message: Option<PathBuf>,
    /// Worker threads for the grind, 1..=`cores`.
    fancy_threads: usize,
    /// Cores this machine offers, the most `fancy_threads` may be.
    cores: usize,
    fancy_output: Option<PathBuf>,
    fancy_run: Option<FancyRun>,
    /// Which target length the heatmap shows, and its texture.
    heatmap: grind_view::HeatmapState,
}

impl Default for App {
    fn default() -> Self {
        Self {
            mode: Mode::Embed,
            cover_kind: CoverKind::Raw,
            cover: None,
            message: None,
            output: None,
            wm_cover: None,
            wm_prefix: None,
            count: 8,
            limit_mib: deepflate::inflate::MAX_OUTPUT / (1024 * 1024),
            status: Ok(None),
            background: None,
            wm_mode: WmMode::Variants,
            fancy_fragments: String::new(),
            fancy_hash: HashKind::Md5,
            fancy_at: Placement::Anywhere,
            fancy_max_tries: 10_000_000,
            fancy_uncapped: false,
            fancy_wedge: false,
            fancy_message: None,
            fancy_threads: available_cores(),
            cores: available_cores(),
            fancy_output: None,
            fancy_run: None,
            heatmap: grind_view::HeatmapState::default(),
        }
    }
}

/// Files dragged onto the window this frame, plus where the pointer was, so a
/// drop can be routed to whichever field it landed on.
struct Dropped {
    path: Option<PathBuf>,
    pos: Option<eframe::egui::Pos2>,
    hovering: bool,
}

impl Dropped {
    fn collect(ctx: &eframe::egui::Context) -> Self {
        ctx.input(|i| Self {
            path: i.raw.dropped_files.iter().find_map(|f| f.path.clone()),
            pos: i.pointer.interact_pos().or(i.pointer.latest_pos()),
            hovering: !i.raw.hovered_files.is_empty(),
        })
    }

    fn landed_on(&self, rect: eframe::egui::Rect) -> Option<PathBuf> {
        let pos = self.pos?;
        rect.contains(pos).then(|| self.path.clone()).flatten()
    }
}

enum Pick {
    Open,
    Save,
}

fn file_row(
    ui: &mut eframe::egui::Ui,
    label: &str,
    value: &mut Option<PathBuf>,
    drop: &Dropped,
    pick: Pick,
) {
    let row = ui.horizontal(|ui| {
        ui.label(label);
        if ui.button("Browse…").clicked() {
            let dialog = rfd::FileDialog::new();
            let chosen = match pick {
                Pick::Open => dialog.pick_file(),
                Pick::Save => dialog.save_file(),
            };
            if chosen.is_some() {
                *value = chosen;
            }
        }
        match value.as_ref() {
            Some(p) => ui.monospace(p.display().to_string()),
            None => ui.weak("drop a file here, or browse…"),
        };
    });

    let rect = row.response.rect;
    if let Some(path) = drop.landed_on(rect) {
        *value = Some(path);
    }
}

impl App {
    /// A ceiling in bytes, from the MiB shown in the UI. A numeric field spares
    /// the GUI the CLI's `K`/`M`/`G` suffix parsing entirely.
    fn limit(&self) -> usize {
        self.limit_mib.saturating_mul(1024 * 1024)
    }

    /// Draw the darkened anglerfish behind everything. It is dimmed for contrast:
    /// harder in dark mode (dark scrim, light text over it), and in light mode
    /// veiled toward white so the theme's dark text still reads.
    fn paint_background(&mut self, ui: &mut eframe::egui::Ui) {
        use eframe::egui::{Color32, Rect, TextureOptions, pos2};

        let ctx = ui.ctx().clone();
        let (id, size) = {
            let tex = self.background.get_or_insert_with(|| {
                const RGBA: &[u8] =
                    include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/hero.rgba"));
                let image = eframe::egui::ColorImage::from_rgba_unmultiplied([880, 631], RGBA);
                ctx.load_texture("anglerfish-bg", image, TextureOptions::LINEAR)
            });
            (tex.id(), tex.size_vec2())
        };

        let area = ui.max_rect();
        let dest = cover_fit(area, size);
        let uv = Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0));

        let dark = ui.visuals().dark_mode;
        let painter = ui.painter();
        // Tint multiplies the texture down; then a scrim in the theme's direction.
        painter.image(
            id,
            dest,
            uv,
            Color32::from_gray(if dark { 104 } else { 150 }),
        );
        painter.rect_filled(
            area,
            0.0,
            if dark {
                Color32::from_black_alpha(80)
            } else {
                Color32::from_white_alpha(150)
            },
        );
    }

    fn advanced(&mut self, ui: &mut eframe::egui::Ui, relevant: bool) {
        if !relevant {
            return;
        }
        eframe::egui::CollapsingHeader::new("Advanced")
            .default_open(false)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label("Max decompressed");
                    ui.add(eframe::egui::DragValue::new(&mut self.limit_mib).suffix(" MiB"));
                });
                ui.weak(
                    "DEFLATE expands by up to 1032:1, so a hostile file can ask for \
                     far more memory than its size suggests. Raise this only for a \
                     large cover you trust.",
                );
            });
    }

    fn embed_ui(&mut self, ui: &mut eframe::egui::Ui, drop: &Dropped) {
        ui.label("Cover");
        ui.indent("cover", |ui| {
            ui.radio_value(
                &mut self.cover_kind,
                CoverKind::None,
                "None — carrier decompresses to nothing",
            );
            ui.radio_value(&mut self.cover_kind, CoverKind::Raw, "Raw file");
            ui.radio_value(
                &mut self.cover_kind,
                CoverKind::Compressed,
                "Compressed file (gzip, zlib, PNG, ZIP, PDF, TIFF, …) or raw DEFLATE",
            );
            if self.cover_kind != CoverKind::None {
                file_row(ui, "File", &mut self.cover, drop, Pick::Open);
            }
            if self.cover_kind == CoverKind::Compressed {
                ui.weak(
                    "Want a fancy checksum too? Use Watermark > Fancy checksum and tick \
                     “Also wedge a message”: it does both in one pass.",
                );
            }
        });

        ui.add_space(6.0);
        file_row(ui, "Message", &mut self.message, drop, Pick::Open);
        file_row(ui, "Output ", &mut self.output, drop, Pick::Save);
        ui.add_space(6.0);
        self.advanced(ui, self.cover_kind == CoverKind::Compressed);

        let cover_ready = self.cover_kind == CoverKind::None || self.cover.is_some();
        let ready = cover_ready && self.message.is_some() && self.output.is_some();

        ui.add_space(6.0);
        if ui
            .add_enabled(ready, eframe::egui::Button::new("  Embed  "))
            .clicked()
        {
            let cover = match (self.cover_kind, self.cover.clone()) {
                (CoverKind::None, _) => Cover::None,
                (CoverKind::Raw, Some(p)) => Cover::Raw(p),
                (CoverKind::Compressed, Some(p)) => Cover::Compressed(p),
                _ => return,
            };
            self.status = job::run(Job::Embed {
                cover,
                message: self.message.clone().unwrap(),
                output: self.output.clone().unwrap(),
                limit: self.limit(),
            })
            .map(Some);
        }
    }

    fn watermark_ui(&mut self, ui: &mut eframe::egui::Ui, drop: &Dropped) {
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.wm_mode, WmMode::Variants, "Variants");
            ui.selectable_value(&mut self.wm_mode, WmMode::Fancy, "Fancy checksum");
        });
        ui.separator();
        match self.wm_mode {
            WmMode::Variants => self.variants_ui(ui, drop),
            // The readout and its zoomed maps run long; let the panel scroll.
            WmMode::Fancy => {
                eframe::egui::ScrollArea::vertical()
                    .auto_shrink([false, true])
                    .show(ui, |ui| self.fancy_ui(ui, drop));
            }
        }
    }

    fn variants_ui(&mut self, ui: &mut eframe::egui::Ui, drop: &Dropped) {
        file_row(
            ui,
            "Cover (compressed)",
            &mut self.wm_cover,
            drop,
            Pick::Open,
        );
        ui.horizontal(|ui| {
            ui.label("Variants");
            ui.add(eframe::egui::DragValue::new(&mut self.count));
        });
        file_row(
            ui,
            "Output prefix    ",
            &mut self.wm_prefix,
            drop,
            Pick::Save,
        );
        if let Some(prefix) = self.wm_prefix.as_ref() {
            let name = prefix
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            ui.weak(format!(
                "writes {name}.0 … {name}.{}",
                self.count.saturating_sub(1)
            ));
        }
        ui.add_space(6.0);
        self.advanced(ui, true);

        let ready = self.wm_cover.is_some() && self.wm_prefix.is_some() && self.count > 0;
        ui.add_space(6.0);
        if ui
            .add_enabled(ready, eframe::egui::Button::new("  Write variants  "))
            .clicked()
        {
            self.status = job::run(Job::Watermark {
                cover: self.wm_cover.clone().unwrap(),
                count: self.count,
                prefix: self.wm_prefix.clone().unwrap(),
                limit: self.limit(),
            })
            .map(Some);
        }
    }

    fn fancy_ui(&mut self, ui: &mut eframe::egui::Ui, drop: &Dropped) {
        use eframe::egui::{Button, Color32, DragValue, TextEdit};

        // Drain whatever the grind thread has reported since last frame.
        let running = if let Some(run) = self.fancy_run.as_mut() {
            if let Ok(outcome) = run.rx.try_recv() {
                run.outcome = Some(outcome);
            }
            run.outcome.is_none()
        } else {
            false
        };

        file_row(
            ui,
            "Cover (compressed)",
            &mut self.wm_cover,
            drop,
            Pick::Open,
        );
        ui.horizontal(|ui| {
            ui.label("Fragments");
            ui.add(
                TextEdit::singleline(&mut self.fancy_fragments).hint_text("1337, c0ffee, abcdef"),
            );
        });
        ui.weak("comma-separated hex; the first one to appear in the checksum wins");
        ui.horizontal(|ui| {
            ui.label("Checksum");
            ui.selectable_value(&mut self.fancy_hash, HashKind::Md5, "MD5");
            ui.selectable_value(&mut self.fancy_hash, HashKind::Sha256, "SHA-256");
            ui.selectable_value(&mut self.fancy_hash, HashKind::Crc32, "CRC-32")
                .on_hover_text("the CRC-32 of gzip/PNG/ZIP: 8 hex digits, cheap per try");
            ui.separator();
            ui.label("Position");
            ui.selectable_value(&mut self.fancy_at, Placement::Anywhere, "anywhere");
            ui.selectable_value(&mut self.fancy_at, Placement::Prefix, "prefix");
            ui.selectable_value(&mut self.fancy_at, Placement::Suffix, "suffix");
        });
        let typed: Vec<String> = self
            .fancy_fragments
            .split(',')
            .map(|f| f.trim().to_string())
            .filter(|f| !f.is_empty())
            .collect();
        if let Some(long) = too_long(&typed, self.fancy_hash) {
            ui.colored_label(Color32::from_rgb(220, 80, 80), long);
        }
        ui.horizontal(|ui| {
            ui.label("Max tries");
            ui.add_enabled(
                !self.fancy_uncapped,
                DragValue::new(&mut self.fancy_max_tries).speed(50_000.0),
            );
            ui.checkbox(&mut self.fancy_uncapped, "Uncapped");
        });
        ui.horizontal(|ui| {
            ui.label("Threads");
            ui.add(DragValue::new(&mut self.fancy_threads).range(1..=self.cores));
            ui.weak(format!("of {} cores", self.cores));
            if self.fancy_threads == 1 {
                ui.weak("· same result every run");
            } else {
                ui.weak("· first worker to hit wins");
            }
        });
        ui.add_space(4.0);
        ui.checkbox(&mut self.fancy_wedge, "Also wedge a message");
        if self.fancy_wedge {
            ui.indent("fancy_wedge", |ui| {
                file_row(ui, "Message", &mut self.fancy_message, drop, Pick::Open);
                ui.weak("every try is a full wedge, so a long message makes each try slower");
            });
        } else {
            ui.weak("grinding a file that already holds a wedged message erases that message");
        }
        file_row(
            ui,
            "Output           ",
            &mut self.fancy_output,
            drop,
            Pick::Save,
        );
        ui.add_space(6.0);
        self.advanced(ui, true);
        ui.add_space(6.0);

        let wedging = self.fancy_wedge;
        if !running {
            ui.label(self.fancy_plan());
        }
        if running {
            ui.horizontal(|ui| {
                let Some(run) = self.fancy_run.as_ref() else {
                    return;
                };
                if ui.button("  Stop  ").clicked() {
                    run.cancel.store(true, Ordering::Relaxed);
                }
                let paused = run.paused.load(Ordering::Relaxed);
                let toggle = if paused { "  Resume  " } else { "  Pause  " };
                if ui
                    .button(toggle)
                    .on_hover_text("pause hands every core back; the clock stops too")
                    .clicked()
                {
                    run.paused.store(!paused, Ordering::Relaxed);
                }
                if paused {
                    ui.label("paused");
                } else {
                    ui.spinner();
                    ui.label(if wedging {
                        "wedging + grinding…"
                    } else {
                        "grinding…"
                    });
                }
            });
        } else {
            let ready = self.wm_cover.is_some()
                && self.fancy_output.is_some()
                && !self.fancy_fragments.trim().is_empty()
                && (!wedging || self.fancy_message.is_some());
            let label = if wedging {
                "  Wedge + Grind  "
            } else {
                "  Grind  "
            };
            if ui.add_enabled(ready, Button::new(label)).clicked() {
                let ctx = ui.ctx().clone();
                self.start_fancy(&ctx);
            }
        }

        if let Some(run) = self.fancy_run.as_ref()
            && let Some(stats) = run.stats.as_ref()
        {
            let timing = match &run.meter {
                Some(meter) => {
                    let m = meter
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    grind_view::Timing {
                        active: m.active(),
                        rates: m.rates(),
                        finished: !running,
                    }
                }
                None => grind_view::Timing {
                    active: std::time::Duration::ZERO,
                    rates: None,
                    finished: !running,
                },
            };
            if running {
                // Rates and ETAs move even when tries are slow to come.
                ui.ctx()
                    .request_repaint_after(std::time::Duration::from_millis(250));
            }
            ui.add_space(4.0);
            grind_view::show(ui, stats, run.chance, &timing, &mut self.heatmap);
        }

        if let Some(Some(outcome)) = self.fancy_run.as_ref().map(|r| r.outcome.as_ref()) {
            ui.add_space(4.0);
            match outcome {
                Ok(msg) => ui.colored_label(Color32::from_rgb(120, 200, 130), msg),
                Err(msg) => ui.colored_label(Color32::from_rgb(220, 80, 80), msg),
            };
        }
    }

    /// One line saying what the button will do with the fields as they stand,
    /// so it is plain whether a message goes in as well as the checksum.
    fn fancy_plan(&self) -> String {
        let name = |p: &Option<PathBuf>| {
            p.as_ref()
                .and_then(|p| p.file_name())
                .map_or("…".to_string(), |n| n.to_string_lossy().into_owned())
        };
        let targets = if self.fancy_fragments.trim().is_empty() {
            "…".to_string()
        } else {
            self.fancy_fragments.trim().to_string()
        };
        if self.fancy_wedge {
            format!(
                "This will: hide {} in {}, and grind until its checksum shows {} — one output file with both.",
                name(&self.fancy_message),
                name(&self.wm_cover),
                targets
            )
        } else {
            format!(
                "This will: grind {} until its checksum shows {} — no message is hidden.",
                name(&self.wm_cover),
                targets
            )
        }
    }

    /// Spawn the grind on a background thread and keep the handle. The thread
    /// reads the cover, grinds, writes the winner, and reports progress/result
    /// over a channel; it repaints the window on each message so the UI ticks.
    fn start_fancy(&mut self, ctx: &eframe::egui::Context) {
        use deepflate::variate::fancy::{self, Stopped};

        let (Some(cover), Some(output)) = (self.wm_cover.clone(), self.fancy_output.clone()) else {
            return;
        };
        let fragments: Vec<String> = self
            .fancy_fragments
            .to_ascii_lowercase()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if fragments.is_empty() || fragments.iter().any(|f| !fancy::valid_target(f)) {
            self.fancy_run = Some(finished(Err(
                "each fragment must be non-empty hex ([0-9a-f]), comma-separated".to_string(),
            )));
            return;
        }
        if let Some(long) = too_long(&fragments, self.fancy_hash) {
            self.fancy_run = Some(finished(Err(long)));
            return;
        }

        if self.fancy_wedge && self.fancy_message.is_none() {
            self.fancy_run = Some(finished(Err(
                "“Also wedge a message” is ticked but no message file is set".to_string(),
            )));
            return;
        }
        let message_path = self
            .fancy_wedge
            .then(|| self.fancy_message.clone())
            .flatten();
        let (kind, placement, limit) = (self.fancy_hash, self.fancy_at, self.limit());
        let threads = self.fancy_threads.clamp(1, self.cores);
        let max_tries = if self.fancy_uncapped {
            u64::MAX
        } else {
            self.fancy_max_tries
        };
        let digest_len = kind.hex_len();
        let chance = {
            let refs: Vec<&str> = fragments.iter().map(String::as_str).collect();
            odds::hit_chance(&refs, placement, digest_len)
        };
        let stats = Arc::new(GrindStats::new(&fragments, placement, digest_len));
        let (tx, rx) = std::sync::mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let paused = Arc::new(AtomicBool::new(false));
        let done = Arc::new(AtomicBool::new(false));
        let meter = Arc::new(Mutex::new(clock::Meter::new(
            std::time::Instant::now(),
            &stats,
        )));
        let (cancel_worker, stats_worker, ctx_progress, ctx_done) =
            (cancel.clone(), stats.clone(), ctx.clone(), ctx.clone());
        let (paused_worker, done_worker) = (paused.clone(), done.clone());

        // The timer: adds up active grinding time and samples the counters,
        // independent of whether the window is repainting (or even shown).
        {
            let (meter, stats, paused, done) =
                (meter.clone(), stats.clone(), paused.clone(), done.clone());
            std::thread::spawn(move || {
                loop {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    let last = done.load(Ordering::Relaxed);
                    meter
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .tick(
                            std::time::Instant::now(),
                            !paused.load(Ordering::Relaxed),
                            &stats,
                        );
                    if last {
                        break;
                    }
                }
            });
        }

        std::thread::spawn(move || {
            let done: Result<String, String> = (|| {
                let bytes = std::fs::read(&cover)
                    .map_err(|e| format!("reading {}: {e}", cover.display()))?;
                let refs: Vec<&str> = fragments.iter().map(String::as_str).collect();
                let message = message_path
                    .as_ref()
                    .map(|p| std::fs::read(p).map_err(|e| format!("reading {}: {e}", p.display())))
                    .transpose()?;
                let outcome = fancy::grind(
                    &bytes,
                    limit,
                    &fancy::Search {
                        kind,
                        targets: &refs,
                        placement,
                        max_tries,
                        threads,
                        message: message.as_deref(),
                    },
                    |n, digest| {
                        // Called every attempt: record the digest and check the Stop
                        // flag promptly, but only ask for a repaint now and then.
                        stats_worker.observe(n, digest);
                        if n.is_multiple_of(1024) {
                            ctx_progress.request_repaint();
                        }
                        // Paused: park here between attempts, so the cores go
                        // idle, until Resume or Stop.
                        while paused_worker.load(Ordering::Relaxed)
                            && !cancel_worker.load(Ordering::Relaxed)
                        {
                            std::thread::sleep(std::time::Duration::from_millis(50));
                        }
                        !cancel_worker.load(Ordering::Relaxed)
                    },
                )
                .map_err(|e| format!("cannot read cover: {e}"))?;
                match outcome {
                    Ok(win) => {
                        std::fs::write(&output, &win.compressed)
                            .map_err(|e| format!("writing {}: {e}", output.display()))?;
                        let carried = message.as_ref().map_or(String::new(), |m| {
                            format!(" (with the {}-byte message wedged in)", m.len())
                        });
                        Ok(format!(
                            "found `{}` after {} tries — {}\nwrote {}{carried}",
                            win.fragment,
                            win.attempts,
                            win.digest,
                            output.display()
                        ))
                    }
                    Err((Stopped::HitLimit, n)) => Err(format!(
                        "no match in {n} tries (raise Max tries or add fragments)"
                    )),
                    Err((Stopped::Exhausted, n)) => Err(format!(
                        "ran out of variants after {n} — this cover is too uniform for these targets"
                    )),
                    Err((Stopped::Cancelled, n)) => Err(format!("stopped after {n} tries")),
                }
            })();
            done_worker.store(true, Ordering::Relaxed);
            let _ = tx.send(done);
            ctx_done.request_repaint();
        });

        self.fancy_run = Some(FancyRun {
            rx,
            cancel,
            paused,
            stats: Some(stats),
            meter: Some(meter),
            chance,
            outcome: None,
        });
    }

    fn status_ui(&self, ui: &mut eframe::egui::Ui) {
        match &self.status {
            Ok(None) => {}
            Err(message) => {
                ui.colored_label(eframe::egui::Color32::from_rgb(220, 80, 80), message);
            }
            Ok(Some(Stats::Embed(s))) => {
                ui.strong(format!(
                    "Wrote {} ({}) — equivalent to `deepflate {}`",
                    s.output.display(),
                    bytes(s.carrier_bytes),
                    s.command,
                ));
                ui.add_space(4.0);
                let padding = s.channel_bytes.saturating_sub(s.framed_bytes);
                ui.monospace(format!(
                    "message   {:>12}  → framed {} → {} block(s), {} of channel ({} padding)",
                    bytes(s.message_bytes),
                    bytes(s.framed_bytes),
                    s.chunks,
                    bytes(s.channel_bytes),
                    bytes(padding),
                ));
                ui.monospace(format!(
                    "cover     {:>12}  → carrier {}",
                    bytes(s.cover_bytes),
                    bytes(s.carrier_bytes),
                ));
                ui.monospace(format!(
                    "plain     {:>12}  → stego cost {} ({})",
                    bytes(s.baseline_bytes),
                    bytes(s.carrier_bytes.saturating_sub(s.baseline_bytes)),
                    percent(s.carrier_bytes, s.baseline_bytes),
                ));
                ui.monospace(format!(
                    "carrier   {:>12}  blocks, {} match(es) kept{}",
                    s.blocks,
                    s.matches_kept,
                    if s.stored_tail_tokens > 0 {
                        ", stored tail"
                    } else {
                        ""
                    },
                ));
            }
            Ok(Some(Stats::Watermark(s))) => {
                ui.strong(format!(
                    "Wrote {} of {} requested variant(s) to {}.0 …",
                    s.written,
                    s.requested,
                    s.prefix.display(),
                ));
                ui.add_space(4.0);
                ui.monospace(format!(
                    "cover     {:>12}  decompressed",
                    bytes(s.cover_bytes)
                ));
                ui.monospace(format!(
                    "variants  {:>12} … {}",
                    bytes(s.smallest),
                    bytes(s.largest)
                ));
                if s.all_same_output {
                    ui.monospace("verified  all decompress to identical bytes");
                } else {
                    ui.colored_label(
                        eframe::egui::Color32::from_rgb(220, 80, 80),
                        "verified  MISMATCH — a variant did not reproduce the cover",
                    );
                }
                if s.written < s.requested {
                    ui.weak("fewer than requested: the stream offers no further distinct forms");
                }
            }
        }
    }
}

/// Where to draw an image of `size` so it covers `area` completely: scaled to
/// whichever axis needs the most, centred, and cropped rather than squashed.
///
/// Pulled out of the painting so it can be checked directly. It is ordinary
/// geometry — the alternative is rendering pixels and comparing them, which
/// tests the same arithmetic through a GPU, a stored image, and every font and
/// driver difference between one machine and the next.
fn cover_fit(area: eframe::egui::Rect, size: eframe::egui::Vec2) -> eframe::egui::Rect {
    let scale = (area.width() / size.x).max(area.height() / size.y);
    eframe::egui::Rect::from_center_size(area.center(), size * scale)
}

/// Why a fragment can never match a `kind` digest, if one is longer than it.
fn too_long(fragments: &[String], kind: HashKind) -> Option<String> {
    fragments
        .iter()
        .find(|f| f.len() > kind.hex_len())
        .map(|f| {
            format!(
                "`{f}` is {} digits, but a {} is only {} — it can never match",
                f.len(),
                kind.name(),
                kind.hex_len()
            )
        })
}

/// Cores the grind may spread across: the OS's count, or 1 if it will not say.
fn available_cores() -> usize {
    std::thread::available_parallelism().map_or(1, |n| n.get())
}

fn bytes(n: usize) -> String {
    if n < 1024 {
        format!("{n} B")
    } else if n < 1024 * 1024 {
        format!("{:.1} KiB", n as f64 / 1024.0)
    } else {
        format!("{:.1} MiB", n as f64 / (1024.0 * 1024.0))
    }
}

fn percent(now: usize, base: usize) -> String {
    if base == 0 {
        return "n/a".to_string();
    }
    format!("{:+.1}%", (now as f64 / base as f64 - 1.0) * 100.0)
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut eframe::egui::Ui, _frame: &mut eframe::Frame) {
        self.paint_background(ui);
        let drop = Dropped::collect(ui.ctx());

        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.mode, Mode::Embed, "Embed message");
            ui.selectable_value(&mut self.mode, Mode::Watermark, "Watermark");
        });
        ui.separator();

        if drop.hovering {
            ui.weak("release over a field to set it");
        }

        match self.mode {
            Mode::Embed => self.embed_ui(ui, &drop),
            Mode::Watermark => self.watermark_ui(ui, &drop),
        }

        ui.separator();
        self.status_ui(ui);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use eframe::egui::{Rect, pos2, vec2};
    use egui_kittest::{
        Harness,
        kittest::{NodeT, Queryable},
    };

    /// Nothing being dragged — the ordinary state every panel is drawn in.
    fn no_drop() -> Dropped {
        Dropped {
            path: None,
            pos: None,
            hovering: false,
        }
    }

    /// Draw one panel headlessly and hand back the harness to query.
    ///
    /// The panels are immediate-mode: they *are* their draw calls, so the only
    /// way to test them is to run one and look at what appeared. Without this
    /// every `*_ui` method can be replaced with a no-op — the panel silently
    /// stops existing, and no assertion elsewhere can tell.
    fn draw(panel: impl FnMut(&mut eframe::egui::Ui, &mut App) + 'static) -> Harness<'static, App> {
        draw_with(App::default(), panel)
    }

    /// As `draw`, with the app put into a chosen state first.
    fn draw_with(
        app: App,
        panel: impl FnMut(&mut eframe::egui::Ui, &mut App) + 'static,
    ) -> Harness<'static, App> {
        let mut harness = Harness::new_ui_state(panel, app);
        harness.run();
        harness
    }

    fn some_path() -> Option<PathBuf> {
        Some(PathBuf::from("/tmp/deepflate_gui_probe"))
    }

    /// Whether the action button of a panel is clickable in the given state.
    /// Every `ready` expression here gates exactly one `add_enabled`, so this is
    /// the only thing those conditions do.
    fn button_enabled(
        app: App,
        label: &str,
        panel: impl FnMut(&mut eframe::egui::Ui, &mut App) + 'static,
    ) -> bool {
        !draw_with(app, panel)
            .get_by_label(label)
            .accesskit_node()
            .is_disabled()
    }

    #[test]
    fn bytes_switches_unit_at_each_boundary() {
        // The two thresholds are where this can be wrong without looking wrong:
        // one byte either side of 1 KiB and of 1 MiB. Sizes in between round the
        // same whichever branch they take.
        assert_eq!(bytes(0), "0 B");
        assert_eq!(bytes(1023), "1023 B");
        assert_eq!(bytes(1024), "1.0 KiB");
        assert_eq!(bytes(1024 * 1024 - 1), "1024.0 KiB");
        assert_eq!(bytes(1024 * 1024), "1.0 MiB");
        assert_eq!(bytes(1024 * 1024 * 3 / 2), "1.5 MiB");
    }

    #[test]
    fn percent_is_signed_relative_growth() {
        // Reported next to a size, so the sign and the reference point are the
        // whole meaning: +50% must be "half again", not "half of".
        assert_eq!(percent(100, 0), "n/a", "no base, no ratio");
        assert_eq!(percent(100, 100), "+0.0%");
        assert_eq!(percent(150, 100), "+50.0%");
        assert_eq!(percent(50, 100), "-50.0%");
    }

    #[test]
    fn the_decompression_limit_is_the_field_in_bytes() {
        let limit = |mib| {
            App {
                limit_mib: mib,
                ..App::default()
            }
            .limit()
        };
        assert_eq!(limit(3), 3 * 1024 * 1024);
        assert_eq!(limit(0), 0);
        assert_eq!(
            limit(usize::MAX),
            usize::MAX,
            "an absurd field value saturates rather than wrapping to something small"
        );
    }

    #[test]
    fn a_drop_lands_only_on_the_field_beneath_the_pointer() {
        let rect = Rect::from_min_size(pos2(0.0, 0.0), vec2(10.0, 10.0));
        let dropped = |pos| Dropped {
            path: Some(PathBuf::from("/tmp/x.raw")),
            pos,
            hovering: false,
        };

        assert_eq!(
            dropped(Some(pos2(5.0, 5.0))).landed_on(rect),
            Some(PathBuf::from("/tmp/x.raw")),
            "a pointer inside the field takes the file"
        );
        assert_eq!(
            dropped(Some(pos2(50.0, 50.0))).landed_on(rect),
            None,
            "a pointer elsewhere must not claim it — every field would take it"
        );
        assert_eq!(
            dropped(None).landed_on(rect),
            None,
            "no pointer position, nothing to route"
        );
        assert_eq!(
            Dropped {
                path: None,
                pos: Some(pos2(5.0, 5.0)),
                hovering: false
            }
            .landed_on(rect),
            None,
            "hovering with no file dropped yet"
        );
    }

    #[test]
    fn the_embed_panel_draws_its_fields() {
        let harness = draw(|ui, app| app.embed_ui(ui, &no_drop()));
        for label in [
            "Cover",
            "Raw file",
            "Compressed file (gzip, zlib, PNG, ZIP, PDF, TIFF, …) or raw DEFLATE",
            "Message",
        ] {
            assert!(
                harness.query_by_label(label).is_some(),
                "the embed panel should offer `{label}`"
            );
        }
    }

    #[test]
    fn the_variants_panel_draws_its_fields() {
        let harness = draw(|ui, app| app.variants_ui(ui, &no_drop()));
        for label in ["Cover (compressed)", "Variants"] {
            assert!(
                harness.query_by_label(label).is_some(),
                "the variants panel should offer `{label}`"
            );
        }
    }

    #[test]
    fn the_fancy_panel_draws_every_grind_control() {
        // Each of these maps to a CLI flag, so a panel that quietly stops drawing
        // one leaves that setting unreachable from the GUI.
        let harness = draw(|ui, app| app.fancy_ui(ui, &no_drop()));
        for label in [
            "Fragments",
            "Checksum",
            "MD5",
            "SHA-256",
            "Position",
            "Max tries",
            "Uncapped",
            "Threads",
        ] {
            assert!(
                harness.query_by_label(label).is_some(),
                "the fancy panel should offer `{label}`"
            );
        }
    }

    /// A finished run whose stats saw a few digests — the readout outlives
    /// the grind, so this is also the state a user is left looking at.
    fn run_with_stats(targets: &[&str], placement: Placement) -> FancyRun {
        let owned: Vec<String> = targets.iter().map(|t| t.to_string()).collect();
        let stats = GrindStats::new(&owned, placement, 32);
        for n in 1..=50u64 {
            stats.observe(
                n,
                &format!("{:032x}", u128::from(n) * 0x0123_4567_89ab_cdef_0123),
            );
        }
        let (_tx, rx) = std::sync::mpsc::channel();
        FancyRun {
            rx,
            cancel: Arc::new(AtomicBool::new(false)),
            paused: Arc::new(AtomicBool::new(false)),
            stats: Some(Arc::new(stats)),
            meter: None,
            chance: odds::hit_chance(targets, placement, 32),
            outcome: Some(Err("stopped after 50 tries".into())),
        }
    }

    #[test]
    fn a_run_draws_its_odds_counts_and_heatmap() {
        // The readout is drawn from the shared stats; one line per target length,
        // and the heatmap stays folded until asked for.
        let app = App {
            fancy_run: Some(run_with_stats(
                &["beef", "1337", "c0ffee"],
                Placement::Anywhere,
            )),
            ..App::default()
        };
        let mut harness = draw_with(app, |ui, app| app.fancy_ui(ui, &no_drop()));
        assert!(harness.query_by_label_contains("4-digit: ").is_some());
        assert!(harness.query_by_label_contains("6-digit: ").is_some());
        assert!(harness.query_by_label_contains("expected ≈").is_some());
        assert!(harness.query_by_label_contains("active ").is_some());
        // Dropped on request: coverage is the progress measure now.
        assert!(
            harness
                .query_by_label_contains("would have hit by now")
                .is_none()
        );
        assert!(harness.query_by_label_contains("half of grinds").is_none());
        assert!(
            harness.query_by_label("nothing seen").is_none(),
            "the heatmap starts folded"
        );

        harness.get_by_label("Heatmap").click();
        harness.run();
        assert!(harness.query_by_label("nothing seen").is_some());
        assert!(
            harness
                .query_by_label_contains("6 digits: c0ffee")
                .is_some(),
            "two target lengths means a picker"
        );
    }

    #[test]
    fn the_grind_defaults_to_every_core_and_says_what_one_thread_buys() {
        let app = App::default();
        assert_eq!(app.fancy_threads, app.cores);
        assert!(app.cores >= 1);
        let one = App {
            fancy_threads: 1,
            ..App::default()
        };
        let harness = draw_with(one, |ui, app| app.fancy_ui(ui, &no_drop()));
        assert!(
            harness
                .query_by_label_contains("same result every run")
                .is_some()
        );
    }

    #[test]
    fn the_fancy_panel_says_whether_a_message_goes_in_too() {
        // Grind alone by default, and the panel says no message is hidden.
        let plain = draw(|ui, app| app.fancy_ui(ui, &no_drop()));
        assert!(plain.query_by_label("  Grind  ").is_some());
        assert!(
            plain
                .query_by_label_contains("no message is hidden")
                .is_some()
        );
        assert!(plain.query_by_label("  Wedge + Grind  ").is_none());

        // Ticked: the button and the plan both name the wedge.
        let wedging = App {
            fancy_wedge: true,
            fancy_message: Some(PathBuf::from("/tmp/secret.txt")),
            fancy_fragments: "c0de".into(),
            ..App::default()
        };
        let both = draw_with(wedging, |ui, app| app.fancy_ui(ui, &no_drop()));
        assert!(both.query_by_label("  Wedge + Grind  ").is_some());
        assert!(both.query_by_label_contains("hide secret.txt").is_some());
        assert!(
            both.query_by_label_contains("one output file with both")
                .is_some()
        );
    }

    #[test]
    fn wedge_and_grind_waits_for_the_message() {
        let ready = |message: Option<PathBuf>| {
            button_enabled(
                App {
                    wm_cover: some_path(),
                    fancy_output: some_path(),
                    fancy_fragments: "ab".into(),
                    fancy_wedge: true,
                    fancy_message: message,
                    ..App::default()
                },
                "  Wedge + Grind  ",
                |ui, a| a.fancy_ui(ui, &no_drop()),
            )
        };
        assert!(!ready(None), "ticked but no message: nothing to wedge");
        assert!(ready(some_path()));
    }

    #[test]
    fn the_embed_tab_points_compressed_covers_at_wedge_and_grind() {
        let app = App {
            cover_kind: CoverKind::Compressed,
            ..App::default()
        };
        let harness = draw_with(app, |ui, app| app.embed_ui(ui, &no_drop()));
        assert!(
            harness
                .query_by_label_contains("Also wedge a message")
                .is_some()
        );
    }

    #[test]
    fn a_fragment_longer_than_a_crc_is_flagged_and_refused() {
        let app = App {
            fancy_hash: HashKind::Crc32,
            fancy_fragments: "deadbeef, c0ffee1234".into(),
            ..App::default()
        };
        let harness = draw_with(app, |ui, app| app.fancy_ui(ui, &no_drop()));
        assert!(harness.query_by_label("CRC-32").is_some());
        assert!(
            harness
                .query_by_label_contains("`c0ffee1234` is 10 digits, but a CRC-32 is only 8")
                .is_some()
        );

        let mut app = App {
            wm_cover: some_path(),
            fancy_output: some_path(),
            fancy_hash: HashKind::Crc32,
            fancy_fragments: "c0ffee1234".into(),
            ..App::default()
        };
        app.start_fancy(&eframe::egui::Context::default());
        let outcome = format!("{:?}", app.fancy_run.unwrap().outcome);
        assert!(outcome.contains("can never match"), "{outcome}");

        // Eight digits is the whole CRC, and fine.
        let ok = App {
            fancy_hash: HashKind::Crc32,
            fancy_fragments: "deadbeef".into(),
            ..App::default()
        };
        let harness = draw_with(ok, |ui, app| app.fancy_ui(ui, &no_drop()));
        assert!(harness.query_by_label_contains("can never match").is_none());
    }

    #[test]
    fn a_long_target_reports_an_estimated_count() {
        let app = App {
            fancy_run: Some(run_with_stats(&["deadbeef"], Placement::Prefix)),
            ..App::default()
        };
        let harness = draw_with(app, |ui, app| app.fancy_ui(ui, &no_drop()));
        assert!(harness.query_by_label_contains("8-digit: ≈").is_some());
    }

    #[test]
    fn a_zoomed_heatmap_opens_below_and_closes_with_its_x() {
        let mut app = App {
            fancy_run: Some(run_with_stats(&["deadbeef"], Placement::Prefix)),
            ..App::default()
        };
        app.heatmap.open_zoom(0, 2);
        // Tall enough that the zoomed maps under the 640 px main map are on
        // screen, where clicks land.
        let mut harness = Harness::builder()
            .with_size(vec2(900.0, 2600.0))
            .build_ui_state(|ui, app: &mut App| app.fancy_ui(ui, &no_drop()), app);
        harness.run();
        harness.get_by_label("Heatmap").click();
        harness.run();
        // deadbeef: main map by "dead", then "dead…" by one digit, then
        // "deadb…" by three, one fragment per cell.
        assert!(
            harness
                .query_by_label_contains("dead… — each cell covers 4,096")
                .is_some()
        );
        assert!(
            harness
                .query_by_label_contains("deadb… — each cell is one fragment")
                .is_some()
        );

        // The close button on the outer zoom closes it and everything under it.
        harness.get_all_by_label("close").next().unwrap().click();
        harness.run();
        assert!(
            harness
                .query_by_label_contains("dead… — each cell")
                .is_none()
        );
        assert!(
            harness
                .query_by_label_contains("deadb… — each cell")
                .is_none()
        );
    }

    #[test]
    fn pause_parks_the_grind_and_resume_releases_it() {
        // A live run: the spinner keeps asking for frames, so step by hand.
        let mut run = run_with_stats(&["ab"], Placement::Prefix);
        run.outcome = None;
        let app = App {
            fancy_run: Some(run),
            ..App::default()
        };
        let mut harness =
            Harness::new_ui_state(|ui, app: &mut App| app.fancy_ui(ui, &no_drop()), app);
        harness.step();
        harness.get_by_label("  Pause  ").click();
        harness.step();
        harness.step();
        let paused = |h: &Harness<App>| {
            h.state()
                .fancy_run
                .as_ref()
                .unwrap()
                .paused
                .load(Ordering::Relaxed)
        };
        assert!(paused(&harness));
        assert!(harness.query_by_label("paused").is_some());
        harness.get_by_label("  Resume  ").click();
        harness.step();
        harness.step();
        assert!(!paused(&harness));
        assert!(harness.query_by_label("  Stop  ").is_some());
    }

    #[test]
    fn a_rejected_run_draws_no_readout() {
        let app = App {
            fancy_run: Some(finished(Err("bad".into()))),
            ..App::default()
        };
        let harness = draw_with(app, |ui, app| app.fancy_ui(ui, &no_drop()));
        assert!(harness.query_by_label("Heatmap").is_none());
    }

    #[test]
    fn the_advanced_section_draws_the_decompression_bound() {
        let harness = draw(|ui, app| app.advanced(ui, true));
        assert!(harness.query_by_label("Advanced").is_some());
    }

    #[test]
    fn the_embed_button_waits_for_every_field_it_will_use() {
        let embed = |app| {
            button_enabled(app, "  Embed  ", |ui, a: &mut App| {
                a.embed_ui(ui, &no_drop())
            })
        };

        assert!(
            embed(App {
                cover_kind: CoverKind::None,
                message: some_path(),
                output: some_path(),
                ..App::default()
            }),
            "a bare carrier needs no cover file, only a message and a destination"
        );
        assert!(
            embed(App {
                cover_kind: CoverKind::Raw,
                cover: some_path(),
                message: some_path(),
                output: some_path(),
                ..App::default()
            }),
            "with a cover file chosen, everything is present"
        );
        assert!(
            !embed(App {
                cover_kind: CoverKind::Raw,
                cover: None,
                message: some_path(),
                output: some_path(),
                ..App::default()
            }),
            "a cover kind that reads a file must not run without one"
        );
        for missing in ["message", "output"] {
            let mut app = App {
                cover_kind: CoverKind::None,
                message: some_path(),
                output: some_path(),
                ..App::default()
            };
            if missing == "message" {
                app.message = None;
            } else {
                app.output = None;
            }
            assert!(!embed(app), "no {missing}, nothing to run");
        }
    }

    #[test]
    fn the_cover_file_row_appears_only_for_kinds_that_read_one() {
        let has_file_row = |kind| {
            draw_with(
                App {
                    cover_kind: kind,
                    ..App::default()
                },
                |ui, a: &mut App| a.embed_ui(ui, &no_drop()),
            )
            .query_by_label("File")
            .is_some()
        };
        assert!(has_file_row(CoverKind::Raw));
        assert!(has_file_row(CoverKind::Compressed));
        assert!(
            !has_file_row(CoverKind::None),
            "a bare carrier has no cover to choose, so offering the row invites a dead field"
        );
    }

    #[test]
    fn the_decompression_bound_is_offered_only_where_it_bites() {
        // It caps what a *compressed* cover may inflate to. For the other kinds
        // there is nothing to inflate, so the control would be inert.
        let shown = |relevant| {
            draw_with(App::default(), move |ui, a: &mut App| {
                a.advanced(ui, relevant)
            })
            .query_by_label("Advanced")
            .is_some()
        };
        assert!(shown(true));
        assert!(!shown(false));
    }

    #[test]
    fn the_variants_button_waits_for_both_paths_and_a_positive_count() {
        let go = |app| {
            button_enabled(app, "  Write variants  ", |ui, a: &mut App| {
                a.variants_ui(ui, &no_drop())
            })
        };
        let ready = || App {
            wm_cover: some_path(),
            wm_prefix: some_path(),
            count: 8,
            ..App::default()
        };
        assert!(go(ready()));
        assert!(
            !go(App {
                wm_cover: None,
                ..ready()
            }),
            "nothing to vary"
        );
        assert!(
            !go(App {
                wm_prefix: None,
                ..ready()
            }),
            "nowhere to write"
        );
        assert!(
            !go(App {
                count: 0,
                ..ready()
            }),
            "zero variants is a no-op, not a run"
        );
    }

    #[test]
    fn the_grind_button_waits_for_a_target_that_is_not_blank() {
        let go = |app| {
            button_enabled(app, "  Grind  ", |ui, a: &mut App| {
                a.fancy_ui(ui, &no_drop())
            })
        };
        let ready = || App {
            wm_cover: some_path(),
            fancy_output: some_path(),
            fancy_fragments: "ab".to_string(),
            ..App::default()
        };
        assert!(go(ready()));
        assert!(!go(App {
            wm_cover: None,
            ..ready()
        }));
        assert!(!go(App {
            fancy_output: None,
            ..ready()
        }));
        assert!(
            !go(App {
                fancy_fragments: "   ".to_string(),
                ..ready()
            }),
            "whitespace is not a target — grinding for it would never finish"
        );
    }

    #[test]
    fn embed_offers_the_decompression_bound_only_for_a_compressed_cover() {
        // Only a compressed cover gets inflated, so only it can overrun the
        // bound. Offering the control for the others would be a dead knob;
        // hiding it for the compressed one would strand the setting.
        let shown = |kind| {
            draw_with(
                App {
                    cover_kind: kind,
                    ..App::default()
                },
                |ui, a: &mut App| a.embed_ui(ui, &no_drop()),
            )
            .query_by_label("Advanced")
            .is_some()
        };
        assert!(shown(CoverKind::Compressed));
        assert!(!shown(CoverKind::Raw));
        assert!(!shown(CoverKind::None));
    }

    #[test]
    fn clicking_embed_runs_the_command_the_cover_kind_selects() {
        // The button maps (kind, file) to a job. Each arm is reachable only by
        // actually pressing it, and a missing arm falls through to a silent
        // return — the click appears to work and nothing happens.
        let dir = std::env::temp_dir();
        let message = dir.join("deepflate_gui_click_msg.bin");
        std::fs::write(&message, b"a message").unwrap();
        let raw = dir.join("deepflate_gui_click_cover.bin");
        std::fs::write(&raw, b"cover text ".repeat(20)).unwrap();
        let compressed = dir.join("deepflate_gui_click_cover.deflate");
        std::fs::write(
            &compressed,
            deepflate::deflate::deflate(&deepflate::lz::compress(&b"cover text ".repeat(20))),
        )
        .unwrap();

        for (kind, cover, expected) in [
            (CoverKind::None, None, "bare"),
            (CoverKind::Raw, Some(raw), "cover"),
            (CoverKind::Compressed, Some(compressed), "wedge"),
        ] {
            let app = App {
                cover_kind: kind,
                cover,
                message: Some(message.clone()),
                output: Some(dir.join(format!("deepflate_gui_click_out_{expected}.bin"))),
                ..App::default()
            };
            let mut harness = draw_with(app, |ui, a: &mut App| a.embed_ui(ui, &no_drop()));
            harness.get_by_label("  Embed  ").click();
            harness.run();

            match harness.state().status {
                Ok(Some(job::Stats::Embed(ref stats))) => assert_eq!(
                    stats.command, expected,
                    "the `{expected}` cover kind should run that command"
                ),
                ref other => panic!("`{expected}`: expected embed stats, got {other:?}"),
            }
        }
    }

    #[test]
    fn the_status_line_reports_a_failure_and_stays_quiet_otherwise() {
        // The status area is the only place a job's outcome is shown. Silent on
        // success-with-nothing-to-say, loud on failure — a panel that stops
        // drawing takes the error message with it.
        let quiet = draw_with(App::default(), |ui, a: &mut App| a.status_ui(ui));
        assert!(
            quiet.query_by_label_contains("cannot").is_none(),
            "a fresh app has nothing to report"
        );

        let failed = draw_with(
            App {
                status: Err("cannot read cover: nope".to_string()),
                ..App::default()
            },
            |ui, a: &mut App| a.status_ui(ui),
        );
        assert!(
            failed
                .query_by_label_contains("cannot read cover")
                .is_some(),
            "a failure must be shown, not swallowed"
        );
    }

    #[test]
    fn the_watermark_tab_switches_between_its_two_modes() {
        let panel = |mode| {
            draw_with(
                App {
                    wm_mode: mode,
                    ..App::default()
                },
                |ui, a: &mut App| a.watermark_ui(ui, &no_drop()),
            )
        };
        // Asserted on labels unique to one mode. "Variants" itself is no good —
        // it names both the tab and the count field inside, and an ambiguous
        // label does not resolve to a single node.
        // Both modes take a compressed cover, so that row says nothing about
        // which one is showing. The output field is what differs.
        let variants = panel(WmMode::Variants);
        assert!(
            variants.query_by_label_contains("Output prefix").is_some(),
            "the variants body should be below the tabs"
        );
        assert!(
            variants.query_by_label("Fragments").is_none(),
            "the fancy controls belong to the other mode"
        );

        let fancy = panel(WmMode::Fancy);
        assert!(fancy.query_by_label("Fragments").is_some());
        assert!(
            fancy.query_by_label_contains("Output prefix").is_none(),
            "the variants controls belong to the other mode"
        );
        assert!(
            fancy.query_by_label("Fancy checksum").is_some(),
            "the tabs stay visible in either mode"
        );
    }

    #[test]
    fn the_whole_window_draws_both_top_level_modes() {
        use eframe::App as _;
        let embed = draw_with(App::default(), |ui, a: &mut App| {
            let mut frame = eframe::Frame::_new_kittest();
            a.ui(ui, &mut frame);
        });
        assert!(embed.query_by_label("Embed message").is_some());
        assert!(embed.query_by_label("Watermark").is_some());
    }

    #[test]
    fn grinding_a_malformed_target_list_fails_before_any_work_starts() {
        // `start_fancy` validates before spawning: a fragment that is not hex can
        // never appear in a digest, so grinding for it would run to the try limit
        // and report nothing. The check has to reject it up front.
        let mut app = App {
            wm_cover: some_path(),
            fancy_output: some_path(),
            fancy_fragments: "nothex".to_string(),
            ..App::default()
        };
        let ctx = eframe::egui::Context::default();
        app.start_fancy(&ctx);
        match app.fancy_run {
            Some(ref run) => assert!(
                format!("{:?}", run.outcome).contains("hex"),
                "the message should name the problem; got {:?}",
                run.outcome
            ),
            None => panic!("a malformed target must be reported, not silently ignored"),
        }
    }

    #[test]
    fn a_short_variant_run_says_so_and_a_full_one_stays_quiet() {
        // The stream can run out of distinct forms before the requested count is
        // reached. That is not an error — the files written are all valid — so it
        // is a note, and it must appear only when something actually fell short.
        let stats = |requested, written| job::WatermarkStats {
            requested,
            written,
            cover_bytes: 100,
            smallest: 90,
            largest: 110,
            all_same_output: true,
            prefix: PathBuf::from("/tmp/deepflate_gui_wm"),
        };
        let shown = |requested, written| {
            draw_with(
                App {
                    status: Ok(Some(job::Stats::Watermark(Box::new(stats(
                        requested, written,
                    ))))),
                    ..App::default()
                },
                |ui, a: &mut App| a.status_ui(ui),
            )
            .query_by_label_contains("fewer than requested")
            .is_some()
        };

        assert!(shown(8, 3), "three of eight is worth explaining");
        assert!(!shown(8, 8), "a full run has nothing to apologise for");
        assert!(
            !shown(8, 9),
            "more than asked for is not 'fewer', however it arose"
        );
    }

    #[test]
    fn cover_fit_fills_the_area_without_distorting_the_image() {
        use eframe::egui::vec2;
        let area = Rect::from_min_size(pos2(0.0, 0.0), vec2(400.0, 200.0));

        // Image is squarer than the area, so width is the binding axis and the
        // height spills over: the whole area is covered, nothing is squashed.
        let wide = cover_fit(area, vec2(100.0, 100.0));
        assert_eq!(wide.width(), 400.0, "scaled to the wider axis");
        assert_eq!(wide.height(), 400.0, "and the aspect ratio is kept");
        assert!(
            wide.contains_rect(area),
            "cover-fit means no gap anywhere: {wide:?} must cover {area:?}"
        );

        // Image is wider than the area, so height binds instead.
        let tall = cover_fit(area, vec2(1000.0, 100.0));
        assert_eq!(tall.height(), 200.0, "scaled to the taller axis");
        assert_eq!(tall.width(), 2000.0);
        assert!(tall.contains_rect(area));

        // Same aspect ratio: an exact fit, no overflow in either direction.
        let exact = cover_fit(area, vec2(40.0, 20.0));
        assert_eq!(exact, area);

        // Always centred on the area, whichever axis bound it.
        for fitted in [wide, tall, exact] {
            assert_eq!(fitted.center(), area.center());
        }
    }

    #[test]
    fn painting_the_background_loads_its_texture_once() {
        // The texture handle is kept on the app so it is uploaded once rather
        // than per frame. A background that never paints leaves it empty — which
        // is also the only trace a no-op leaves, since an image contributes no
        // node to the accessibility tree.
        let harness = draw_with(App::default(), |ui, a: &mut App| a.paint_background(ui));
        assert!(
            harness.state().background.is_some(),
            "the background texture should have been loaded and held"
        );
    }

    #[test]
    fn a_drag_is_a_hover_until_it_is_released() {
        // Two different states arrive on different frames: a file *over* the
        // window carries no path yet, and the path only appears once it is let
        // go. The hover flag drives the "release over a field" hint, so getting
        // it backwards shows the hint exactly when there is nothing to drop.
        use eframe::egui::{Context, DroppedFile, HoveredFile, RawInput};

        let collect = |raw: RawInput| {
            let ctx = Context::default();
            ctx.begin_pass(raw);
            let dropped = Dropped::collect(&ctx);
            let _ = ctx.end_pass();
            dropped
        };

        let idle = collect(RawInput::default());
        assert!(!idle.hovering, "nothing is over the window");
        assert!(idle.path.is_none());

        let dragging = collect(RawInput {
            hovered_files: vec![HoveredFile::default()],
            ..Default::default()
        });
        assert!(dragging.hovering, "a file is over the window");
        assert!(
            dragging.path.is_none(),
            "a hover names no file — it has not been let go yet"
        );

        let released = collect(RawInput {
            dropped_files: vec![DroppedFile {
                path: Some(PathBuf::from("/tmp/deepflate_gui_dropped.raw")),
                ..Default::default()
            }],
            ..Default::default()
        });
        assert_eq!(
            released.path,
            Some(PathBuf::from("/tmp/deepflate_gui_dropped.raw")),
            "the drop carries the file"
        );
        assert!(!released.hovering, "and the hover is over");
    }

    /// Renders the screenshots in `docs/images/` from real runs: a real wedge,
    /// a real variants job, and a real grind paused partway with the heatmap
    /// and a zoom level open. Ignored by default because it writes into the
    /// repo and needs a GPU (or a software Vulkan) for wgpu:
    ///
    ///   cargo test -p deepflate-gui docs_screenshots -- --ignored
    #[test]
    #[ignore = "writes docs/images/; run with --ignored"]
    fn docs_screenshots() {
        use eframe::App as _;
        use std::time::{Duration, Instant};

        let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let fixtures = repo.join("tests/fixtures");
        let images = repo.join("docs/images");
        std::fs::create_dir_all(&images).unwrap();
        let work = std::env::temp_dir().join("deepflate_docs_screenshots");
        let _ = std::fs::remove_dir_all(&work);
        std::fs::create_dir_all(&work).unwrap();
        // Stage the demo files under neutral names, so the paths the
        // screenshots show are about the demo and nobody's home directory.
        std::fs::copy(fixtures.join("sample.png"), work.join("cover.png")).unwrap();
        std::fs::copy(fixtures.join("multi.zip"), work.join("cover.zip")).unwrap();
        let secret = work.join("secret.txt");
        std::fs::write(&secret, b"meet at the usual place, 0300\n").unwrap();

        // Draw the whole window, as `deepflate-gui` does.
        fn window(size: eframe::egui::Vec2, app: App) -> Harness<'static, App> {
            Harness::builder().with_size(size).wgpu().build_ui_state(
                |ui, a: &mut App| {
                    let mut frame = eframe::Frame::_new_kittest();
                    a.ui(ui, &mut frame);
                },
                app,
            )
        }
        // Settle, take the pointer off the window (render() paints a cursor
        // where it last was), and save.
        fn save(h: &mut Harness<'static, App>, path: std::path::PathBuf) {
            h.event(eframe::egui::Event::PointerGone);
            for _ in 0..3 {
                h.step();
            }
            h.render().unwrap().save(&path).unwrap();
            eprintln!("wrote {}", path.display());
        }

        // 1. Embed: wedge secret.txt into the sample PNG.
        let mut h = window(
            vec2(900.0, 640.0),
            App {
                cover_kind: CoverKind::Compressed,
                cover: Some(work.join("cover.png")),
                message: Some(secret.clone()),
                output: Some(work.join("out.png")),
                ..App::default()
            },
        );
        h.step();
        h.get_by_label("  Embed  ").click();
        save(&mut h, images.join("gui-embed.png"));
        assert!(work.join("out.png").exists(), "the embed really ran");

        // 2. Variants: four copies of the sample ZIP.
        let mut h = window(
            vec2(900.0, 560.0),
            App {
                mode: Mode::Watermark,
                wm_mode: WmMode::Variants,
                wm_cover: Some(work.join("cover.zip")),
                wm_prefix: Some(work.join("mark")),
                count: 4,
                ..App::default()
            },
        );
        h.step();
        h.get_by_label("  Write variants  ").click();
        save(&mut h, images.join("gui-variants.png"));

        // 3. Fancy, set up to wedge and grind in one pass (not started).
        let mut h = window(
            vec2(900.0, 720.0),
            App {
                mode: Mode::Watermark,
                wm_mode: WmMode::Fancy,
                wm_cover: Some(work.join("cover.zip")),
                fancy_fragments: "c0de".into(),
                fancy_wedge: true,
                fancy_message: Some(secret.clone()),
                fancy_output: Some(work.join("both.zip")),
                ..App::default()
            },
        );
        save(&mut h, images.join("gui-fancy-setup.png"));

        // 4. A real grind for a 6-digit prefix, paused after a few seconds,
        // with the heatmap and its zoom level open. If the grind is lucky and
        // hits before the pause, try the next target.
        for target in ["c0ffee", "decade", "facade"] {
            let mut app = App {
                mode: Mode::Watermark,
                wm_mode: WmMode::Fancy,
                wm_cover: Some(work.join("cover.zip")),
                fancy_fragments: target.into(),
                fancy_at: Placement::Prefix,
                fancy_uncapped: true,
                fancy_output: Some(work.join("fancy.zip")),
                ..App::default()
            };
            app.heatmap.open_zoom(0, 1);
            let mut h = window(vec2(900.0, 1560.0), app);
            h.step();
            h.get_by_label("  Grind  ").click();
            let start = Instant::now();
            while start.elapsed() < Duration::from_secs(3) {
                h.step();
                std::thread::sleep(Duration::from_millis(100));
            }
            h.get_by_label("  Pause  ").click();
            for _ in 0..5 {
                h.step();
                std::thread::sleep(Duration::from_millis(150));
            }
            let hit = h.state().fancy_run.as_ref().unwrap().outcome.is_some();
            if !hit {
                h.get_by_label("Heatmap").click();
                save(&mut h, images.join("gui-fancy-running.png"));
            }
            // End the grind either way.
            h.state()
                .fancy_run
                .as_ref()
                .unwrap()
                .cancel
                .store(true, Ordering::Relaxed);
            while h.state().fancy_run.as_ref().unwrap().outcome.is_none() {
                h.step();
                std::thread::sleep(Duration::from_millis(50));
            }
            if !hit {
                return;
            }
        }
        panic!("every target hit before the pause; pause sooner");
    }
}

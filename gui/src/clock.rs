//! Active grinding time, and the rates measured over it.
//!
//! A timer thread ticks the [`Meter`] about every 100 ms. Each tick adds the
//! time since the last one to the active total, unless:
//!
//! - the grind is paused, or
//! - the step is longer than [`MAX_STEP`]. A tick that late means the process
//!   was not running at all (the machine slept or hibernated), so the gap is
//!   dropped. On Linux `Instant` is `CLOCK_MONOTONIC`, which already stops
//!   during suspend; this guard covers clocks that do not.
//!
//! Rates are taken over the last [`WINDOW`] of active time, so they follow the
//! grind as it is now, and a pause or a sleep neither drags them down nor
//! spikes them.

use crate::coverage::GrindStats;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// The longest gap between ticks still counted as grinding.
pub const MAX_STEP: Duration = Duration::from_secs(2);

/// Active time the rates are averaged over.
pub const WINDOW: f64 = 5.0;

/// Active time between samples.
const SAMPLE_EVERY: f64 = 0.25;

/// Grinding time with pauses and sleeps left out.
pub struct ActiveClock {
    last: Instant,
    active: Duration,
}

impl ActiveClock {
    pub fn new(now: Instant) -> Self {
        ActiveClock {
            last: now,
            active: Duration::ZERO,
        }
    }

    /// Move to `now`. The step counts only while `running` and only if it is
    /// short enough to be real grinding. Returns whether it counted.
    pub fn tick(&mut self, now: Instant, running: bool) -> bool {
        let step = now.saturating_duration_since(self.last);
        self.last = now;
        let counts = running && step <= MAX_STEP;
        if counts {
            self.active += step;
        }
        counts
    }

    pub fn active(&self) -> Duration {
        self.active
    }
}

/// One reading: active seconds, attempts, and distinct fragments per length.
struct Sample {
    at: f64,
    tries: u64,
    unique: Vec<f64>,
}

/// The clock plus recent readings of the grind's counters.
pub struct Meter {
    clock: ActiveClock,
    samples: VecDeque<Sample>,
}

/// Rates over the last [`WINDOW`] of active time.
#[derive(Debug, Clone, PartialEq)]
pub struct Rates {
    pub tries: f64,
    /// Distinct fragments per second, one per tracked length.
    pub unique: Vec<f64>,
}

impl Meter {
    pub fn new(now: Instant, stats: &GrindStats) -> Self {
        let mut meter = Meter {
            clock: ActiveClock::new(now),
            samples: VecDeque::new(),
        };
        meter.sample(stats);
        meter
    }

    /// Advance the clock and, every [`SAMPLE_EVERY`] of active time, read the
    /// counters.
    pub fn tick(&mut self, now: Instant, running: bool, stats: &GrindStats) {
        if !self.clock.tick(now, running) {
            return;
        }
        let at = self.clock.active().as_secs_f64();
        if self
            .samples
            .back()
            .is_none_or(|s| at - s.at >= SAMPLE_EVERY)
        {
            self.sample(stats);
        }
    }

    fn sample(&mut self, stats: &GrindStats) {
        let at = self.clock.active().as_secs_f64();
        self.samples.push_back(Sample {
            at,
            tries: stats.tries(),
            unique: stats.coverage.iter().map(|c| c.unique()).collect(),
        });
        // Keep one sample at or before the window's start, to measure from.
        while self.samples.len() > 2 && self.samples[1].at <= at - WINDOW {
            self.samples.pop_front();
        }
    }

    pub fn active(&self) -> Duration {
        self.clock.active()
    }

    /// Rates over the last [`WINDOW`] of active time, once there is any.
    pub fn rates(&self) -> Option<Rates> {
        let (first, last) = (self.samples.front()?, self.samples.back()?);
        let dt = last.at - first.at;
        if dt <= 0.0 {
            return None;
        }
        Some(Rates {
            tries: (last.tries - first.tries) as f64 / dt,
            unique: last
                .unique
                .iter()
                .zip(&first.unique)
                .map(|(b, a)| (b - a) / dt)
                .collect(),
        })
    }
}

/// Active time until a fraction `goal` of a `space`-value space has been seen,
/// from `seen` now, at `windows_per_sec` windows a second. Uniform draws fill a
/// space as `1 - e^(-w·t/space)`, so the time is `space/w · ln((1-seen)/(1-goal))`.
/// `None` when it cannot be estimated (no rate yet); zero once reached.
pub fn time_to(seen: f64, goal: f64, space: f64, windows_per_sec: f64) -> Option<Duration> {
    if seen >= goal {
        return Some(Duration::ZERO);
    }
    if windows_per_sec <= 0.0 {
        return None;
    }
    let secs = space / windows_per_sec * ((1.0 - seen) / (1.0 - goal)).ln();
    Duration::try_from_secs_f64(secs).ok()
}

/// A duration the way a person reads it: `42s`, `3m 10s`, `2h 05m`, `4d 3h`,
/// `12 years`.
pub fn human(d: Duration) -> String {
    let s = d.as_secs();
    let (m, h, day) = (60, 3600, 86_400);
    if s < m {
        format!("{s}s")
    } else if s < h {
        format!("{}m {:02}s", s / m, s % m)
    } else if s < day {
        format!("{}h {:02}m", s / h, (s % h) / m)
    } else if s < 365 * day {
        format!("{}d {}h", s / day, (s % day) / h)
    } else {
        let years = s as f64 / (365.25 * day as f64);
        if years < 10_000.0 {
            format!("{years:.0} years")
        } else {
            format!("{years:.1e} years")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use deepflate::variate::fancy::Placement;

    fn secs(s: f64) -> Duration {
        Duration::from_secs_f64(s)
    }

    #[test]
    fn pauses_and_sleeps_are_not_grinding_time() {
        let t0 = Instant::now();
        let mut c = ActiveClock::new(t0);
        assert!(c.tick(t0 + secs(0.1), true));
        assert!(c.tick(t0 + secs(0.2), true));
        assert!(!c.tick(t0 + secs(0.3), false), "paused");
        assert!(!c.tick(t0 + secs(3600.3), true), "an hour asleep");
        assert!(c.tick(t0 + secs(3600.4), true));
        assert!((c.active().as_secs_f64() - 0.3).abs() < 1e-9);
    }

    #[test]
    fn rates_come_from_active_time_only() {
        let stats = GrindStats::new(&["ab".to_string()], Placement::Prefix, 8);
        let t0 = Instant::now();
        let mut m = Meter::new(t0, &stats);
        // 1 s of grinding at 4 tries per 0.1 s tick, then a long pause, then more.
        let mut n = 0u64;
        let mut now = t0;
        let mut step = |m: &mut Meter, dt: f64, running: bool, tries: u64| {
            now += secs(dt);
            for _ in 0..tries {
                n += 1;
                stats.observe(n, &format!("{:02x}000000", n % 256));
            }
            m.tick(now, running, &stats);
        };
        for _ in 0..10 {
            step(&mut m, 0.1, true, 4);
        }
        step(&mut m, 30.0, false, 0);
        for _ in 0..10 {
            step(&mut m, 0.1, true, 4);
        }
        assert!((m.active().as_secs_f64() - 2.0).abs() < 1e-6);
        let r = m.rates().unwrap();
        assert!(
            (r.tries - 40.0).abs() < 1.0,
            "40 tries a second, pause ignored: {}",
            r.tries
        );
    }

    #[test]
    fn time_to_follows_the_saturation_curve() {
        let n = 65536.0;
        // At n windows a second, half the space takes ln 2 seconds from empty.
        let half = time_to(0.0, 0.5, n, n).unwrap().as_secs_f64();
        assert!((half - std::f64::consts::LN_2).abs() < 1e-9);
        // From 50% to 75% takes the same again: each halving of what is left
        // costs the same time.
        let next = time_to(0.5, 0.75, n, n).unwrap().as_secs_f64();
        assert!((next - half).abs() < 1e-9);
        assert_eq!(time_to(0.6, 0.5, n, n), Some(Duration::ZERO));
        assert_eq!(time_to(0.1, 0.5, n, 0.0), None);
    }

    #[test]
    fn durations_read_naturally() {
        assert_eq!(human(secs(42.0)), "42s");
        assert_eq!(human(secs(190.0)), "3m 10s");
        assert_eq!(human(secs(7500.0)), "2h 05m");
        assert_eq!(human(secs(4.0 * 86_400.0 + 3.0 * 3600.0)), "4d 3h");
        assert!(human(secs(1e9)).ends_with("years"));
    }
}

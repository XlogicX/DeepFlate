//! What a fancy grind has seen of the fragment space.
//!
//! For a target `k` hex digits long the space is every `k`-digit value. Each
//! attempt's digest is cut into the `k`-digit windows the placement checks (one
//! for prefix/suffix, `len-k+1` for anywhere) and each window is recorded.
//!
//! Up to [`EXACT_MAX_NIBBLES`] the record is a bitmap of the whole space, so the
//! unique count is exact (7 digits is 2^28 bits, 32 MiB). Past that a bitmap is
//! 512 MiB and up, so only window hits are counted and the unique count is the
//! expected number of distinct values among that many uniform draws. At those
//! sizes repeats are rare and the two barely differ.
//!
//! The heatmap is a square grid of at most 256×256 cells. Up to 4 digits every
//! value has its own cell; past that each cell is the contiguous run of values
//! that share their leading 4 digits.
//!
//! Each target past 4 digits also has a **zoom chain**: the run of values
//! sharing its first 4 digits, split again and again by the next few digits,
//! down to one cell per value. Up to [`EXACT_MAX_NIBBLES`] every level is read
//! straight from the bitmap. Past that, each level counts only the windows
//! that share the target's prefix that far — a few thousand counters per
//! level, set up when the grind starts so the zoomed maps hold its whole
//! history.
//!
//! Every grind worker records into the same tracker at once, so it is
//! lock-free: the bitmap is set with an atomic OR and the cell counts are
//! atomic adds. Totals are summed from the cells when they are read rather than
//! kept in one counter every worker would fight over.

use deepflate::variate::fancy::Placement;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// Longest target whose fragment space is tracked value by value.
pub const EXACT_MAX_NIBBLES: usize = 7;

/// Leading digits that pick a heatmap cell: 4 of them give 256×256 cells.
const CELL_NIBBLES: usize = 4;

/// Digits a full zoom level adds: 3 of them give 64×64 cells, so the last
/// level shows each value as a cell about 10 px across.
const ZOOM_NIBBLES: usize = 3;

/// One level of a target's zoom chain: the values sharing the target's first
/// `prefix` digits, split into cells by the next `step` digits.
pub struct ZoomLevel {
    pub prefix: usize,
    pub step: usize,
    /// Window hits per cell, for spaces too big for the bitmap. `None` when
    /// the bitmap answers exactly.
    counts: Option<Vec<AtomicU64>>,
}

/// How the digits below the main map divide into zoom levels: full 3-digit
/// levels, with any remainder first so the last level is the 64×64 one.
fn zoom_steps(nibbles: usize) -> Vec<usize> {
    let rest = nibbles - nibbles.min(CELL_NIBBLES);
    let mut steps = Vec::new();
    if !rest.is_multiple_of(ZOOM_NIBBLES) {
        steps.push(rest % ZOOM_NIBBLES);
    }
    steps.extend(std::iter::repeat_n(ZOOM_NIBBLES, rest / ZOOM_NIBBLES));
    steps
}

fn hex_digits(s: &str) -> Vec<u8> {
    s.bytes()
        .map(|b| (b as char).to_digit(16).expect("targets are validated hex") as u8)
        .collect()
}

fn value_of(digits: &[u8]) -> usize {
    digits.iter().fold(0usize, |a, &d| a << 4 | d as usize)
}

/// One fragment length's record.
pub struct Coverage {
    /// Fragment length `k`, in hex digits.
    pub nibbles: usize,
    /// The targets of this length, lowercase hex.
    pub targets: Vec<String>,
    /// One bit per value of the space, while that is affordable.
    seen: Option<Vec<AtomicU64>>,
    /// Per heatmap cell: distinct values seen (exact) or windows landed (not).
    cells: Vec<AtomicU64>,
    /// Each target's digits, and its zoom chain (empty up to 4 digits, where
    /// the main map already has a cell per value).
    target_digits: Vec<Vec<u8>>,
    chains: Vec<Vec<ZoomLevel>>,
}

fn zeroed(n: usize) -> Vec<AtomicU64> {
    (0..n).map(|_| AtomicU64::new(0)).collect()
}

impl Coverage {
    pub fn new(nibbles: usize, targets: Vec<String>) -> Self {
        let lead = nibbles.min(CELL_NIBBLES);
        let exact = nibbles <= EXACT_MAX_NIBBLES;
        let seen = exact.then(|| zeroed((1usize << (4 * nibbles)).div_ceil(64)));
        let target_digits: Vec<Vec<u8>> = targets.iter().map(|t| hex_digits(t)).collect();
        let chains = targets
            .iter()
            .map(|_| {
                let mut prefix = lead;
                zoom_steps(nibbles)
                    .into_iter()
                    .map(|step| {
                        let level = ZoomLevel {
                            prefix,
                            step,
                            counts: (!exact).then(|| zeroed(1 << (4 * step))),
                        };
                        prefix += step;
                        level
                    })
                    .collect()
            })
            .collect();
        Coverage {
            nibbles,
            targets,
            seen,
            cells: zeroed(1 << (4 * lead)),
            target_digits,
            chains,
        }
    }

    /// Whether the unique count and shading are exact rather than estimated.
    pub fn exact(&self) -> bool {
        self.seen.is_some()
    }

    /// Cells along one side of the heatmap grid.
    pub fn side(&self) -> usize {
        1 << (2 * self.nibbles.min(CELL_NIBBLES))
    }

    /// Size of the whole space, `16^k`.
    pub fn space(&self) -> f64 {
        16f64.powi(self.nibbles as i32)
    }

    /// Values covered by one heatmap cell.
    pub fn per_cell(&self) -> f64 {
        16f64.powi((self.nibbles - self.nibbles.min(CELL_NIBBLES)) as i32)
    }

    /// Distinct values seen so far: exact, or the expected count when not.
    pub fn unique(&self) -> f64 {
        // Exact: each cell counts its distinct values. Estimated: each counts
        // its windows, so the sum is every window recorded.
        let total: u64 = self.cells.iter().map(|c| c.load(Relaxed)).sum();
        if self.exact() {
            total as f64
        } else {
            expected_distinct(total, self.space())
        }
    }

    /// Fraction of each cell's values seen, row-major.
    pub fn fractions(&self) -> Vec<f32> {
        let per = self.per_cell();
        self.cells
            .iter()
            .map(|c| {
                let c = c.load(Relaxed);
                if self.exact() {
                    (c as f64 / per) as f32
                } else {
                    (expected_distinct(c, per) / per) as f32
                }
            })
            .collect()
    }

    /// The heatmap cell a fragment (lowercase hex, `k` digits) falls in.
    pub fn cell_of(&self, fragment: &str) -> usize {
        let lead = self.nibbles.min(CELL_NIBBLES);
        usize::from_str_radix(&fragment[..lead], 16).expect("targets are validated hex")
    }

    /// The first and last value a cell covers, as `k`-digit hex.
    pub fn cell_range(&self, cell: usize) -> (String, String) {
        let lead = self.nibbles.min(CELL_NIBBLES);
        let head = format!("{cell:0lead$x}");
        let rest = self.nibbles - lead;
        (
            format!("{head}{}", "0".repeat(rest)),
            format!("{head}{}", "f".repeat(rest)),
        )
    }

    /// Target `t`'s zoom chain, outermost level first.
    pub fn chain(&self, t: usize) -> &[ZoomLevel] {
        &self.chains[t]
    }

    /// Fraction of each cell's values seen at zoom level `level` of target
    /// `t`'s chain, row-major.
    pub fn zoom_fractions(&self, t: usize, level: usize) -> Vec<f32> {
        let z = &self.chains[t][level];
        let below = self.nibbles - z.prefix - z.step;
        match (&self.seen, &z.counts) {
            (Some(bits), _) => {
                let per = 1usize << (4 * below);
                let base = value_of(&self.target_digits[t][..z.prefix]) << (4 * (z.step + below));
                (0..1usize << (4 * z.step))
                    .map(|j| count_bits(bits, base + j * per, per) as f32 / per as f32)
                    .collect()
            }
            (None, Some(counts)) => {
                let per = 16f64.powi(below as i32);
                counts
                    .iter()
                    .map(|c| (expected_distinct(c.load(Relaxed), per) / per) as f32)
                    .collect()
            }
            (None, None) => unreachable!("an estimated space always counts its zoom levels"),
        }
    }

    /// The cell target `t` sits in at zoom level `level`.
    pub fn zoom_target_cell(&self, t: usize, level: usize) -> usize {
        let z = &self.chains[t][level];
        value_of(&self.target_digits[t][z.prefix..z.prefix + z.step])
    }

    /// The first and last value a zoom-level cell covers, as `k`-digit hex.
    pub fn zoom_range(&self, t: usize, level: usize, cell: usize) -> (String, String) {
        let z = &self.chains[t][level];
        let head = &self.targets[t][..z.prefix];
        let step = z.step;
        let rest = self.nibbles - z.prefix - z.step;
        (
            format!("{head}{cell:0step$x}{}", "0".repeat(rest)),
            format!("{head}{cell:0step$x}{}", "f".repeat(rest)),
        )
    }

    /// Record one window: `digits` holds exactly `k` nibble values (0..16).
    fn record(&self, digits: &[u8]) {
        let lead = self.nibbles.min(CELL_NIBBLES);
        let cell = digits[..lead]
            .iter()
            .fold(0usize, |a, &d| a << 4 | d as usize);
        match &self.seen {
            Some(bits) => {
                let value = digits.iter().fold(0usize, |a, &d| a << 4 | d as usize);
                let (word, bit) = (value / 64, 1u64 << (value % 64));
                // Whichever worker flips the bit counts the value, once.
                if bits[word].fetch_or(bit, Relaxed) & bit == 0 {
                    self.cells[cell].fetch_add(1, Relaxed);
                }
            }
            None => {
                self.cells[cell].fetch_add(1, Relaxed);
                // Zoom levels: only windows sharing a target's prefix that far
                // land in them, so nearly every window leaves at the first digit.
                for (target, chain) in self.target_digits.iter().zip(&self.chains) {
                    let shared = target
                        .iter()
                        .zip(digits)
                        .take_while(|(a, b)| a == b)
                        .count();
                    for z in chain.iter().take_while(|z| z.prefix <= shared) {
                        let at = value_of(&digits[z.prefix..z.prefix + z.step]);
                        if let Some(counts) = &z.counts {
                            counts[at].fetch_add(1, Relaxed);
                        }
                    }
                }
            }
        }
    }
}

/// Set bits among `len` bits of `bits` starting at bit `start`.
fn count_bits(bits: &[AtomicU64], start: usize, len: usize) -> u32 {
    let (mut at, end, mut total) = (start, start + len, 0);
    while at < end {
        if at % 64 == 0 && end - at >= 64 {
            total += bits[at / 64].load(Relaxed).count_ones();
            at += 64;
        } else {
            total += ((bits[at / 64].load(Relaxed) >> (at % 64)) & 1) as u32;
            at += 1;
        }
    }
    total
}

/// Expected distinct values among `draws` uniform picks from `space` values.
fn expected_distinct(draws: u64, space: f64) -> f64 {
    if draws == 0 {
        return 0.0;
    }
    -space * (draws as f64 * (-1.0 / space).ln_1p()).exp_m1()
}

/// Everything a grind has seen: the attempt count and one [`Coverage`] per
/// distinct target length. Shared by the grind workers and the UI.
pub struct GrindStats {
    /// The highest attempt number recorded.
    tries: AtomicU64,
    pub coverage: Vec<Coverage>,
    placement: Placement,
    /// Hex digits in each digest.
    digest_len: usize,
}

impl GrindStats {
    /// Trackers for `targets` (lowercase hex), skipping any that cannot fit in a
    /// `len`-digit digest.
    pub fn new(targets: &[String], placement: Placement, len: usize) -> Self {
        let mut lengths: Vec<usize> = targets
            .iter()
            .map(String::len)
            .filter(|&k| k <= len)
            .collect();
        lengths.sort_unstable();
        lengths.dedup();
        let coverage = lengths
            .into_iter()
            .map(|k| {
                let mut of_k: Vec<String> =
                    targets.iter().filter(|t| t.len() == k).cloned().collect();
                of_k.dedup();
                Coverage::new(k, of_k)
            })
            .collect();
        GrindStats {
            tries: AtomicU64::new(0),
            coverage,
            placement,
            digest_len: len,
        }
    }

    /// `k`-digit windows recorded per attempt: one at a fixed end, every start
    /// position anywhere.
    pub fn windows_per_try(&self, k: usize) -> f64 {
        match self.placement {
            Placement::Prefix | Placement::Suffix => 1.0,
            Placement::Anywhere => (self.digest_len + 1).saturating_sub(k) as f64,
        }
    }

    /// Attempts made so far.
    pub fn tries(&self) -> u64 {
        self.tries.load(Relaxed)
    }

    /// Record attempt number `n`'s digest (lowercase hex). Safe to call from
    /// any number of workers at once.
    pub fn observe(&self, n: u64, digest: &str) {
        self.tries.fetch_max(n, Relaxed);
        let mut buf = [0u8; 64];
        let len = digest.len().min(buf.len());
        for (slot, b) in buf.iter_mut().zip(digest.bytes()) {
            *slot = (b as char).to_digit(16).unwrap_or(0) as u8;
        }
        let digits = &buf[..len];
        for cov in &self.coverage {
            let k = cov.nibbles;
            if k > len {
                continue;
            }
            let starts = match self.placement {
                Placement::Prefix => 0..=0,
                Placement::Suffix => len - k..=len - k,
                Placement::Anywhere => 0..=len - k,
            };
            for at in starts {
                cov.record(&digits[at..at + k]);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stats(targets: &[&str], placement: Placement) -> GrindStats {
        let owned: Vec<String> = targets.iter().map(|t| t.to_string()).collect();
        GrindStats::new(&owned, placement, 8)
    }

    #[test]
    fn one_tracker_per_length_holding_its_targets() {
        let s = stats(
            &["beef", "ab", "1337", "c0ffee", "123456789"],
            Placement::Prefix,
        );
        let lens: Vec<usize> = s.coverage.iter().map(|c| c.nibbles).collect();
        assert_eq!(
            lens,
            [2, 4, 6],
            "the 9-digit target cannot fit an 8-digit digest"
        );
        assert_eq!(s.coverage[1].targets, ["beef", "1337"]);
    }

    #[test]
    fn prefix_counts_only_the_leading_window_and_repeats_once() {
        let s = stats(&["ab"], Placement::Prefix);
        s.observe(1, "12345678");
        s.observe(2, "12ffffff");
        s.observe(3, "ab000000");
        let c = &s.coverage[0];
        assert_eq!(c.unique(), 2.0);
        assert_eq!(s.tries(), 3);
    }

    #[test]
    fn suffix_counts_only_the_trailing_window() {
        let s = stats(&["ab"], Placement::Suffix);
        s.observe(1, "12345678");
        let c = &s.coverage[0];
        assert_eq!(c.unique(), 1.0);
        assert_eq!(c.fractions()[0x78], 1.0);
        assert_eq!(c.fractions()[0x12], 0.0);
    }

    #[test]
    fn anywhere_counts_every_window() {
        let s = stats(&["ab"], Placement::Anywhere);
        s.observe(1, "12121234");
        // windows: 12 21 12 21 12 23 34 -> distinct 12 21 23 34
        let c = &s.coverage[0];
        assert_eq!(c.unique(), 4.0);
        let f = c.fractions();
        assert_eq!(
            (f[0x12], f[0x21], f[0x23], f[0x34], f[0x13]),
            (1.0, 1.0, 1.0, 1.0, 0.0)
        );
    }

    #[test]
    fn long_targets_bucket_by_their_leading_four_digits() {
        let s = stats(&["deadbe"], Placement::Prefix);
        s.observe(1, "dead0000");
        s.observe(2, "deadffff");
        s.observe(3, "dead0000");
        let c = &s.coverage[0];
        assert_eq!(c.side(), 256);
        assert_eq!(c.cell_of("deadbe"), 0xdead);
        assert_eq!(c.unique(), 2.0, "six digits is still exact");
        let f = c.fractions()[0xdead];
        assert!((f - 2.0 / 256.0).abs() < 1e-9, "{f}");
        assert_eq!(c.cell_range(0xdead), ("dead00".into(), "deadff".into()));
    }

    #[test]
    fn short_targets_get_one_cell_per_value() {
        let c = Coverage::new(1, vec!["a".into()]);
        assert_eq!((c.side(), c.per_cell()), (4, 1.0));
        let c = Coverage::new(3, vec!["abc".into()]);
        assert_eq!((c.side(), c.per_cell()), (64, 1.0));
    }

    #[test]
    fn past_seven_digits_the_count_is_an_estimate() {
        let owned = vec!["deadbeef".to_string()];
        let s = GrindStats::new(&owned, Placement::Prefix, 32);
        assert!(!s.coverage[0].exact());
        for n in 1..=1000u64 {
            // An odd multiplier scatters 1..=1000 to distinct leading digits.
            let lead = n.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            s.observe(n, &format!("{lead:016x}{n:016x}"));
        }
        let u = s.coverage[0].unique();
        assert!(
            u > 999.0 && u <= 1000.0,
            "repeats are vanishingly rare here: {u}"
        );
    }

    #[test]
    fn expected_distinct_saturates_at_the_space() {
        assert_eq!(expected_distinct(0, 16.0), 0.0);
        assert!((expected_distinct(1, 16.0) - 1.0).abs() < 1e-12);
        assert!(expected_distinct(10_000, 16.0) > 15.999);
    }

    #[test]
    fn workers_recording_at_once_count_each_value_once() {
        // Eight threads record the same 256 prefixes, interleaved: the bitmap
        // must still count each value exactly once, and tries is the highest
        // attempt number any of them reported.
        let s = stats(&["ab"], Placement::Prefix);
        std::thread::scope(|scope| {
            for w in 0..8u64 {
                let s = &s;
                scope.spawn(move || {
                    for v in 0..256u64 {
                        s.observe(w * 256 + v + 1, &format!("{v:02x}000000"));
                    }
                });
            }
        });
        assert_eq!(s.coverage[0].unique(), 256.0);
        assert!(s.coverage[0].fractions().iter().all(|&f| f == 1.0));
        assert_eq!(s.tries(), 8 * 256);
    }

    #[test]
    fn zoom_levels_end_on_a_full_64_by_64_level() {
        assert_eq!(zoom_steps(4), Vec::<usize>::new());
        assert_eq!(zoom_steps(5), [1]);
        assert_eq!(zoom_steps(7), [3]);
        assert_eq!(zoom_steps(8), [1, 3]);
        assert_eq!(zoom_steps(12), [2, 3, 3]);
        let c = Coverage::new(8, vec!["deadbeef".into()]);
        let levels: Vec<(usize, usize)> = c.chain(0).iter().map(|z| (z.prefix, z.step)).collect();
        assert_eq!(levels, [(4, 1), (5, 3)]);
    }

    #[test]
    fn exact_zoom_levels_read_the_bitmap() {
        let s = stats(&["c0ffee"], Placement::Prefix);
        s.observe(1, "c0ffee00");
        s.observe(2, "c0ff1200");
        s.observe(3, "c0f00000");
        let c = &s.coverage[0];
        // Level 0: c0ff.., split by the 5th and 6th digits (16×16, one value each).
        assert_eq!(c.chain(0).len(), 1);
        let f = c.zoom_fractions(0, 0);
        assert_eq!(f.len(), 256);
        assert_eq!((f[0xee], f[0x12], f[0x00]), (1.0, 1.0, 0.0));
        assert_eq!(c.zoom_target_cell(0, 0), 0xee);
        assert_eq!(c.zoom_range(0, 0, 0x12), ("c0ff12".into(), "c0ff12".into()));
    }

    #[test]
    fn estimated_zoom_levels_count_only_windows_on_the_targets_path() {
        let owned = vec!["deadbeef".to_string()];
        let s = GrindStats::new(&owned, Placement::Prefix, 32);
        let c = &s.coverage[0];
        assert!(!c.exact());
        s.observe(1, &format!("deadb123{}", "0".repeat(24))); // on the path to level 1
        s.observe(2, &format!("dead7123{}", "0".repeat(24))); // level 0 only
        s.observe(3, &format!("beef0000{}", "0".repeat(24))); // off the path
        let l0 = c.zoom_fractions(0, 0);
        assert_eq!(l0.len(), 16);
        assert!(l0[0xb] > 0.0 && l0[0x7] > 0.0);
        assert_eq!(l0.iter().filter(|&&f| f > 0.0).count(), 2);
        let l1 = c.zoom_fractions(0, 1);
        assert_eq!(l1.len(), 4096);
        assert_eq!(l1[0x123], 1.0, "the last level is one value per cell");
        assert_eq!(l1.iter().filter(|&&f| f > 0.0).count(), 1);
        assert_eq!(c.zoom_target_cell(0, 1), 0xeef);
        assert_eq!(
            c.zoom_range(0, 0, 0xb),
            ("deadb000".into(), "deadbfff".into())
        );
    }

    #[test]
    fn windows_per_try_follows_the_placement() {
        let owned = vec!["beef".to_string()];
        assert_eq!(
            GrindStats::new(&owned, Placement::Prefix, 32).windows_per_try(4),
            1.0
        );
        assert_eq!(
            GrindStats::new(&owned, Placement::Anywhere, 32).windows_per_try(4),
            29.0
        );
    }
}

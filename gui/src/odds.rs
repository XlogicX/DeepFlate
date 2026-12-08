//! The odds of a fancy grind: how likely one attempt is to hit, and from that
//! how many attempts a hit takes on average.
//!
//! Each attempt's digest is modelled as uniformly random hex, independent of
//! every other attempt. That is what a cryptographic hash of distinct inputs
//! looks like, and it makes the number of attempts to a first hit geometric:
//! the mean is `1/p`, the median about `0.69/p`, and a run passes the mean
//! without a hit about 37% of the time (`(1-p)^(1/p) ≈ 1/e`).
//!
//! `p` is computed exactly for the whole target list at its placement. Overlaps
//! are not double-counted: `be` and `beef` as prefixes are just `be`, and
//! `aa`/`aaa` anywhere share most of their hits.

use deepflate::variate::fancy::Placement;

/// The chance that one uniformly random `len`-nibble digest holds at least one
/// of `targets` (lowercase hex) at `placement`. Zero when none of them fit.
pub fn hit_chance(targets: &[&str], placement: Placement, len: usize) -> f64 {
    let fits: Vec<&[u8]> = targets
        .iter()
        .map(|t| t.as_bytes())
        .filter(|t| !t.is_empty() && t.len() <= len)
        .collect();
    match placement {
        Placement::Prefix => anchored(&fits, |long, short| long.starts_with(short)),
        Placement::Suffix => anchored(&fits, |long, short| long.ends_with(short)),
        Placement::Anywhere => anywhere(&fits, len),
    }
}

/// Prefix or suffix: a target whose shorter neighbour already covers it adds
/// nothing, and what is left are disjoint events, so their chances just add.
fn anchored(targets: &[&[u8]], covers: impl Fn(&[u8], &[u8]) -> bool) -> f64 {
    let mut kept: Vec<&[u8]> = targets.to_vec();
    kept.sort_by_key(|t| t.len());
    kept.dedup();
    let mut sum = 0.0;
    for (i, t) in kept.iter().enumerate() {
        if !kept[..i].iter().any(|shorter| covers(t, shorter)) {
            sum += 16f64.powi(-(t.len() as i32));
        }
    }
    sum
}

/// Anywhere: run a random digest through an Aho-Corasick automaton of the
/// targets and add up the probability of reaching a match state for the first
/// time at each position. Summing first-hit mass (rather than computing
/// `1 - P(no hit)`) keeps full precision when `p` is tiny.
fn anywhere(targets: &[&[u8]], len: usize) -> f64 {
    const NONE: usize = usize::MAX;
    let nib = |b: u8| (b as char).to_digit(16).expect("targets are validated hex") as usize;

    // The trie.
    let mut go: Vec<[usize; 16]> = vec![[NONE; 16]];
    let mut accept = vec![false];
    for t in targets {
        let mut s = 0;
        for &b in *t {
            let c = nib(b);
            if go[s][c] == NONE {
                go[s][c] = go.len();
                go.push([NONE; 16]);
                accept.push(false);
            }
            s = go[s][c];
        }
        accept[s] = true;
    }

    // Failure links, breadth first, folded into a full transition table.
    let mut fail = vec![0; go.len()];
    let mut queue = std::collections::VecDeque::new();
    for slot in &mut go[0] {
        match *slot {
            NONE => *slot = 0,
            v => queue.push_back(v),
        }
    }
    while let Some(u) = queue.pop_front() {
        // fail[u] is shallower, so already final — its row and its accept bit.
        accept[u] |= accept[fail[u]];
        let fallback = go[fail[u]];
        for (slot, &back) in go[u].iter_mut().zip(&fallback) {
            if *slot == NONE {
                *slot = back;
            } else {
                fail[*slot] = back;
                queue.push_back(*slot);
            }
        }
    }

    // Probability mass over the not-yet-matched states, one digit at a time.
    let mut mass = vec![0.0f64; go.len()];
    mass[0] = 1.0;
    let mut hit = 0.0;
    for _ in 0..len {
        let mut next = vec![0.0f64; go.len()];
        for (s, &m) in mass.iter().enumerate() {
            if m == 0.0 {
                continue;
            }
            let share = m / 16.0;
            for &t in &go[s] {
                if accept[t] {
                    hit += share;
                } else {
                    next[t] += share;
                }
            }
        }
        mass = next;
    }
    hit
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Count, over every `len`-nibble string, how many satisfy the targets —
    /// the definition `hit_chance` must agree with, done the slow way.
    fn brute(targets: &[&str], placement: Placement, len: usize) -> f64 {
        let total = 16usize.pow(len as u32);
        let hits = (0..total)
            .filter(|&v| {
                let s = format!("{v:0len$x}");
                targets.iter().any(|t| match placement {
                    Placement::Anywhere => s.contains(t),
                    Placement::Prefix => s.starts_with(t),
                    Placement::Suffix => s.ends_with(t),
                })
            })
            .count();
        hits as f64 / total as f64
    }

    #[test]
    fn exact_chance_matches_exhaustive_counting() {
        let lists: &[&[&str]] = &[
            &["a"],
            &["be"],
            &["aa"],
            &["aaa"],
            &["ab", "ba"],
            &["b", "be", "bee"],
            &["aa", "aaa", "f0"],
            &["1234", "34"],
            &["12345"],
        ];
        for &targets in lists {
            for placement in [Placement::Anywhere, Placement::Prefix, Placement::Suffix] {
                let want = brute(targets, placement, 4);
                let got = hit_chance(targets, placement, 4);
                assert!(
                    (got - want).abs() < 1e-12,
                    "{targets:?} {placement:?}: got {got}, want {want}"
                );
            }
        }
    }

    #[test]
    fn a_single_prefix_is_one_in_sixteen_to_the_length() {
        assert_eq!(hit_chance(&["beef"], Placement::Prefix, 32), 1.0 / 65536.0);
        assert_eq!(hit_chance(&["beef"], Placement::Suffix, 64), 1.0 / 65536.0);
    }

    #[test]
    fn more_targets_and_looser_placement_only_help() {
        let one = hit_chance(&["beef"], Placement::Prefix, 32);
        let two = hit_chance(&["beef", "1337"], Placement::Prefix, 32);
        let anywhere = hit_chance(&["beef"], Placement::Anywhere, 32);
        assert!((two - 2.0 * one).abs() < 1e-18);
        // 29 places for a 4-digit run in 32 digits, minus a sliver of overlap.
        assert!(anywhere > 28.9 * one && anywhere < 29.0 * one, "{anywhere}");
    }

    #[test]
    fn tiny_chances_keep_their_precision() {
        let p = hit_chance(&["deadbeefdeadbeef"], Placement::Anywhere, 64);
        let rough = 49.0 * 16f64.powi(-16);
        assert!((p / rough - 1.0).abs() < 1e-9, "{p} vs {rough}");
    }

    #[test]
    fn a_target_longer_than_the_digest_can_never_hit() {
        let long = "0".repeat(33);
        assert_eq!(hit_chance(&[&long], Placement::Anywhere, 32), 0.0);
        assert_eq!(hit_chance(&[&long], Placement::Prefix, 32), 0.0);
    }
}

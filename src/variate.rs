//! LZ split-pair watermarking: many compressed forms, one decompressed form.
//!
//! A DEFLATE match `(L, D)` — "copy `L` bytes from `D` back" — can be rewritten
//! as several shorter matches at the **same** distance, `(a, D)(L-a, D)` with
//! both parts ≥ 3, and it decodes to the identical bytes: a longer copy is just
//! a copy continued from the same distance, so where you cut it does not change
//! the output (overlapping/RLE matches included). Every such choice across a
//! stream yields a distinct compressed form of byte-identical data.
//!
//! This is a **watermark**, not a stego channel: there is no message and no
//! decode side. The product is up to `max_count` compressed variants, each with
//! a unique hash, all decompressing to the same bytes — for fingerprinting
//! copies. DeflateDefector's `splitchecker` *detects* the over-splitting (it is
//! deliberately loud), but nothing extracts a message.
//!
//! Matches are first merged to their canonical (maximal, ≤ 258) form, then each
//! is enumerated into **every decomposition**: any sequence of pieces covering
//! its bytes, where each piece is either a shorter same-distance match (≥ 3) or a
//! run of literals (the actual bytes). That single family subsumes 2-way, 3-way,
//! n-way splits and literal-mixing. The count is exponential, so a per-match cap
//! keeps the enumeration bounded — small matches expose all options, large ones
//! expose the first (compact) ones, which is all any real request reaches.

use crate::container;
use crate::deflate::deflate;
use crate::error::DeflateError;
use crate::inflate::{MAX_OUTPUT, inflate, tokens_to_bytes_with_limit};
use crate::token::Token;
use std::collections::HashSet;

/// Longest match DEFLATE can encode; also the largest length we tabulate.
const MAX_MATCH: usize = 258;
/// Shortest match DEFLATE can encode (RFC 1951 §3.2.5). Nothing may emit a match
/// below this — there is no length symbol for one.
const MIN_MATCH: u16 = 3;
/// Cap on a single match's decomposition count (its odometer radix). The true
/// count is exponential and overflows; this bound fits `usize` with room to
/// spare and sits far above any realistic `max_count`, so nothing reachable is
/// lost. Decompositions are ordered compact-first, so the reachable ones are the
/// useful (least-bloated) ones.
const DECOMP_CAP: usize = 1 << 40;

/// Generate up to `max_count` distinct raw-DEFLATE encodings of `compressed`,
/// all decompressing to the same bytes. Returns [`DeflateError`] if `compressed`
/// is not a valid, replayable stream (same guard as [`crate::stego::wedge`]).
pub fn variants_of_compressed(
    compressed: &[u8],
    max_count: usize,
) -> Result<Vec<Vec<u8>>, DeflateError> {
    variants_of_compressed_with_limit(compressed, max_count, MAX_OUTPUT)
}

/// [`variants_of_compressed`], but with the caller's own ceiling on how far
/// `compressed` may expand. Use this when a legitimately huge stream trips the
/// default [`MAX_OUTPUT`].
pub fn variants_of_compressed_with_limit(
    compressed: &[u8],
    max_count: usize,
    limit: usize,
) -> Result<Vec<Vec<u8>>, DeflateError> {
    let tokens = inflate(compressed.to_vec())?;
    tokens_to_bytes_with_limit(&tokens, limit)?; // reject un-replayable or oversized streams
    Ok(variants_with_limit(&tokens, max_count, limit))
}

/// Container-aware [`variants_of_compressed`]: peel a gzip/zlib/PNG/ZIP/PDF (a
/// bare stream unwraps to itself), make up to `max_count` distinct encodings of
/// its DEFLATE core, and re-seal each into the same kind of file. Every output is
/// a valid file of the input's kind — byte-distinct, so a distinct checksum, but
/// opening to identical content. This is the watermark you can hand out as real
/// `.gz`/`.zip`/`.png`/… rather than a bare stream.
pub fn variants_of_container(input: &[u8], max_count: usize) -> Result<Vec<Vec<u8>>, DeflateError> {
    variants_of_container_with_limit(input, max_count, MAX_OUTPUT)
}

/// [`variants_of_container`] with the caller's own expansion ceiling.
pub fn variants_of_container_with_limit(
    input: &[u8],
    max_count: usize,
    limit: usize,
) -> Result<Vec<Vec<u8>>, DeflateError> {
    let (framing, core) = container::unwrap(input)?;
    let tokens = inflate(core)?;
    tokens_to_bytes_with_limit(&tokens, limit)?; // reject un-replayable or oversized
    let cores = variants_with_limit(&tokens, max_count, limit);
    // Re-seal each distinct core into the container. A rewrap that cannot fit (a
    // ZIP grown past its 32-bit fields) is dropped, not fatal to the whole batch.
    Ok(cores
        .iter()
        .filter_map(|core| container::rewrap(&framing, core).ok())
        .collect())
}

/// Generate up to `max_count` distinct compressed encodings of the same data as
/// `tokens`, by choosing different same-distance splits of each match. The first
/// is always the unsplit form; the rest apply progressively different splits.
/// Fewer than `max_count` come back if the stream offers fewer combinations.
pub fn variants(tokens: &[Token], max_count: usize) -> Vec<Vec<u8>> {
    variants_with_limit(tokens, max_count, MAX_OUTPUT)
}

/// [`variants`], but with the caller's own ceiling on how far `tokens` may
/// replay. The bound has to be threaded this far in because the enumeration
/// needs the decompressed bytes to pull literals from — so raising the limit at
/// the entry point alone would leave this inner replay still capped at the
/// default, and it would silently return no variants at all.
pub fn variants_with_limit(tokens: &[Token], max_count: usize, limit: usize) -> Vec<Vec<u8>> {
    if max_count == 0 {
        return Vec::new();
    }
    let Some(iter) = VariantIter::new(tokens, limit) else {
        return Vec::new();
    };

    // Distinct encodings appear about one per odometer step, so `max_count` of
    // them take ~`max_count` steps. This bounds the total steps well above that:
    // it never truncates a real run (distinct token streams compress to distinct
    // bytes, so they do not collide), but it stops the loop from scanning the
    // astronomically large odometer space should they somehow collide.
    let step_budget = max_count.saturating_mul(16);

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for compressed in iter.take(step_budget) {
        // Dedup by content so every returned variant has a unique hash.
        if seen.insert(compressed.clone()) {
            out.push(compressed);
            if out.len() >= max_count {
                break;
            }
        }
    }
    out
}

/// A lazy walk over the compressed encodings of a token stream: the mixed-radix
/// odometer over every match's decompositions, one variant built and deflated per
/// step. The first item is the canonical unsplit form; the rest apply
/// progressively different splits. It stops after the final combination.
///
/// Unlike [`variants_with_limit`] it does **not** dedup — holding every seen
/// variant would cost unbounded memory over a long checksum grind, and the odd
/// near-duplicate is merely a wasted attempt there. Callers that need distinct
/// outputs dedup what they take.
///
/// [`VariantIter::strided`] splits the walk for parallel workers: worker `w` of
/// `n` takes settings `w, w+n, w+2n, …`, so the workers between them cover every
/// setting exactly once. Skipping a setting only turns the odometer — nothing is
/// built or compressed for it.
#[derive(Clone)]
pub struct VariantIter {
    tokens: Vec<Token>,
    positions: Vec<usize>,
    output: Vec<u8>,
    counts: [[usize; 2]; MAX_MATCH + 1],
    radices: Vec<usize>,
    digits: Vec<usize>,
    /// Odometer settings to advance past each yielded one (1 = every setting).
    stride: usize,
    done: bool,
}

impl VariantIter {
    /// Set up the walk, or `None` if the canonicalized tokens cannot replay
    /// within `limit` — the same guard the public entry points apply. Merging to
    /// the canonical (maximal, ≤ 258) form first maximizes each match's splits.
    pub fn new(tokens: &[Token], limit: usize) -> Option<Self> {
        let tokens = canonicalize(tokens);
        // The decompressed output and each match's start, so a match's bytes can
        // be re-emitted as literals.
        let output = tokens_to_bytes_with_limit(&tokens, limit).ok()?;
        let positions = output_positions(&tokens);
        let counts = decomposition_table();
        // Each token's radix = how many interchangeable encodings it has: 1 for a
        // literal, `g[L]` for a match (allowing a leading literal run).
        let radices = tokens
            .iter()
            .map(|t| match t {
                Token::Match { length, .. } => counts[*length as usize][1],
                _ => 1,
            })
            .collect::<Vec<_>>();
        let digits = vec![0usize; radices.len()];
        Some(Self {
            tokens,
            positions,
            output,
            counts,
            radices,
            digits,
            stride: 1,
            done: false,
        })
    }

    /// This walk restricted to settings `offset, offset + stride, …` — one
    /// worker's share when `stride` workers split it. `stride` is at least 1.
    pub fn strided(mut self, offset: usize, stride: usize) -> Self {
        self.stride = stride.max(1);
        self.advance(offset);
        self
    }

    /// The next variant as a token stream, before it is compressed — for a
    /// caller that encodes it some other way (the wedge-and-grind path embeds a
    /// message into it). [`Iterator::next`] is this plus [`deflate`].
    pub fn next_tokens(&mut self) -> Option<Vec<Token>> {
        if self.done {
            return None;
        }
        let stream = build_stream(
            &self.tokens,
            &self.positions,
            &self.output,
            &self.digits,
            &self.counts,
        );
        self.advance(self.stride); // past the last combination, `done` is set
        Some(stream)
    }

    /// Whether the walk has no further settings to yield.
    pub fn is_exhausted(&self) -> bool {
        self.done
    }

    /// Turn the odometer `steps` settings on, without building any of them.
    fn advance(&mut self, steps: usize) {
        for _ in 0..steps {
            if self.done {
                return;
            }
            if !next_odometer(&mut self.digits, &self.radices) {
                self.done = true;
            }
        }
    }
}

impl Iterator for VariantIter {
    type Item = Vec<u8>;

    fn next(&mut self) -> Option<Vec<u8>> {
        self.next_tokens().map(|tokens| deflate(&tokens))
    }
}

/// Build the token stream for one odometer setting: each match with a nonzero
/// digit is emitted as its chosen decomposition (which may include literals drawn
/// from `output`), everything else verbatim.
fn build_stream(
    tokens: &[Token],
    positions: &[usize],
    output: &[u8],
    digits: &[usize],
    counts: &[[usize; 2]],
) -> Vec<Token> {
    let mut stream = Vec::with_capacity(tokens.len());
    for ((token, &pos), &digit) in tokens.iter().zip(positions).zip(digits) {
        match token {
            Token::Match { length, distance } if digit > 0 => {
                append_decomposition(&mut stream, *length, *distance, pos, output, digit, counts);
            }
            other => stream.push(other.clone()),
        }
    }
    stream
}

/// Merge adjacent same-distance matches into maximal (≤ 258) matches — the
/// canonical, least-split form. A contiguous copy zlib emitted as several small
/// same-distance matches becomes one long match with far more ways to re-split.
/// Intermediate end-of-block markers are dropped (the emitter re-adds one).
fn canonicalize(tokens: &[Token]) -> Vec<Token> {
    let mut out: Vec<Token> = Vec::new();
    for token in tokens {
        match token {
            Token::EndOfBlock => continue,
            Token::Match { length, distance } => {
                let mut remaining = *length;
                // Top up a same-distance match already at the end toward 258.
                match out.last_mut() {
                    Some(Token::Match {
                        length: last_len,
                        distance: last_dist,
                    }) if *last_dist == *distance && *last_len < 258 => {
                        let mut take = (258 - *last_len).min(remaining);
                        // Never strand a remainder too short to encode. Topping
                        // 256 up with a 3-match takes only 2 and leaves 1 — and
                        // there is no length-1 match, so `deflate` would panic.
                        // Back off to leave a legal 3 (possibly taking nothing).
                        let left = remaining - take;
                        if left > 0 && left < MIN_MATCH && remaining >= MIN_MATCH {
                            take = remaining - MIN_MATCH;
                        }
                        *last_len += take;
                        remaining -= take;
                    }
                    _ => {}
                }
                if remaining > 0 {
                    out.push(Token::Match {
                        length: remaining,
                        distance: *distance,
                    });
                }
            }
            other => out.push(other.clone()),
        }
    }
    out
}

/// Output start offset of each token, so a match at `positions[i]` covers
/// `output[positions[i] .. positions[i] + length]`.
fn output_positions(tokens: &[Token]) -> Vec<usize> {
    let mut positions = Vec::with_capacity(tokens.len());
    let mut pos = 0;
    for token in tokens {
        positions.push(pos);
        pos += match token {
            Token::Literal(_) => 1,
            Token::Match { length, .. } => *length as usize,
            Token::EndOfBlock => 0,
        };
    }
    positions
}

/// Count how many decompositions each length has, saturated at [`DECOMP_CAP`].
///
/// `g[L][1]` = decompositions of `L` bytes into pieces (a match ≥ 3, or a
/// literal run) with a leading literal run allowed; `g[L][0]` = the same but the
/// first piece must be a match. Two consecutive literal runs are disallowed (a
/// maximal run is one piece), so each token stream is generated once. The
/// recurrence: emit a first piece, recurse on the rest —
///   `g[L][*] = Σ_{a=3..=L} g[L-a][1]`  (a match, next may be a literal run)
///   `g[L][1] += Σ_{j=1..=L} g[L-j][0]` (a literal run, next may not be one)
/// with `g[0] = [1, 1]` (the empty decomposition).
fn decomposition_table() -> [[usize; 2]; MAX_MATCH + 1] {
    let mut g = [[0usize; 2]; MAX_MATCH + 1];
    g[0] = [1, 1];
    for l in 1..=MAX_MATCH {
        let mut matches = 0usize;
        for a in 3..=l {
            matches = matches.saturating_add(g[l - a][1]);
        }
        let mut literals = 0usize;
        for j in 1..=l {
            literals = literals.saturating_add(g[l - j][0]);
        }
        g[l][0] = matches.min(DECOMP_CAP);
        g[l][1] = matches.saturating_add(literals).min(DECOMP_CAP);
    }
    g
}

/// Append the `n`-th decomposition of the match `(length, distance)` — whose
/// bytes are `output[start .. start + length]` — to `stream`. `n = 0` is the
/// unsplit match; higher `n` walks splits and literal-mixed forms compact-first
/// (matches largest-first, so the least-bloated encodings come first).
fn append_decomposition(
    stream: &mut Vec<Token>,
    length: u16,
    distance: u16,
    start: usize,
    output: &[u8],
    n: usize,
    counts: &[[usize; 2]],
) {
    let mut remaining = length;
    let mut pos = start;
    let mut allow_literal = true; // a leading literal run is allowed
    let mut index = n;

    while remaining > 0 {
        // Fixed bound for this iteration's searches (we `break` as soon as a
        // piece is chosen, then shrink `remaining`).
        let rem = remaining;
        // Match pieces, largest first (so n = 0 emits the whole match).
        let mut emitted = false;
        for a in (3..=rem).rev() {
            let count = counts[(rem - a) as usize][1];
            if index < count {
                stream.push(Token::Match {
                    length: a,
                    distance,
                });
                remaining -= a;
                pos += a as usize;
                allow_literal = true;
                emitted = true;
                break;
            }
            index -= count;
        }
        if emitted {
            continue;
        }
        // Then a literal run, unless the previous piece was already literals.
        if allow_literal {
            for j in 1..=rem {
                let count = counts[(rem - j) as usize][0];
                if index < count {
                    for offset in 0..j as usize {
                        stream.push(Token::Literal(output[pos + offset]));
                    }
                    remaining -= j;
                    pos += j as usize;
                    allow_literal = false;
                    emitted = true;
                    break;
                }
                index -= count;
            }
        }
        debug_assert!(emitted, "decomposition index out of range");
        if !emitted {
            break;
        }
    }
}

/// Advance the mixed-radix odometer (least-significant token first); returns
/// false once it wraps past the end, meaning every combination has been visited.
/// Radix-1 positions (literals, short matches) never hold a nonzero digit.
fn next_odometer(digits: &mut [usize], radices: &[usize]) -> bool {
    for (digit, &radix) in digits.iter_mut().zip(radices) {
        *digit += 1;
        if *digit < radix {
            return true;
        }
        *digit = 0; // this position maxed out; carry to the next
    }
    false
}

/// Fancy checksums: grind out equivalent compressed forms until one's MD5 or
/// SHA-256 hex digest carries a pattern you chose. Same watermark engine, now
/// with a target — like grinding a `git` short hash or a fancy address.
///
/// Feasibility is pure probability. An 8-hex-char target is 32 bits: ~4.3 billion
/// tries at a fixed end (`Prefix`/`Suffix`), but far fewer `Anywhere`, since a
/// 32-char MD5 digest gives 25 start positions (~170 million) and a 64-char
/// SHA-256 gives 57 (~75 million). Each extra hex char is another factor of 16.
/// The supply of variants is the other limit: a barely-compressible cover may run
/// out before a long target ever appears — [`fancy::Stopped::Exhausted`] says so.
#[cfg(feature = "fancy")]
pub mod fancy {
    use super::VariantIter;
    use crate::container;
    use crate::error::DeflateError;
    use crate::inflate::{inflate, tokens_to_bytes_with_limit};
    use md5::{Digest, Md5};
    use sha2::Sha256;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Mutex, PoisonError};

    /// A suggested display cadence, in attempts — the CLI prints its running
    /// count on multiples of this. [`grind`] itself calls the callback every
    /// attempt; this is only a throttle a caller may apply inside it.
    pub const PROGRESS_EVERY: u64 = 100_000;

    /// Which checksum to grind.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum HashKind {
        Md5,
        Sha256,
        /// The CRC-32 of gzip, PNG and ZIP (`cksum -a crc32b`), written as 8
        /// hex digits. Not cryptographic and only 32 bits, so a target can be at
        /// most 8 digits — but each try is cheap.
        Crc32,
    }

    impl HashKind {
        /// Hex digits in this kind's digest: the longest target it can carry.
        pub fn hex_len(self) -> usize {
            match self {
                HashKind::Md5 => 32,
                HashKind::Sha256 => 64,
                HashKind::Crc32 => 8,
            }
        }

        /// The usual name, for messages.
        pub fn name(self) -> &'static str {
            match self {
                HashKind::Md5 => "MD5",
                HashKind::Sha256 => "SHA-256",
                HashKind::Crc32 => "CRC-32",
            }
        }
    }

    /// Where the target must land in the hex digest.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Placement {
        /// Anywhere in the digest — the easiest, most positions to hit.
        Anywhere,
        /// The digest must start with the target.
        Prefix,
        /// The digest must end with the target.
        Suffix,
    }

    /// A variant whose checksum matched.
    #[derive(Debug)]
    pub struct Win {
        /// The output bytes whose checksum matched — a full container file when
        /// the input was one (a `.zip`/`.png`/…), or the raw stream otherwise.
        pub compressed: Vec<u8>,
        /// Its full hex digest (the matching one).
        pub digest: String,
        /// Which of the target fragments this digest matched (the first to hit).
        pub fragment: String,
        /// How many variants were tried to reach it, this one included.
        pub attempts: u64,
    }

    /// Why a grind stopped without a win.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Stopped {
        /// Reached `max_tries` without a match.
        HitLimit,
        /// The cover ran out of distinct variants first — too little variability
        /// for this target. The paired count is how many variants existed.
        Exhausted,
        /// The caller asked to stop (its `progress` callback returned `false`).
        Cancelled,
    }

    /// Whether `target` is a usable pattern: non-empty and all hex digits. Case is
    /// the caller's to normalize (digests come out lowercase).
    pub fn valid_target(target: &str) -> bool {
        !target.is_empty() && target.bytes().all(|b| b.is_ascii_hexdigit())
    }

    /// What to grind for, and how hard.
    #[derive(Debug, Clone, Copy)]
    pub struct Search<'a> {
        /// The checksum whose hex digest must carry a target.
        pub kind: HashKind,
        /// Lowercase-hex fragments; any one of them is a win.
        pub targets: &'a [&'a str],
        /// Where in the digest a fragment must land.
        pub placement: Placement,
        /// Give up after this many attempts ([`Stopped::HitLimit`]).
        pub max_tries: u64,
        /// Worker threads (0 counts as 1). With one, attempts run in a fixed
        /// order and the same input always grinds to the same winner; with more,
        /// whichever worker hits first wins, so the winner can differ run to run
        /// (every winner is equally valid).
        pub threads: usize,
        /// Also wedge this message into every variant. Each attempt is then a
        /// full wedge of a differently-encoded cover — the same
        /// [`crate::stego::embed_tokens`] path `wedge` uses — so the winner
        /// carries both the fancy checksum and the message, and `--rip`
        /// recovers it as from any wedge. `None` grinds the cover alone.
        pub message: Option<&'a [u8]>,
    }

    /// Grind variants of `compressed` until one's digest holds **any** of the
    /// search's targets at its placement, `max_tries` is reached, or the
    /// variants run out. More fragments means more ways to win, so the search
    /// tends to finish sooner.
    ///
    /// The walk is split across `search.threads` workers, each taking every
    /// n-th variant, so no variant is tried twice. Attempts are numbered from
    /// one shared counter, which keeps `max_tries` exact however many workers
    /// run.
    ///
    /// `progress(n, digest)` is called on **every** attempt — the winning one
    /// included — with that attempt's number and its lowercase-hex digest, so a
    /// caller can chart what the search has seen and a Stop is honoured at once.
    /// It is called from the worker threads, possibly at the same time, hence
    /// `Fn + Sync`. Return `false` to stop early ([`Stopped::Cancelled`]); a
    /// match on that same attempt still wins. Throttle any display inside the
    /// callback — e.g. act only when `n` is a multiple of [`PROGRESS_EVERY`].
    ///
    /// `Err` only for an invalid/un-replayable input stream; a completed grind is
    /// `Ok`, carrying either the [`Win`] (with the fragment that hit) or why it
    /// [`Stopped`].
    #[allow(clippy::result_large_err)]
    pub fn grind(
        compressed: &[u8],
        limit: usize,
        search: &Search<'_>,
        progress: impl Fn(u64, &str) -> bool + Sync,
    ) -> Result<Result<Win, (Stopped, u64)>, DeflateError> {
        // Container-aware, like `wedge`: peel a gzip/zlib/PNG/ZIP/PDF down to its
        // DEFLATE core (a bare stream unwraps to itself), grind the core, and
        // re-seal each candidate into the same kind of file — so the digest that
        // matches is the checksum of the *whole file* the caller gets back.
        let (framing, core) = container::unwrap(compressed)?;
        let tokens = inflate(core)?;
        tokens_to_bytes_with_limit(&tokens, limit)?; // reject un-replayable / oversized

        let Some(iter) = VariantIter::new(&tokens, limit) else {
            return Ok(Err((Stopped::Exhausted, 0)));
        };

        let threads = search.threads.max(1);
        let shared = Shared {
            search,
            framing: &framing,
            progress: &progress,
            claimed: AtomicU64::new(0),
            completed: AtomicU64::new(0),
            stop: AtomicBool::new(false),
            ends: Mutex::new(Ends::default()),
        };
        if threads == 1 {
            shared.work(iter);
        } else {
            std::thread::scope(|scope| {
                for worker in 0..threads {
                    let share = iter.clone().strided(worker, threads);
                    let shared = &shared;
                    scope.spawn(move || shared.work(share));
                }
            });
        }

        let attempts = shared.completed.into_inner();
        let ends = shared
            .ends
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner);
        // A win found by any worker stands, whatever else happened meanwhile.
        if let Some(win) = ends.win {
            return Ok(Ok(win));
        }
        if let Some(error) = ends.error {
            return Err(error);
        }
        let why = if ends.cancelled {
            Stopped::Cancelled
        } else if ends.hit_limit {
            Stopped::HitLimit
        } else {
            // Every worker's odometer ran dry: every variant was tried.
            Stopped::Exhausted
        };
        Ok(Err((why, attempts)))
    }

    /// Why the workers stopped, gathered as they do.
    #[derive(Default)]
    struct Ends {
        win: Option<Win>,
        error: Option<DeflateError>,
        cancelled: bool,
        hit_limit: bool,
    }

    /// What every grind worker shares.
    struct Shared<'a, P> {
        search: &'a Search<'a>,
        framing: &'a container::Framing,
        progress: &'a P,
        /// Attempt numbers handed out; the next attempt is `claimed + 1`.
        claimed: AtomicU64,
        /// Attempts carried through to a digest.
        completed: AtomicU64,
        /// Set by whichever worker ends the grind; the rest finish the attempt
        /// in hand and leave.
        stop: AtomicBool,
        ends: Mutex<Ends>,
    }

    impl<P: Fn(u64, &str) -> bool + Sync> Shared<'_, P> {
        fn end(&self, record: impl FnOnce(&mut Ends)) {
            record(&mut self.ends.lock().unwrap_or_else(PoisonError::into_inner));
            self.stop.store(true, Ordering::Relaxed);
        }

        /// One worker: try its share of the variants until something ends the grind.
        fn work(&self, mut iter: VariantIter) {
            let Search {
                kind,
                targets,
                placement,
                max_tries,
                ..
            } = *self.search;
            while !self.stop.load(Ordering::Relaxed) && !iter.is_exhausted() {
                // Claim a number before building, so no work is spent past the cap.
                let n = self.claimed.fetch_add(1, Ordering::Relaxed) + 1;
                if n > max_tries {
                    self.end(|e| e.hit_limit = true);
                    break;
                }
                let variant = iter.next_tokens().expect("checked not exhausted");
                let variant_core = match self.search.message {
                    Some(message) => crate::stego::embed_tokens(&variant, message),
                    None => crate::deflate::deflate(&variant),
                };
                // Re-seal this core into the container. Fails only if the wrapper
                // cannot hold it (e.g. a wedged ZIP past 32-bit sizes) — rare, and
                // a real ceiling, so surface it rather than skip silently.
                let candidate = match container::rewrap(self.framing, &variant_core) {
                    Ok(c) => c,
                    Err(error) => {
                        self.end(|e| {
                            e.error.get_or_insert(error);
                        });
                        break;
                    }
                };
                let digest = match kind {
                    HashKind::Md5 => hex(Md5::digest(&candidate).as_slice()),
                    HashKind::Sha256 => hex(Sha256::digest(&candidate).as_slice()),
                    HashKind::Crc32 => format!("{:08x}", container::crc32(&[&candidate])),
                };
                // Called every attempt so a Stop is honoured promptly; the
                // callback throttles its own display (see [`PROGRESS_EVERY`]).
                let keep_going = (self.progress)(n, &digest);
                self.completed.fetch_add(1, Ordering::Relaxed);
                if let Some(fragment) = matched(&digest, targets, placement) {
                    self.end(|e| {
                        e.win.get_or_insert(Win {
                            compressed: candidate,
                            digest,
                            fragment: fragment.to_string(),
                            attempts: n,
                        });
                    });
                    break;
                }
                if n >= max_tries {
                    self.end(|e| e.hit_limit = true);
                    break;
                }
                if !keep_going {
                    self.end(|e| e.cancelled = true);
                    break;
                }
            }
        }
    }

    /// The first of `targets` that `digest` satisfies at `placement`, if any.
    fn matched<'a>(digest: &str, targets: &[&'a str], placement: Placement) -> Option<&'a str> {
        targets.iter().copied().find(|t| match placement {
            Placement::Anywhere => digest.contains(t),
            Placement::Prefix => digest.starts_with(t),
            Placement::Suffix => digest.ends_with(t),
        })
    }

    /// Lowercase-hex encode; runs once per attempt so it stays table-driven.
    fn hex(bytes: &[u8]) -> String {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            s.push(DIGITS[(b >> 4) as usize] as char);
            s.push(DIGITS[(b & 0xf) as usize] as char);
        }
        s
    }
}

#[cfg(all(test, feature = "fancy"))]
mod fancy_tests {
    use super::fancy::{HashKind, Placement, Search, Stopped, grind, valid_target};
    use crate::inflate::{MAX_OUTPUT, inflate, tokens_to_bytes};
    use crate::lz;
    use md5::{Digest, Md5};

    /// A single-threaded search: attempts in a fixed order, so the counts the
    /// tests assert on are exact.
    fn one_thread<'a>(
        kind: HashKind,
        targets: &'a [&'a str],
        placement: Placement,
        max_tries: u64,
    ) -> Search<'a> {
        Search {
            kind,
            targets,
            placement,
            max_tries,
            threads: 1,
            message: None,
        }
    }

    /// A compressible cover — plenty of matches, hence plenty of variants to grind.
    fn cover() -> Vec<u8> {
        let raw = b"the quick brown fox jumps over the lazy dog. ".repeat(30);
        crate::deflate::deflate(&lz::compress(&raw))
    }

    fn decompress(stream: &[u8]) -> Vec<u8> {
        tokens_to_bytes(&inflate(stream.to_vec()).unwrap()).unwrap()
    }

    fn md5_hex(data: &[u8]) -> String {
        Md5::digest(data)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    #[test]
    fn valid_target_is_nonempty_hex() {
        assert!(valid_target("deadbeef"));
        assert!(valid_target("0"));
        assert!(!valid_target(""));
        assert!(!valid_target("xyz"));
        assert!(!valid_target("dead beef"));
    }

    #[test]
    fn finds_a_target_and_the_winner_is_a_faithful_variant() {
        let cover = cover();
        let expected = decompress(&cover);

        let win = grind(
            &cover,
            MAX_OUTPUT,
            &one_thread(HashKind::Md5, &["a"], Placement::Anywhere, 1_000_000),
            |_, _| true,
        )
        .unwrap()
        .expect("'a' turns up in an MD5 within a few tries");

        // The reported digest is the real, lowercase-hex MD5 of the winner.
        assert_eq!(win.digest, md5_hex(&win.compressed));
        assert!(win.digest.contains('a'));
        // And the winner still decompresses to the exact cover.
        assert_eq!(decompress(&win.compressed), expected);
    }

    #[test]
    fn a_list_of_targets_wins_on_whichever_appears_first() {
        // Several fragments; the winner names the one its digest satisfied, and it
        // really is present. More targets = more exits, so this resolves fast.
        let targets = ["ff", "00", "a"];
        let win = grind(
            &cover(),
            MAX_OUTPUT,
            &one_thread(HashKind::Md5, &targets, Placement::Anywhere, 1_000_000),
            |_, _| true,
        )
        .unwrap()
        .expect("one of ff/00/a shows up quickly");
        assert!(targets.contains(&win.fragment.as_str()));
        assert!(win.digest.contains(&win.fragment));
    }

    #[test]
    fn grinds_a_container_checksum_and_keeps_the_container() {
        // A real ZIP: grinding is container-aware, so the digest is of the whole
        // .zip and the winner is still a valid .zip.
        const ZIP: &[u8] = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/multi.zip"
        ));
        let win = grind(
            ZIP,
            MAX_OUTPUT,
            &one_thread(HashKind::Md5, &["a"], Placement::Anywhere, 1_000_000),
            |_, _| true,
        )
        .unwrap()
        .expect("'a' turns up quickly");

        // The digest is the MD5 of the entire output file, not just a core.
        assert_eq!(win.digest, md5_hex(&win.compressed));
        // And the output is still a ZIP that unwraps.
        let (framing, _core) = crate::container::unwrap(&win.compressed).unwrap();
        assert_eq!(framing.container(), Some(crate::container::Container::Zip));
    }

    #[test]
    fn suffix_placement_lands_the_target_at_the_end() {
        let win = grind(
            &cover(),
            MAX_OUTPUT,
            &one_thread(HashKind::Sha256, &["a"], Placement::Suffix, 1_000_000),
            |_, _| true,
        )
        .unwrap()
        .expect("a SHA-256 ending in 'a' is one-in-sixteen");
        assert!(win.digest.ends_with('a'));
    }

    #[test]
    fn crc32_grinds_the_whole_files_crc() {
        // The digest is the standard CRC-32 of the output file, as 8 hex digits
        // — checked against flate2's independent CRC, not our own.
        let cover = cover();
        let win = grind(
            &cover,
            MAX_OUTPUT,
            &one_thread(HashKind::Crc32, &["ab"], Placement::Prefix, 1_000_000),
            |_, d| {
                assert_eq!(d.len(), 8);
                true
            },
        )
        .unwrap()
        .expect("a two-digit prefix is one-in-256");
        let mut crc = flate2::Crc::new();
        crc.update(&win.compressed);
        assert_eq!(win.digest, format!("{:08x}", crc.sum()));
        assert!(win.digest.starts_with("ab"));
        assert_eq!(decompress(&win.compressed), decompress(&cover));
    }

    #[test]
    fn each_kind_knows_its_digest_length() {
        assert_eq!(HashKind::Md5.hex_len(), 32);
        assert_eq!(HashKind::Sha256.hex_len(), 64);
        assert_eq!(HashKind::Crc32.hex_len(), 8);
        assert_eq!(HashKind::Crc32.name(), "CRC-32");
    }

    #[test]
    fn hitting_the_try_limit_reports_it() {
        // A matchy cover has far more than 3 variants, so 3 tries at an 8-char
        // fixed target will not find one — it stops at the limit.
        let stop = grind(
            &cover(),
            MAX_OUTPUT,
            &one_thread(HashKind::Md5, &["deadbeef"], Placement::Prefix, 3),
            |_, _| true,
        )
        .unwrap()
        .expect_err("no 8-char prefix in 3 tries");
        assert_eq!(stop, (Stopped::HitLimit, 3));
    }

    #[test]
    fn a_cancel_from_progress_stops_at_once() {
        // Returning false from the progress callback stops the grind on the very
        // next attempt — the mechanism behind the GUI's Stop button. Without a
        // fixed target it would otherwise run for millions of tries.
        let (stop, tries) = grind(
            &cover(),
            MAX_OUTPUT,
            &one_thread(HashKind::Md5, &["deadbeef"], Placement::Prefix, 10_000_000),
            |_, _| false, // stop now
        )
        .unwrap()
        .expect_err("a callback that returns false cancels");
        assert_eq!(stop, Stopped::Cancelled);
        assert_eq!(
            tries, 1,
            "cancel is honoured on the first attempt, not batched"
        );
    }

    #[test]
    fn progress_sees_every_digest_including_the_winner() {
        // The GUI charts the fragment space from these digests, so each one must
        // be the real digest of that attempt, delivered once, in order, with the
        // winning attempt last rather than skipped.
        let seen: std::sync::Mutex<Vec<(u64, String)>> = Default::default();
        let win = grind(
            &cover(),
            MAX_OUTPUT,
            &one_thread(HashKind::Md5, &["ab"], Placement::Prefix, 1_000_000),
            |n, digest| {
                seen.lock().unwrap().push((n, digest.to_string()));
                true
            },
        )
        .unwrap()
        .expect("a two-nibble prefix is one-in-256");
        let seen = seen.into_inner().unwrap();
        assert_eq!(seen.len() as u64, win.attempts);
        assert!(
            seen.iter()
                .enumerate()
                .all(|(i, (n, _))| *n == i as u64 + 1)
        );
        assert_eq!(seen.last().unwrap().1, win.digest);
        assert!(
            seen[..seen.len() - 1]
                .iter()
                .all(|(_, d)| !d.starts_with("ab"))
        );
    }

    #[test]
    fn a_win_beats_a_cancel_on_the_same_attempt() {
        // Stop pressed on the very attempt that matched: the file is already
        // found, so throwing it away would be the wrong call.
        let win = grind(
            &cover(),
            MAX_OUTPUT,
            &one_thread(
                HashKind::Md5,
                &[
                    "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "a", "b", "c", "d", "e", "f",
                ],
                Placement::Prefix,
                1_000_000,
            ),
            |_, _| false,
        )
        .unwrap()
        .expect("every digest starts with some nibble");
        assert_eq!(win.attempts, 1);
    }

    /// Several workers on `targets`; everything else as `one_thread`.
    fn threaded<'a>(
        targets: &'a [&'a str],
        placement: Placement,
        max_tries: u64,
        threads: usize,
    ) -> Search<'a> {
        Search {
            threads,
            ..one_thread(HashKind::Md5, targets, placement, max_tries)
        }
    }

    #[test]
    fn strided_walks_deal_out_the_full_walk() {
        // Worker w of k gets settings w, w+k, w+2k, … of the one-thread walk —
        // no setting skipped, none repeated.
        let tokens = inflate(cover()).unwrap();
        let full: Vec<Vec<u8>> = super::VariantIter::new(&tokens, MAX_OUTPUT)
            .unwrap()
            .take(60)
            .collect();
        let base = super::VariantIter::new(&tokens, MAX_OUTPUT).unwrap();
        for k in [1, 2, 3, 7] {
            for w in 0..k {
                let share: Vec<Vec<u8>> = base.clone().strided(w, k).take(60 / k).collect();
                for (i, v) in share.iter().enumerate() {
                    assert!(
                        w + i * k >= full.len() || *v == full[w + i * k],
                        "k={k} w={w} i={i}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_threaded_grind_wins_with_a_faithful_variant() {
        let cover = cover();
        let win = grind(
            &cover,
            MAX_OUTPUT,
            &threaded(&["ab"], Placement::Prefix, 1_000_000, 4),
            |_, _| true,
        )
        .unwrap()
        .expect("a two-nibble prefix is one-in-256");
        assert_eq!(win.digest, md5_hex(&win.compressed));
        assert!(win.digest.starts_with("ab"));
        assert_eq!(decompress(&win.compressed), decompress(&cover));
    }

    #[test]
    fn a_threaded_grind_stops_at_exactly_max_tries_numbering_each_once() {
        let numbers: std::sync::Mutex<Vec<u64>> = Default::default();
        let stop = grind(
            &cover(),
            MAX_OUTPUT,
            &threaded(&["deadbeefdeadbeef"], Placement::Prefix, 500, 4),
            |n, _| {
                numbers.lock().unwrap().push(n);
                true
            },
        )
        .unwrap()
        .expect_err("a 16-digit prefix in 500 tries");
        assert_eq!(stop, (Stopped::HitLimit, 500));
        let mut numbers = numbers.into_inner().unwrap();
        numbers.sort_unstable();
        assert_eq!(numbers, (1..=500).collect::<Vec<u64>>());
    }

    #[test]
    fn a_threaded_grind_tries_every_variant_before_calling_it_exhausted() {
        // A cover with a handful of variants: four workers between them try
        // each one exactly once, then report the walk dry.
        let cover = crate::deflate::deflate(&lz::compress(b"abcabcabcXabcabc"));
        let tokens = inflate(cover.clone()).unwrap();
        let total = super::VariantIter::new(&tokens, MAX_OUTPUT)
            .unwrap()
            .count() as u64;
        assert!(total > 1, "the cover should have more than one form");
        let digests: std::sync::Mutex<Vec<String>> = Default::default();
        let stop = grind(
            &cover,
            MAX_OUTPUT,
            &threaded(&["0123456789abcdef0123"], Placement::Anywhere, 1_000_000, 4),
            |_, d| {
                digests.lock().unwrap().push(d.to_string());
                true
            },
        )
        .unwrap()
        .expect_err("a 20-digit target cannot appear");
        assert_eq!(stop, (Stopped::Exhausted, total));
        let mut digests = digests.into_inner().unwrap();
        let tried = digests.len();
        digests.sort();
        digests.dedup();
        assert_eq!(tried as u64, total);
        assert_eq!(digests.len(), tried, "no variant tried twice");
    }

    #[test]
    fn a_threaded_cancel_stops_every_worker() {
        let threads = 4;
        let (stop, tries) = grind(
            &cover(),
            MAX_OUTPUT,
            &threaded(&["deadbeefdeadbeef"], Placement::Prefix, u64::MAX, threads),
            |_, _| false,
        )
        .unwrap()
        .expect_err("a callback that returns false cancels");
        assert_eq!(stop, Stopped::Cancelled);
        assert!(
            tries >= 1 && tries <= threads as u64,
            "each worker finishes at most the attempt in hand: {tries}"
        );
    }

    #[test]
    fn zero_threads_means_one() {
        let win = grind(
            &cover(),
            MAX_OUTPUT,
            &threaded(&["a"], Placement::Anywhere, 1_000_000, 0),
            |_, _| true,
        )
        .unwrap()
        .expect("'a' turns up within a few tries");
        assert!(win.digest.contains('a'));
    }

    #[test]
    fn next_tokens_is_next_before_compression() {
        let tokens = inflate(cover()).unwrap();
        let mut as_tokens = super::VariantIter::new(&tokens, MAX_OUTPUT).unwrap();
        let as_bytes = super::VariantIter::new(&tokens, MAX_OUTPUT).unwrap();
        for compressed in as_bytes.take(20) {
            let t = as_tokens.next_tokens().unwrap();
            assert_eq!(crate::deflate::deflate(&t), compressed);
        }
    }

    #[test]
    fn a_wedged_grind_winner_is_that_attempts_variant_wedged() {
        // With a message, each attempt is `embed_tokens(variant, message)`, so
        // the winner of a one-thread grind is exactly the wedge of variant
        // number `attempts` — the same bytes `wedge` would make from that cover
        // encoding, which `--rip` is proven against (tests/rip_interop.rs).
        let cover = cover();
        let message = b"hidden in every variant";
        let search = Search {
            message: Some(message),
            ..one_thread(HashKind::Md5, &["ab"], Placement::Anywhere, 1_000_000)
        };
        let win = grind(&cover, MAX_OUTPUT, &search, |_, _| true)
            .unwrap()
            .expect("a two-digit fragment anywhere turns up fast");

        let tokens = inflate(cover.clone()).unwrap();
        let mut walk = super::VariantIter::new(&tokens, MAX_OUTPUT).unwrap();
        let variant = (0..win.attempts)
            .map(|_| walk.next_tokens().unwrap())
            .last()
            .unwrap();
        assert_eq!(
            win.compressed,
            crate::stego::embed_tokens(&variant, message)
        );
        assert_eq!(win.digest, md5_hex(&win.compressed));
        assert!(win.digest.contains("ab"));
        // Still the same cover underneath.
        assert_eq!(decompress(&win.compressed), decompress(&cover));
    }

    #[test]
    fn a_threaded_wedged_grind_keeps_the_cover() {
        let cover = cover();
        let search = Search {
            message: Some(b"four workers, one message"),
            ..threaded(&["ab"], Placement::Anywhere, 1_000_000, 4)
        };
        let win = grind(&cover, MAX_OUTPUT, &search, |_, _| true)
            .unwrap()
            .expect("a two-digit fragment anywhere turns up fast");
        assert_eq!(decompress(&win.compressed), decompress(&cover));
        assert!(win.digest.contains("ab"));
    }

    #[test]
    fn running_out_of_variants_is_reported_as_exhausted() {
        // No repeats -> all literals -> exactly one variant. A long target it
        // cannot contain forces the walk to run dry after that single attempt.
        let cover = crate::deflate::deflate(&lz::compress(b"abcdefghij"));
        let (stop, tries) = grind(
            &cover,
            MAX_OUTPUT,
            &one_thread(
                HashKind::Md5,
                &["0123456789abcdef0123"],
                Placement::Anywhere,
                1_000_000,
            ),
            |_, _| true,
        )
        .unwrap()
        .expect_err("a 20-char target cannot appear in the one variant");
        assert_eq!(stop, Stopped::Exhausted);
        assert_eq!(tries, 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inflate::tokens_to_bytes;
    use crate::lz;
    use proptest::prelude::*;
    use std::io::Read;

    fn ours(stream: &[u8]) -> Vec<u8> {
        tokens_to_bytes(&inflate(stream.to_vec()).unwrap()).unwrap()
    }

    fn zlib(stream: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        flate2::read::DeflateDecoder::new(stream)
            .read_to_end(&mut out)
            .unwrap();
        out
    }

    #[test]
    fn decomposition_table_counts_matches_and_literal_forms() {
        let g = decomposition_table();
        assert_eq!(g[0], [1, 1]); // empty decomposition
        assert_eq!(g[3][1], 2); // whole match, or 3 literals
        assert_eq!(g[4][1], 4);
        assert_eq!(g[5][1], 7);
        assert_eq!(g[6][0], 5); // decompositions that start with a match
        assert_eq!(g[6][1], 12); // ...plus those starting with a literal run
        // The count only grows, and saturates for long matches.
        assert!(g[100][1] < g[200][1] || g[200][1] == DECOMP_CAP);
        assert_eq!(g[258][1], DECOMP_CAP);
    }

    #[test]
    fn output_positions_track_each_token_offset() {
        // Two literals, a length-4 match, then a literal: offsets 0, 1, 2, 6.
        // (A wrong position would literalize a match from the wrong bytes.)
        let tokens = vec![
            Token::Literal(b'a'),
            Token::Literal(b'b'),
            Token::Match {
                length: 4,
                distance: 2,
            },
            Token::Literal(b'c'),
        ];
        assert_eq!(output_positions(&tokens), vec![0, 1, 2, 6]);
    }

    #[test]
    fn decomposition_zero_is_the_identity_for_every_length() {
        // Digit 0 must mean "leave this match alone", at every encodable length.
        // Two things lean on it: the first variant is supposed to be the unsplit
        // stream, and `build_stream` skips the call entirely when the digit is 0
        // — a shortcut that is only sound if taking it changes nothing.
        let counts = decomposition_table();
        let output = vec![b'a'; 600];
        for length in MIN_MATCH..=MAX_MATCH as u16 {
            let mut out = Vec::new();
            append_decomposition(&mut out, length, 1, 300, &output, 0, &counts);
            assert_eq!(
                out,
                vec![Token::Match {
                    length,
                    distance: 1
                }],
                "n = 0 did not reproduce a length-{length} match"
            );
        }
    }

    #[test]
    fn append_decomposition_walks_matches_then_literals() {
        let g = decomposition_table();
        // A distance-3 match at output offset 3 copies "abc" from the front.
        let output = b"abcabc";
        let mut whole = Vec::new();
        append_decomposition(&mut whole, 3, 3, 3, output, 0, &g);
        assert_eq!(
            whole,
            vec![Token::Match {
                length: 3,
                distance: 3
            }]
        );
        // A length-3 match has exactly two encodings; n = 1 is the literal form,
        // emitting the actual bytes it covered.
        let mut literalized = Vec::new();
        append_decomposition(&mut literalized, 3, 3, 3, output, 1, &g);
        assert_eq!(
            literalized,
            vec![
                Token::Literal(b'a'),
                Token::Literal(b'b'),
                Token::Literal(b'c')
            ]
        );
    }

    #[test]
    fn some_variant_replaces_the_match_with_literals() {
        // Among a run's variants, one drops the match entirely for literals —
        // proving literal-mixing is exercised end to end (not just splitting).
        let variants = variants(&lz::compress(b"aaaaaaa"), 100);
        let all_literal = variants.iter().any(|v| {
            inflate(v.clone())
                .unwrap()
                .iter()
                .all(|t| matches!(t, Token::Literal(_) | Token::EndOfBlock))
        });
        assert!(all_literal, "expected a fully-literalized variant");
    }

    #[test]
    fn merging_unlocks_splits_from_a_pre_split_stream() {
        // Three adjacent distance-1 matches decode to a run of 'a's but, taken
        // separately, are each too short to split. Merging them into one (9,1)
        // match makes several variants possible, all still decoding the same.
        let tokens = vec![
            Token::Literal(b'a'),
            Token::Match {
                length: 3,
                distance: 1,
            },
            Token::Match {
                length: 3,
                distance: 1,
            },
            Token::Match {
                length: 3,
                distance: 1,
            },
            Token::EndOfBlock,
        ];
        let variants = variants(&tokens, 10);
        assert!(
            variants.len() > 1,
            "merge should unlock splits, got {}",
            variants.len()
        );
        for v in &variants {
            assert_eq!(ours(v), b"aaaaaaaaaa"); // 1 + 9 copied
            assert_eq!(zlib(v), b"aaaaaaaaaa");
        }
    }

    #[test]
    fn canonicalize_merges_only_same_distance_matches() {
        // Same distance, within the limit: merge into one match.
        assert_eq!(
            canonicalize(&[
                Token::Match {
                    length: 4,
                    distance: 2
                },
                Token::Match {
                    length: 4,
                    distance: 2
                },
            ]),
            vec![Token::Match {
                length: 8,
                distance: 2
            }],
        );
        // Different distances must NOT merge — that would change the bytes.
        let mixed = vec![
            Token::Match {
                length: 4,
                distance: 2,
            },
            Token::Match {
                length: 4,
                distance: 5,
            },
        ];
        assert_eq!(canonicalize(&mixed), mixed);
    }

    #[test]
    fn canonicalize_caps_a_run_at_the_258_match_limit() {
        // A same-distance run over 258 becomes a maximal 258 match plus the
        // remainder, never one oversized (invalid) match.
        assert_eq!(
            canonicalize(&[
                Token::Match {
                    length: 200,
                    distance: 1
                },
                Token::Match {
                    length: 100,
                    distance: 1
                },
            ]),
            vec![
                Token::Match {
                    length: 258,
                    distance: 1
                },
                Token::Match {
                    length: 42,
                    distance: 1
                },
            ],
        );
    }

    #[test]
    fn canonicalize_never_emits_a_match_below_the_minimum() {
        // The top-up leaves a remainder, and that remainder must still be a
        // legal match. 256 + 3 is the trap: topping the first to 258 takes only
        // 2, leaving 1 — and DEFLATE has no length-1 match (length_to_symbol
        // panics on anything under 3).
        let canon = canonicalize(&[
            Token::Match {
                length: 256,
                distance: 1,
            },
            Token::Match {
                length: 3,
                distance: 1,
            },
        ]);
        for token in &canon {
            if let Token::Match { length, .. } = token {
                assert!(
                    *length >= 3,
                    "canonicalize emitted a length-{length} match: {canon:?}"
                );
            }
        }
    }

    #[test]
    fn variants_of_a_stream_whose_merge_leaves_a_short_remainder() {
        // End-to-end reachability of the case above, through the public API a
        // CLI user hits: 1 + 256 + 3 = 260 'a's, emitted as two same-distance
        // matches that merge to 258 + 1.
        let cover = vec![
            Token::Literal(b'a'),
            Token::Match {
                length: 256,
                distance: 1,
            },
            Token::Match {
                length: 3,
                distance: 1,
            },
            Token::EndOfBlock,
        ];
        let compressed = deflate(&cover);
        assert_eq!(inflate(compressed.clone()).unwrap(), cover);

        let variants = variants_of_compressed(&compressed, 4).unwrap();
        for variant in &variants {
            assert_eq!(
                tokens_to_bytes(&inflate(variant.clone()).unwrap()).unwrap(),
                vec![b'a'; 260],
            );
        }
    }

    #[test]
    fn every_variant_decompresses_to_the_same_bytes() {
        // Repetitive data compresses to matches that can be split many ways.
        let data = b"the quick brown fox the quick brown fox the quick brown fox".to_vec();
        let tokens = lz::compress(&data);
        let variants = variants(&tokens, 32);

        assert!(variants.len() > 1, "expected multiple variants");
        for v in &variants {
            assert_eq!(ours(v), data, "our decode differs from the cover");
            assert_eq!(zlib(v), data, "zlib decode differs from the cover");
        }
    }

    #[test]
    fn variants_have_unique_hashes() {
        let data = b"abcdefgh abcdefgh abcdefgh abcdefgh abcdefgh".to_vec();
        let variants = variants(&lz::compress(&data), 16);
        let unique: HashSet<&Vec<u8>> = variants.iter().collect();
        assert_eq!(unique.len(), variants.len(), "variants must be distinct");
    }

    #[test]
    fn returns_all_available_when_fewer_than_requested() {
        // "aaaaaaa" -> literal 'a' + match(6,1); the length-6 match has a fixed,
        // finite number of encodings, so asking for 100 yields all of them (fewer
        // than 100) rather than the requested count.
        let tokens = lz::compress(b"aaaaaaa");
        let n = variants(&tokens, 100).len();
        assert!(
            (2..100).contains(&n),
            "expected all-available (2..100), got {n}"
        );
    }

    #[test]
    fn matchless_data_yields_a_single_variant() {
        // Strictly increasing bytes never repeat a 3-gram, so there are no matches
        // to decompose -> exactly one encoding.
        let data: Vec<u8> = (0..=255).collect();
        let variants = variants(&lz::compress(&data), 50);
        assert_eq!(variants.len(), 1);
        assert_eq!(ours(&variants[0]), data);
    }

    #[test]
    fn max_count_zero_is_empty() {
        assert!(variants(&lz::compress(b"aaaaaaa"), 0).is_empty());
    }

    #[test]
    fn variants_of_compressed_rejects_garbage() {
        assert!(variants_of_compressed(&[0xff, 0xff, 0xff, 0xff], 4).is_err());
    }

    #[test]
    fn container_variants_are_distinct_files_that_open_the_same() {
        // A real ZIP in → several valid ZIPs out, byte-distinct but all opening to
        // the same content (the split-pair watermark, now container-aware).
        const ZIP: &[u8] = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/multi.zip"
        ));
        let variants = variants_of_container(ZIP, 4).unwrap();
        assert!(variants.len() >= 2, "a matchy zip offers several variants");

        let distinct: std::collections::HashSet<&Vec<u8>> = variants.iter().collect();
        assert_eq!(
            distinct.len(),
            variants.len(),
            "variants must be byte-distinct"
        );

        let content = |file: &[u8]| {
            let (_framing, core) = crate::container::unwrap(file).unwrap();
            tokens_to_bytes(&inflate(core).unwrap()).unwrap()
        };
        let expected = content(ZIP);
        for v in &variants {
            let (framing, _) = crate::container::unwrap(v).unwrap();
            assert_eq!(framing.container(), Some(crate::container::Container::Zip));
            assert_eq!(
                content(v),
                expected,
                "every variant opens to the same content"
            );
        }
    }

    proptest! {
        // The two watermark invariants over arbitrary data: every variant is a
        // distinct byte string that decompresses back to the same input.
        #[test]
        fn variants_preserve_data_and_stay_distinct(
            data in prop::collection::vec(any::<u8>(), 0..500),
        ) {
            let variants = variants(&lz::compress(&data), 12);
            prop_assert!(!variants.is_empty());

            let unique: HashSet<&Vec<u8>> = variants.iter().collect();
            prop_assert_eq!(unique.len(), variants.len());

            for v in &variants {
                prop_assert_eq!(ours(v), data.clone());
                prop_assert_eq!(zlib(v), data.clone());
            }
        }

        // Merging must only ever produce ENCODABLE matches. Random same-distance
        // runs are the shape that broke this: the top-up caps a match at 258 and
        // whatever is left becomes its own match, which is illegal below 3.
        // (`lz::compress` never emits the 256-then-3 pairing that first exposed
        // it, so covering this needs matches built directly.)
        #[test]
        fn canonicalize_only_emits_encodable_matches(
            lengths in prop::collection::vec(3u16..=258, 1..12),
        ) {
            let tokens: Vec<Token> = lengths
                .iter()
                .map(|&length| Token::Match { length, distance: 1 })
                .collect();
            let canon = canonicalize(&tokens);

            for token in &canon {
                if let Token::Match { length, .. } = token {
                    prop_assert!(
                        (MIN_MATCH..=MAX_MATCH as u16).contains(length),
                        "unencodable length {} in {:?}", length, canon
                    );
                }
            }

            // And merging conserves the bytes covered.
            let total: u32 = lengths.iter().map(|&l| l as u32).sum();
            let merged: u32 = canon
                .iter()
                .map(|t| match t {
                    Token::Match { length, .. } => *length as u32,
                    _ => 0,
                })
                .sum();
            prop_assert_eq!(total, merged);
        }
    }
}

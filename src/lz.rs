//! LZ77 match-finding: turn raw bytes into a DEFLATE token stream.
//!
//! This is the front half of a real compressor. DEFLATE's LZ77 stage replaces
//! repeated byte runs with back-references — `Match { length, distance }` means
//! "copy `length` bytes from `distance` bytes earlier in the output". Finding
//! those repeats fast is the whole game, and the classic approach (zlib's) is a
//! **hash chain**:
//!
//! - Hash every 3-byte sequence (the shortest worthwhile match is 3 bytes).
//! - `head[hash]` remembers the most recent position with that hash; `prev[pos]`
//!   links to the previous position with the same hash. Together they form a
//!   per-hash linked list, newest first.
//! - To match at `pos`, hash its next 3 bytes, then walk that chain comparing
//!   bytes, keeping the longest match found.
//!
//! At each position we find the longest match, then apply zlib's **lazy**
//! heuristic: if the *next* position starts a strictly longer match, we defer —
//! emit one literal now and take the better match next iteration — which catches
//! repeats a byte-aligned greedy pass would miss. Correctness does not depend on
//! any of this: every match `find_match` returns is byte-verified, so the choice
//! only affects the ratio, never whether the tokens replay.

use crate::token::Token;

/// Shortest match worth encoding: a match costs a length symbol + a distance
/// symbol, so runs under 3 bytes are cheaper left as literals (RFC 1951 §3.2.5).
const MIN_MATCH: usize = 3;
/// Longest match a single token can encode (length symbol 285).
const MAX_MATCH: usize = 258;
/// Farthest back a match may reach: the 32 KiB sliding window.
const MAX_DISTANCE: usize = 32768;
/// Hash table size, as a power of two so we can mask instead of modulo.
const HASH_BITS: u32 = 15;
const HASH_SIZE: usize = 1 << HASH_BITS;
/// Cap on how many chain candidates to examine per position — the speed/ratio
/// knob. More candidates find longer matches but cost time; 128 is zlib-ish.
const MAX_CHAIN: usize = 128;

/// Compress `data` into an LZ77 token stream ending in [`Token::EndOfBlock`]
/// (matching what [`crate::inflate`] produces). Replaying the tokens with
/// `tokens_to_bytes` reproduces `data` exactly.
pub fn compress(data: &[u8]) -> Vec<Token> {
    let mut tokens = Vec::new();
    // `head[h]` = newest position hashing to `h`; `prev[p]` = the position with
    // the same hash inserted just before `p`. `None` ends a chain.
    let mut head: Vec<Option<usize>> = vec![None; HASH_SIZE];
    let mut prev: Vec<Option<usize>> = vec![None; data.len()];

    let mut pos = 0;
    while pos < data.len() {
        let current = find_match(data, pos, &head, &prev);
        // Register `pos` before the look-ahead so `find_match(pos + 1)` can chain
        // back through it. Every position is inserted here exactly once.
        insert(data, pos, &mut head, &mut prev);

        match current {
            Some((length, distance)) => {
                // Lazy: defer this match if the next position starts a strictly
                // longer one — emit a single literal now and take the better match
                // on the next iteration. (Recomputing that look-ahead match next
                // time is a little wasted work, traded for a clearer loop.)
                //
                // The `pos + 1 < data.len()` guard is a short-circuit, not a
                // decision: `find_match` returns None for any position with fewer
                // than MIN_MATCH bytes after it, so dropping the guard entirely
                // would still leave `next_is_better` false at the last byte. That
                // makes all three mutations of it — `<=`, `pos - 1`, `pos * 1` —
                // equivalent, each verified by applying it and running the suite.
                // They stay in the MISSED list because they cannot be excluded by
                // name without also suppressing the loop guard on line 50 and the
                // span arithmetic below, which are killable.
                let next_is_better = pos + 1 < data.len()
                    && find_match(data, pos + 1, &head, &prev)
                        .is_some_and(|(next_len, _)| next_len > length);

                if next_is_better {
                    tokens.push(Token::Literal(data[pos]));
                    pos += 1;
                } else {
                    tokens.push(Token::Match {
                        length: length as u16,
                        distance: distance as u16,
                    });
                    // `pos` is already inserted; register the rest of the span so
                    // later matches can point back into it.
                    for p in (pos + 1)..(pos + length) {
                        insert(data, p, &mut head, &mut prev);
                    }
                    pos += length;
                }
            }
            None => {
                tokens.push(Token::Literal(data[pos]));
                pos += 1;
            }
        }
    }

    tokens.push(Token::EndOfBlock);
    tokens
}

/// Insert `pos` at the front of its hash chain (no-op in the last 2 bytes, which
/// are too short to hash).
fn insert(data: &[u8], pos: usize, head: &mut [Option<usize>], prev: &mut [Option<usize>]) {
    if pos + MIN_MATCH <= data.len() {
        let h = hash3(&data[pos..pos + MIN_MATCH]);
        prev[pos] = head[h];
        head[h] = Some(pos);
    }
}

/// Find the longest match for the bytes at `pos`, or `None` if none reaches
/// [`MIN_MATCH`]. Returns `(length, distance)`.
fn find_match(
    data: &[u8],
    pos: usize,
    head: &[Option<usize>],
    prev: &[Option<usize>],
) -> Option<(usize, usize)> {
    if pos + MIN_MATCH > data.len() {
        return None; // too few bytes left for even a minimum match
    }
    let max_len = (data.len() - pos).min(MAX_MATCH);
    let mut candidate = head[hash3(&data[pos..pos + MIN_MATCH])];
    let mut best_len = 0;
    let mut best_dist = 0;
    let mut chain = MAX_CHAIN;

    while let Some(cand) = candidate {
        let distance = pos - cand;
        if distance > MAX_DISTANCE {
            break; // fallen out of the window; older links are farther still
        }
        let len = match_length(data, cand, pos, max_len);
        if len > best_len {
            best_len = len;
            best_dist = distance;
            if len == max_len {
                break; // cannot possibly do better
            }
        }
        chain -= 1;
        if chain == 0 {
            break;
        }
        candidate = prev[cand];
    }

    (best_len >= MIN_MATCH).then_some((best_len, best_dist))
}

/// How many bytes match starting at earlier position `a` and current `b`, up to
/// `max`. Comparing input bytes handles overlapping matches (e.g. distance 1)
/// for free: the decoder produces exactly what we compared against.
fn match_length(data: &[u8], a: usize, b: usize, max: usize) -> usize {
    let mut n = 0;
    while n < max && data[a + n] == data[b + n] {
        n += 1;
    }
    n
}

/// Fibonacci-hash 3 bytes into a `HASH_BITS`-wide bucket. The exact function
/// only affects collision rate (hence ratio/speed), never correctness — every
/// candidate is byte-checked by [`match_length`].
fn hash3(bytes: &[u8]) -> usize {
    let v = (bytes[0] as u32) << 16 | (bytes[1] as u32) << 8 | (bytes[2] as u32);
    (v.wrapping_mul(0x9E37_79B1) >> (32 - HASH_BITS)) as usize & (HASH_SIZE - 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deflate::deflate;
    use crate::inflate::tokens_to_bytes;
    use proptest::prelude::*;
    use std::io::Read;

    fn zlib_inflate(stream: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        flate2::read::DeflateDecoder::new(stream)
            .read_to_end(&mut out)
            .unwrap();
        out
    }

    fn zlib_compress(data: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut encoder =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    /// Inputs whose compressed size actually depends on match-finding QUALITY.
    ///
    /// Short repetitive strings do not: their repeats sit within `MAX_CHAIN` of
    /// one another, so the walk stumbles onto them even with a broken hash —
    /// which is exactly why the older ratio checks here pass with `hash3`
    /// replaced by a constant. These separate the repeats by thousands of bytes,
    /// so finding them requires the hash to actually discriminate and the chain
    /// to actually be walked.
    fn quality_corpus() -> Vec<(&'static str, Vec<u8>)> {
        let marker: Vec<u8> = (0..200u32)
            .map(|i| (i.wrapping_mul(101) ^ 0x5A) as u8)
            .collect();
        let filler: Vec<u8> = (0..8000u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
            .collect();
        // One distinctive run, a long incompressible gap, then the run again.
        let mut long_range = marker.clone();
        long_range.extend_from_slice(&filler);
        long_range.extend_from_slice(&marker);

        // A period well past MAX_CHAIN, so every repeat is a far-away match.
        let pattern: Vec<u8> = (0..300u32)
            .map(|i| (i.wrapping_mul(37) ^ 0xC3) as u8)
            .collect();
        let mut periodic = Vec::new();
        for _ in 0..30 {
            periodic.extend_from_slice(&pattern);
        }

        vec![("long_range", long_range), ("periodic", periodic)]
    }

    #[test]
    fn match_finding_stays_competitive_with_zlib() {
        // A ratio guard for the whole match-finding path — the hash, the chain
        // walk, the lazy look-ahead. None of it can corrupt output (every
        // candidate is byte-verified), so correctness tests are blind to it and
        // it can rot silently into emitting literals.
        //
        // Calibrated against stock zlib rather than hard-coded byte counts, so
        // it tracks legitimate encoder changes instead of needing a hand-edit
        // each time. The margin is deliberately wide: we sit at or just under
        // 1.00x today, while the failure this catches (a degenerate hash, a
        // chain walk that gives up early) lands at 4x and beyond.
        for (name, data) in quality_corpus() {
            let ours = deflate(&compress(&data)).len();
            let theirs = zlib_compress(&data).len();
            assert!(
                ours as f64 <= theirs as f64 * 1.5,
                "{name}: {ours} bytes against zlib's {theirs} \
                 ({:.2}x) — match finding has regressed",
                ours as f64 / theirs as f64,
            );
            // The output still has to be correct, not merely small.
            assert_eq!(zlib_inflate(&deflate(&compress(&data))), data, "{name}");
        }
    }

    #[test]
    fn matches_never_escape_the_32k_window() {
        // A distinctive run repeated more than MAX_DISTANCE bytes later. The
        // hash chain still links the two occurrences, so only the explicit
        // window check stops `find_match` from returning that far copy — and a
        // distance past 32768 has no encoding in DEFLATE, producing a stream no
        // decoder can replay. Every other test here uses a cover smaller than
        // the window, which leaves that check entirely unexercised.
        let marker: Vec<u8> = (0..64u32)
            .map(|i| (i.wrapping_mul(37) ^ 0xA5) as u8)
            .collect();
        let mut data = marker.clone();
        data.extend((0..40_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8));
        data.extend_from_slice(&marker);

        let tokens = compress(&data);
        for token in &tokens {
            if let Token::Match { distance, .. } = token {
                assert!(
                    (*distance as usize) <= MAX_DISTANCE,
                    "match distance {distance} escaped the {MAX_DISTANCE}-byte window"
                );
            }
        }
        assert_eq!(tokens_to_bytes(&tokens).unwrap(), data);
    }

    #[test]
    fn a_match_at_exactly_the_window_edge_is_still_taken() {
        // The companion to the test above, on the other side of the same bound.
        // 32768 is the largest distance DEFLATE can encode, so a match *at* the
        // edge is perfectly legal and worth taking — the window check has to
        // reject what is farther, not what is exactly as far. Nothing else here
        // puts a match on that boundary, so the two forms look alike.
        let marker: Vec<u8> = (0..64u32)
            .map(|i| (i.wrapping_mul(37) ^ 0xA5) as u8)
            .collect();
        let mut data = marker.clone();
        data.extend(
            (0..(MAX_DISTANCE - marker.len()) as u32)
                .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8),
        );
        assert_eq!(
            data.len(),
            MAX_DISTANCE,
            "premise: the repeat starts at the edge"
        );
        data.extend_from_slice(&marker);

        let tokens = compress(&data);
        assert!(
            tokens.iter().any(|t| matches!(
                t,
                Token::Match { distance, .. } if *distance as usize == MAX_DISTANCE
            )),
            "the copy exactly {MAX_DISTANCE} bytes back is in range and should have been used"
        );
        assert_eq!(tokens_to_bytes(&tokens).unwrap(), data);
    }

    #[test]
    fn a_matched_span_does_not_relink_its_own_start() {
        // After emitting a match, the positions *inside* the span are registered
        // so later matches can point into it — but the start is already in its
        // chain from before the look-ahead, and inserting it a second time makes
        // it link to itself. A walk arriving there then revisits it until the
        // chain budget runs out, and anything older is unreachable.
        //
        // Laid out so that reaching the prize requires stepping through exactly
        // such a position: the marker sits at 0, a three-byte echo of it later
        // becomes a match start sharing its bucket, and the repeat at the end has
        // to walk past that echo to find the full eight-byte match behind it.
        let marker: [u8; 8] = [0xa5, 0x80, 0xef, 0xca, 0x31, 0x77, 0x1b, 0x64];
        let filler = |seed: u32, n: u32| -> Vec<u8> {
            (0..n)
                .map(|i| (i.wrapping_mul(97).wrapping_add(seed) ^ 0x3c) as u8)
                .collect()
        };

        let mut data = marker.to_vec();
        data.extend_from_slice(&filler(11, 24));
        let echo = data.len();
        data.extend_from_slice(&marker[..3]); // same bucket as the marker
        data.push(0x02); // ...but the match stops at three
        data.extend_from_slice(&filler(200, 24));
        let repeat = data.len();
        data.extend_from_slice(&marker);

        let tokens = compress(&data);
        assert!(
            tokens.iter().any(|t| matches!(
                t,
                Token::Match { length, distance }
                    if *length as usize == marker.len() && *distance as usize == repeat
            )),
            "the chain from the echo at {echo} must lead back to the marker at 0; \
             a self-link there strands everything behind it"
        );
        assert_eq!(tokens_to_bytes(&tokens).unwrap(), data);
    }

    #[test]
    fn the_hash_tells_all_three_bytes_apart() {
        // A far repeat that a degraded hash cannot find. Every leading window of
        // the marker gets its own decoy crowd, because blocking only the first
        // one achieves nothing — the walk simply latches on a byte later, where
        // the bucket is still clean. The marker is short so there are few windows
        // to cover.
        //
        // Two families per window, each agreeing with it in a proper subset of
        // its three bytes:
        //
        //   (x+4k, y, z) — shares the last two bytes, and the low bits of the first
        //   (x, y', z)   — shares the first and last
        //
        // Between them they cover every way of losing a byte: ignoring the first,
        // ignoring the middle, collapsing to either end, or keeping the low bits
        // of the multiply instead of the high ones. Each family is larger than
        // MAX_CHAIN, so under any of those the walk runs out among decoys and the
        // repeat is never seen. The real hash puts them all in different buckets.
        const SEP: u8 = 0x0d;
        let marker: [u8; 6] = [0xa5, 0x80, 0xef, 0xca, 0x31, 0x77];

        let mut data = marker.to_vec();
        for w in marker.windows(3) {
            let (x, y, z) = (w[0], w[1], w[2]);
            for k in 1..=150u32 {
                let bx = x.wrapping_add(4u8.wrapping_mul(k as u8));
                if bx != x {
                    data.extend_from_slice(&[bx, y, z, SEP]);
                }
                let by = (k as u8).wrapping_add(1);
                if by != y {
                    data.extend_from_slice(&[x, by, z, SEP]);
                }
            }
        }
        let second = data.len(); // where the repeat begins
        data.extend_from_slice(&marker);
        assert!(
            data.len() < MAX_DISTANCE,
            "the repeat must stay inside the window"
        );

        let tokens = compress(&data);
        assert!(
            tokens.iter().any(|t| matches!(
                t,
                Token::Match { length, distance }
                    if *length as usize == marker.len() && *distance as usize == second
            )),
            "the marker repeats {second} bytes later and should have been matched — \
             the hash is not separating it from the decoys"
        );
        assert_eq!(tokens_to_bytes(&tokens).unwrap(), data);
    }

    #[test]
    fn a_three_byte_match_at_the_very_end_is_still_found() {
        // MIN_MATCH is three, so three bytes remaining is exactly enough. The
        // bound is "fewer than three left", not "three or fewer" — an input
        // whose last three bytes repeat earlier still compresses.
        let data = b"abcXYZabc";
        let tokens = compress(data);
        assert!(
            tokens.contains(&Token::Match {
                length: 3,
                distance: 6,
            }),
            "the trailing `abc` repeats the opening one; got {tokens:?}"
        );
    }

    #[test]
    fn an_equal_length_match_keeps_the_nearer_candidate() {
        // The chain is walked newest-first, so the nearest candidate is seen
        // first. A later one of the *same* length must not displace it: equal
        // lengths cost the same in literals but a smaller distance costs fewer
        // bits to encode, so only a strictly longer match is worth moving to.
        //
        // `abc` appears at 0, 4 and 8. From position 8 both earlier copies match
        // exactly three bytes, and the tail is long enough that neither run hits
        // `max_len` and short-circuits the walk.
        let data = b"abcZabcYabcQQQQQ";
        let tokens = compress(data);
        // Stated as the absence of the far match, not the presence of the near
        // one: position 4 emits `{3, 4}` too, so merely finding that token in the
        // stream says nothing about the choice made at position 8.
        assert!(
            !tokens.contains(&Token::Match {
                length: 3,
                distance: 8,
            }),
            "an equally long match 8 back displaced the one 4 back; got {tokens:?}"
        );
        assert!(
            tokens.contains(&Token::Match {
                length: 3,
                distance: 4,
            }),
            "the near match should still be taken; got {tokens:?}"
        );
    }

    #[test]
    fn the_chain_walk_gives_up_after_max_chain_candidates() {
        // The walk is abandoned after MAX_CHAIN links, which is what bounds the
        // work per position on adversarial input. Bury a five-byte match under
        // more than that many decoys sharing its hash bucket: the walk has to
        // run out and settle for three bytes.
        //
        // Without the limit it would reach the prize and emit the longer match —
        // a better ratio, and unbounded time. Sized from MAX_CHAIN so retuning
        // the constant keeps this honest rather than breaking it.
        let prize = b"abc\x01\x02";
        let mut data = prize.to_vec();
        for i in 0..(MAX_CHAIN + 2) {
            data.extend_from_slice(b"abc"); // same bucket as the prize
            data.push(30 + (i % 200) as u8); // ...but never matches past three
        }
        let probe = data.len(); // where the repeat of the prize begins
        data.extend_from_slice(prize);

        // Reaching the prize means a five-byte match all the way back to it.
        // Shorter incidental matches among the decoys are expected and fine —
        // the point is that this one specific candidate stayed out of reach.
        let tokens = compress(&data);
        assert!(
            !tokens.contains(&Token::Match {
                length: 5,
                distance: probe as u16,
            }),
            "the walk reached past {MAX_CHAIN} candidates to the prize at distance {probe}"
        );
        assert_eq!(tokens_to_bytes(&tokens).unwrap(), data);
    }

    /// The pre-lazy greedy compressor: take the longest match at each position.
    /// Kept as a reference to show the lazy pass is at least as good, and here
    /// strictly better.
    fn greedy_compress(data: &[u8]) -> Vec<Token> {
        let mut tokens = Vec::new();
        let mut head: Vec<Option<usize>> = vec![None; HASH_SIZE];
        let mut prev: Vec<Option<usize>> = vec![None; data.len()];
        let mut pos = 0;
        while pos < data.len() {
            let advance = match find_match(data, pos, &head, &prev) {
                Some((length, distance)) => {
                    tokens.push(Token::Match {
                        length: length as u16,
                        distance: distance as u16,
                    });
                    length
                }
                None => {
                    tokens.push(Token::Literal(data[pos]));
                    1
                }
            };
            for p in pos..pos + advance {
                insert(data, p, &mut head, &mut prev);
            }
            pos += advance;
        }
        tokens.push(Token::EndOfBlock);
        tokens
    }

    #[test]
    fn repeats_become_a_match() {
        // "aaaaaa": one literal, then a match (length 5, distance 1) that
        // overlaps itself. Proves overlap handling and that we emit a match.
        let tokens = compress(b"aaaaaa");
        assert_eq!(tokens[0], Token::Literal(b'a'));
        assert_eq!(
            tokens[1],
            Token::Match {
                length: 5,
                distance: 1
            }
        );
        assert_eq!(tokens[2], Token::EndOfBlock);
        assert_eq!(tokens_to_bytes(&tokens).unwrap(), b"aaaaaa");
    }

    #[test]
    fn short_or_unique_input_stays_literal() {
        // Nothing repeats and the input is under MIN_MATCH at the tail, so every
        // token is a literal (plus the trailing EOB).
        let tokens = compress(b"abcdefg");
        assert!(
            tokens
                .iter()
                .all(|t| matches!(t, Token::Literal(_) | Token::EndOfBlock))
        );
        assert_eq!(tokens_to_bytes(&tokens).unwrap(), b"abcdefg");
    }

    #[test]
    fn empty_input_is_just_end_of_block() {
        assert_eq!(compress(b""), vec![Token::EndOfBlock]);
    }

    #[test]
    fn a_repeated_phrase_finds_the_back_reference() {
        // The second "hello world" should be encoded as a match, not literals.
        let data = b"hello world hello world";
        let tokens = compress(data);
        assert!(
            tokens.iter().any(|t| matches!(t, Token::Match { .. })),
            "expected a back-reference for the repeated phrase",
        );
        assert_eq!(tokens_to_bytes(&tokens).unwrap(), data);
    }

    #[test]
    fn compression_actually_shrinks_repetitive_data() {
        // Emitting through the real encoder, matched output must beat treating
        // every byte as a literal.
        let data = b"the quick brown fox ".repeat(50);
        let matched = deflate(&compress(&data));
        let literals: Vec<Token> = data
            .iter()
            .map(|&b| Token::Literal(b))
            .chain(std::iter::once(Token::EndOfBlock))
            .collect();
        let unmatched = deflate(&literals);
        assert!(
            matched.len() < unmatched.len() / 2,
            "matched {} vs literal-only {}",
            matched.len(),
            unmatched.len(),
        );
        assert_eq!(zlib_inflate(&matched), data);
    }

    #[test]
    fn lazy_beats_greedy_when_a_longer_match_starts_one_byte_later() {
        // At the final "1234567", greedy grabs the 5-byte "12345" (from the very
        // start) and can then only spell "67" as two literals. Lazy instead emits
        // '1' as a literal and takes the 6-byte "234567" (from the middle),
        // spelling the tail in one fewer token. Both must still reproduce the
        // input exactly.
        let data = b"1234523456701234567";
        let lazy = compress(data);
        let greedy = greedy_compress(data);

        assert_eq!(tokens_to_bytes(&lazy).unwrap(), data);
        assert_eq!(tokens_to_bytes(&greedy).unwrap(), data);
        assert!(
            lazy.len() < greedy.len(),
            "lazy should need fewer tokens: lazy {} vs greedy {}",
            lazy.len(),
            greedy.len(),
        );
    }

    proptest! {
        // The core invariant: replaying compressed tokens reproduces the input,
        // for arbitrary bytes (including whatever repeats randomly occur).
        #[test]
        fn compress_roundtrips(data in prop::collection::vec(any::<u8>(), 0..1000)) {
            prop_assert_eq!(tokens_to_bytes(&compress(&data)).unwrap(), data);
        }

        // ...and highly-repetitive input, which exercises long/overlapping
        // matches far more than random bytes do.
        #[test]
        fn compress_roundtrips_repetitive(
            unit in prop::collection::vec(any::<u8>(), 1..8),
            reps in 1usize..200,
        ) {
            let data: Vec<u8> = unit.iter().cloned().cycle().take(unit.len() * reps).collect();
            prop_assert_eq!(tokens_to_bytes(&compress(&data)).unwrap(), data);
        }

        // End to end through the real encoder: stock zlib decompresses our
        // compressed-and-emitted stream back to the original.
        #[test]
        fn compress_then_deflate_matches_zlib(data in prop::collection::vec(any::<u8>(), 0..1000)) {
            let emitted = deflate(&compress(&data));
            prop_assert_eq!(zlib_inflate(&emitted), data);
        }
    }
}
